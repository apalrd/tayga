/*
 * tunbench - minimal tun "translator" used to compare Linux tun I/O methods.
 *
 * It performs a stateless 1:1 IPv4 address rewrite (a cheap stand-in for
 * SIIT/NAT64 header work) on every packet it reads and writes it back:
 *
 *   dst 10.99.x.y -> 10.2.x.y    src 10.1.x.y -> 10.98.x.y   (client -> server)
 *   dst 10.98.x.y -> 10.1.x.y    src 10.2.x.y -> 10.99.x.y   (server -> client)
 *
 * IP and L4 checksums are updated incrementally (RFC 1624).
 *
 * I/O models (combinable):
 *   -q 0        single queue, nonblocking fd, poll()+read()+write() per packet
 *               (what tayga does with workers=0)
 *   -q N        IFF_MULTI_QUEUE, N worker threads, blocking read()+write()
 *               (what tayga does with workers=N: main queue detached, all
 *               workers write through the main fd; -o writes via own queue)
 *   -v          IFF_VNET_HDR + TUNSETOFFLOAD (csum, TSO4/6, USO4/6): read and
 *               write GSO "super packets" up to 64 KiB
 *   -u          io_uring per worker: multishot read into a provided buffer
 *               ring, writes batched per io_uring_enter()
 *
 * SIGUSR1 prints cumulative per-worker counters as one JSON line on stdout.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/virtio_net.h>
#include <netinet/ip.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <liburing.h>

#define MAX_Q 64
#define VHDR sizeof(struct virtio_net_hdr)
#define BUF_SMALL 2048
#define BUF_BIG (65536 + 256)

struct wstats {
	uint64_t pkts;      /* reads from tun (skbs)           */
	uint64_t bytes;     /* L3 bytes read                    */
	uint64_t segs;      /* wire-size segments represented   */
	uint64_t gso;       /* reads that were GSO super-packets*/
	uint64_t drops;     /* untranslatable                   */
	uint64_t werr;      /* write errors                     */
	uint64_t syscalls;  /* syscalls (approx, sync mode)     */
	uint64_t batches;   /* io_uring_enter calls             */
} __attribute__((aligned(64)));

static struct {
	const char *dev;
	int queues;     /* 0 = single queue (poll), N = multiqueue workers */
	int vnet;
	int uring;
	int own_write;
	int cpu_base;
	int nbufs;
	int main_fd;
	int qfd[MAX_Q];
} cfg = { .dev = "tun0", .cpu_base = 0, .nbufs = 256 };

static struct wstats st[MAX_Q + 1];

/* ---------- checksum helpers ---------- */
static inline uint32_t csum_add32(uint32_t sum, uint32_t oldv, uint32_t newv)
{
	/* add (~old + new) over both 16-bit halves (values in network order) */
	sum += (uint16_t)~(oldv & 0xffff) + (uint16_t)~(oldv >> 16);
	sum += (newv & 0xffff) + (newv >> 16);
	return sum;
}
static inline uint16_t fold(uint32_t s)
{
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return (uint16_t)s;
}
/* update a complemented (final) checksum field */
static inline uint16_t csum_upd_final(uint16_t check, uint32_t delta)
{
	return ~fold((uint16_t)~check + delta);
}
/* update a non-complemented partial (pseudo-header) checksum field */
static inline uint16_t csum_upd_partial(uint16_t check, uint32_t delta)
{
	return fold(check + delta);
}

static inline uint32_t map_dst(uint32_t a) /* network order */
{
	uint8_t *b = (uint8_t *)&a;
	if (b[0] != 10) return 0;
	if (b[1] == 99) b[1] = 2;
	else if (b[1] == 98) b[1] = 1;
	else return 0;
	return a;
}
static inline uint32_t map_src(uint32_t a)
{
	uint8_t *b = (uint8_t *)&a;
	if (b[0] != 10) return 0;
	if (b[1] == 1) b[1] = 98;
	else if (b[1] == 2) b[1] = 99;
	else return 0;
	return a;
}

/* translate in place; returns 0 if packet should be written back */
static int xlate(uint8_t *p, size_t len, struct virtio_net_hdr *vh,
		 struct wstats *s)
{
	struct iphdr *ip = (struct iphdr *)p;
	if (len < 20 || ip->version != 4) return -1;
	size_t ihl = ip->ihl * 4;
	if (ihl < 20 || len < ihl) return -1;
	uint32_t ns = map_src(ip->saddr), nd = map_dst(ip->daddr);
	if (!ns || !nd) return -1;

	uint32_t delta = csum_add32(0, ip->saddr, ns);
	delta = csum_add32(delta, ip->daddr, nd);
	ip->saddr = ns;
	ip->daddr = nd;
	ip->check = csum_upd_final(ip->check, delta);

	if (ntohs(ip->frag_off) & 0x1fff) return 0; /* non-first fragment */
	uint8_t *l4 = p + ihl;
	int partial = vh && (vh->flags & VIRTIO_NET_HDR_F_NEEDS_CSUM);
	if (ip->protocol == IPPROTO_TCP && len >= ihl + 20) {
		uint16_t *c = (uint16_t *)(l4 + 16);
		*c = partial ? csum_upd_partial(*c, delta)
			     : csum_upd_final(*c, delta);
	} else if (ip->protocol == IPPROTO_UDP && len >= ihl + 8) {
		uint16_t *c = (uint16_t *)(l4 + 6);
		if (partial)
			*c = csum_upd_partial(*c, delta);
		else if (*c) {
			*c = csum_upd_final(*c, delta);
			if (!*c) *c = 0xffff;
		}
	}
	/* ICMPv4 checksum has no pseudo header: nothing to do */

	if (vh && vh->gso_type != VIRTIO_NET_HDR_GSO_NONE && vh->gso_size) {
		size_t hl = vh->hdr_len ? vh->hdr_len : ihl + 20;
		s->segs += (len - hl + vh->gso_size - 1) / vh->gso_size;
		s->gso++;
	} else {
		s->segs++;
	}
	return 0;
}

static inline int wfd_for(int idx)
{
	if (cfg.queues == 0 || cfg.own_write) return cfg.qfd[idx];
	return cfg.main_fd; /* tayga behaviour: all workers write via main fd */
}

static void pin(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

/* ---------- synchronous worker ---------- */
static void *sync_worker(void *arg)
{
	int idx = (int)(long)arg;
	int rfd = cfg.qfd[idx], wfd = wfd_for(idx);
	size_t bsz = cfg.vnet ? BUF_BIG : BUF_SMALL;
	uint8_t *buf = aligned_alloc(64, bsz);
	struct wstats *s = &st[idx];
	struct pollfd pfd = { .fd = rfd, .events = POLLIN };
	pin(cfg.cpu_base + idx);

	for (;;) {
		if (cfg.queues == 0) { /* tayga main loop: poll then one read */
			poll(&pfd, 1, 1000);
			s->syscalls++;
		}
		ssize_t n = read(rfd, buf, bsz);
		s->syscalls++;
		if (n <= 0) continue;
		struct virtio_net_hdr *vh = cfg.vnet ? (void *)buf : NULL;
		size_t off = cfg.vnet ? VHDR : 0;
		if ((size_t)n <= off) continue;
		s->pkts++;
		s->bytes += n - off;
		if (xlate(buf + off, n - off, vh, s)) { s->drops++; continue; }
		if (write(wfd, buf, n) < 0) s->werr++;
		s->syscalls++;
	}
	return NULL;
}

/* ---------- io_uring worker ---------- */
#define UD_READ  (1ULL << 63)
static void *uring_worker(void *arg)
{
	int idx = (int)(long)arg;
	int rfd = cfg.qfd[idx], wfd = wfd_for(idx);
	struct wstats *s = &st[idx];
	pin(cfg.cpu_base + idx);

	struct io_uring ring;
	struct io_uring_params p = { 0 };
	p.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN |
		  IORING_SETUP_CQSIZE;
	p.cq_entries = cfg.nbufs * 4;
	int ret = io_uring_queue_init_params(cfg.nbufs * 2, &ring, &p);
	if (ret) { fprintf(stderr, "uring init: %s\n", strerror(-ret)); exit(1); }

	int nb = cfg.nbufs, mask = io_uring_buf_ring_mask(nb);
	size_t bsz = cfg.vnet ? BUF_BIG : BUF_SMALL;
	uint8_t *pool = aligned_alloc(4096, bsz * nb);
	struct io_uring_buf_ring *br =
		io_uring_setup_buf_ring(&ring, nb, 0, 0, &ret);
	if (!br) { fprintf(stderr, "buf ring: %s\n", strerror(-ret)); exit(1); }
	for (int i = 0; i < nb; i++)
		io_uring_buf_ring_add(br, pool + i * bsz, bsz, i, mask, i);
	io_uring_buf_ring_advance(br, nb);

	int armed = 0;
	for (;;) {
		if (!armed) {
			struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
			io_uring_prep_read_multishot(sqe, rfd, 0, 0, 0);
			sqe->user_data = UD_READ;
			armed = 1;
		}
		io_uring_submit_and_wait(&ring, 1);
		s->batches++;

		struct io_uring_cqe *cqe;
		unsigned head, seen = 0, recycled = 0;
		io_uring_for_each_cqe(&ring, head, cqe) {
			seen++;
			if (cqe->user_data == UD_READ) {
				if (!(cqe->flags & IORING_CQE_F_MORE)) armed = 0;
				if (cqe->res <= 0) continue; /* ENOBUFS etc: re-arm */
				int bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT;
				uint8_t *b = pool + (size_t)bid * bsz;
				size_t n = cqe->res, off = cfg.vnet ? VHDR : 0;
				struct virtio_net_hdr *vh = cfg.vnet ? (void *)b : NULL;
				s->pkts++;
				s->bytes += n - off;
				if (n <= off || xlate(b + off, n - off, vh, s)) {
					s->drops++;
					io_uring_buf_ring_add(br, b, bsz, bid, mask, recycled++);
					continue;
				}
				struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
				if (!sqe) { /* SQ full: flush and retry */
					io_uring_submit(&ring);
					sqe = io_uring_get_sqe(&ring);
				}
				io_uring_prep_write(sqe, wfd, b, n, 0);
				sqe->user_data = bid;
			} else { /* write done: give buffer back */
				int bid = (int)cqe->user_data;
				if (cqe->res < 0) s->werr++;
				io_uring_buf_ring_add(br, pool + (size_t)bid * bsz,
						      bsz, bid, mask, recycled++);
			}
		}
		io_uring_cq_advance(&ring, seen);
		if (recycled) io_uring_buf_ring_advance(br, recycled);
	}
	return NULL;
}

static int tun_open(int flags)
{
	struct ifreq ifr = { 0 };
	int fd = open("/dev/net/tun", O_RDWR);
	if (fd < 0) { perror("open tun"); exit(1); }
	ifr.ifr_flags = flags;
	strncpy(ifr.ifr_name, cfg.dev, IFNAMSIZ - 1);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) { perror("TUNSETIFF"); exit(1); }
	return fd;
}

static void dump_stats(void)
{
	int n = cfg.queues ? cfg.queues : 1;
	printf("{\"workers\":[");
	for (int i = 0; i < n; i++) {
		struct wstats *s = &st[i];
		printf("%s{\"pkts\":%lu,\"bytes\":%lu,\"segs\":%lu,\"gso\":%lu,"
		       "\"drops\":%lu,\"werr\":%lu,\"syscalls\":%lu,\"batches\":%lu}",
		       i ? "," : "", s->pkts, s->bytes, s->segs, s->gso, s->drops,
		       s->werr, s->syscalls, s->batches);
	}
	printf("]}\n");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	int c;
	while ((c = getopt(argc, argv, "d:q:vuoc:b:")) != -1) {
		switch (c) {
		case 'd': cfg.dev = optarg; break;
		case 'q': cfg.queues = atoi(optarg); break;
		case 'v': cfg.vnet = 1; break;
		case 'u': cfg.uring = 1; break;
		case 'o': cfg.own_write = 1; break;
		case 'c': cfg.cpu_base = atoi(optarg); break;
		case 'b': cfg.nbufs = atoi(optarg); break;
		default:
			fprintf(stderr, "usage: %s [-d dev] [-q queues] [-v] [-u] "
				"[-o] [-c cpu_base] [-b nbufs]\n", argv[0]);
			return 1;
		}
	}
	if (cfg.queues > MAX_Q) cfg.queues = MAX_Q;

	int flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
	if (cfg.vnet) flags |= IFF_VNET_HDR;
	cfg.main_fd = tun_open(flags);
	if (cfg.vnet) {
		int sz = VHDR;
		unsigned off = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN |
			       TUN_F_USO4 | TUN_F_USO6;
		if (ioctl(cfg.main_fd, TUNSETVNETHDRSZ, &sz) < 0) perror("VNETHDRSZ");
		if (ioctl(cfg.main_fd, TUNSETOFFLOAD, off) < 0) {
			perror("TUNSETOFFLOAD (retrying without USO)");
			off &= ~(TUN_F_USO4 | TUN_F_USO6);
			if (ioctl(cfg.main_fd, TUNSETOFFLOAD, off) < 0) perror("TUNSETOFFLOAD");
		}
	}

	int nthreads = cfg.queues ? cfg.queues : 1;
	if (cfg.queues == 0) {
		cfg.qfd[0] = cfg.main_fd;
		fcntl(cfg.main_fd, F_SETFL, O_NONBLOCK); /* like tayga */
	} else {
		for (int i = 0; i < cfg.queues; i++) {
			cfg.qfd[i] = tun_open(flags);
			if (cfg.uring) fcntl(cfg.qfd[i], F_SETFL, O_NONBLOCK);
		}
		struct ifreq ifr = { .ifr_flags = IFF_DETACH_QUEUE };
		if (ioctl(cfg.main_fd, TUNSETQUEUE, &ifr) < 0) perror("detach main");
	}
	if (cfg.uring && cfg.queues == 0) {
		/* io_uring needs O_NONBLOCK too; already set */
	}

	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	pthread_sigmask(SIG_BLOCK, &set, NULL);

	for (int i = 0; i < nthreads; i++) {
		pthread_t t;
		pthread_create(&t, NULL, cfg.uring ? uring_worker : sync_worker,
			       (void *)(long)i);
	}
	fprintf(stderr, "READY dev=%s queues=%d vnet=%d uring=%d own_write=%d\n",
		cfg.dev, cfg.queues, cfg.vnet, cfg.uring, cfg.own_write);
	printf("READY\n");
	fflush(stdout);

	for (;;) {
		int sig;
		sigwait(&set, &sig);
		dump_stats();
		if (sig != SIGUSR1) break;
	}
	return 0;
}
