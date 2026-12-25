/*
 * mixgen - small "internet mix" traffic generator.
 *
 * Server:  mixgen -s [-T threads]
 * Client:  mixgen -c SERVER -n USERS -t SECS [-B 10.1.0.] [-b bulk_mbit]
 *                 [-W web_loops] [-V video_mbit]
 *
 * Every user (own thread, own source IP SRCPFX.(10+i)) runs:
 *   bulk   1 long TCP download (greedy, or paced with -b Mbit/s)
 *   web    W loops: new TCP connection, 64B request, response sized from a
 *          heavy-tailed distribution, close, ~100ms exp. think time
 *   video  UDP stream from the server, 1200B datagrams at -V Mbit/s
 *   voip   160B UDP echo every 20ms (RTT + loss)
 *   dns    64B UDP echo every 250ms (RTT + loss)
 * Prints one JSON line with aggregate results.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PORT 5301
enum { T_BULK = 1, T_WEB = 2, T_ECHO = 3, T_STREAM = 4 };

struct req { uint32_t type, size, rate, dur; };          /* TCP request / UDP ctl */
struct upkt { uint32_t type, seq; uint64_t ts; uint32_t flow; };

static uint64_t now_us(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000ULL + t.tv_nsec / 1000;
}
static void nb(int fd) { fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK); }

/* ====================== server ====================== */
static char zbuf[1 << 16];

struct sconn { int fd; uint32_t type; uint64_t left; int have; struct req r; };

static void *srv_tcp(void *arg)
{
	(void)arg;
	int one = 1, ls = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(ls, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	if (bind(ls, (void *)&a, sizeof(a)) || listen(ls, 1024)) { perror("tcp bind"); exit(1); }
	nb(ls);
	int ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN, .data.ptr = NULL };
	epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev);
	struct epoll_event evs[64];
	for (;;) {
		int n = epoll_wait(ep, evs, 64, -1);
		for (int i = 0; i < n; i++) {
			struct sconn *c = evs[i].data.ptr;
			if (!c) {
				int fd;
				while ((fd = accept4(ls, NULL, NULL, SOCK_NONBLOCK)) >= 0) {
					c = calloc(1, sizeof(*c));
					c->fd = fd;
					ev.events = EPOLLIN | EPOLLRDHUP;
					ev.data.ptr = c;
					epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
				}
				continue;
			}
			if (evs[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) goto close_it;
			if (c->have < (int)sizeof(c->r)) {
				ssize_t r = read(c->fd, (char *)&c->r + c->have, sizeof(c->r) - c->have);
				if (r <= 0) { if (r < 0 && errno == EAGAIN) continue; goto close_it; }
				c->have += r;
				if (c->have < (int)sizeof(c->r)) continue;
				c->type = c->r.type;
				c->left = c->type == T_BULK ? UINT64_MAX : c->r.size;
				if (c->type == T_BULK && c->r.rate) {
					uint64_t rate = (uint64_t)c->r.rate * 125000ULL; /* Mbit -> B/s */
					setsockopt(c->fd, SOL_SOCKET, SO_MAX_PACING_RATE, &rate, sizeof(rate));
				}
				ev.events = EPOLLOUT | EPOLLRDHUP;
				ev.data.ptr = c;
				epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &ev);
			}
			while (c->left) {
				size_t w = c->left < sizeof(zbuf) ? c->left : sizeof(zbuf);
				ssize_t r = write(c->fd, zbuf, w);
				if (r < 0) { if (errno == EAGAIN) break; goto close_it; }
				if (c->left != UINT64_MAX) c->left -= r;
			}
			if (c->left == 0) goto close_it; /* web object done */
			continue;
close_it:
			epoll_ctl(ep, EPOLL_CTL_DEL, c->fd, NULL);
			close(c->fd);
			free(c);
		}
	}
	return NULL;
}

struct stream { struct sockaddr_in to; uint32_t pps, size; uint64_t start, end, sent; int used; };
static struct stream streams[512];
static pthread_mutex_t smu = PTHREAD_MUTEX_INITIALIZER;
static int usock;

static void *srv_udp(void *arg)
{
	(void)arg;
	char b[2048];
	for (;;) {
		struct sockaddr_in from;
		socklen_t fl = sizeof(from);
		ssize_t n = recvfrom(usock, b, sizeof(b), 0, (void *)&from, &fl);
		if (n < (ssize_t)sizeof(uint32_t)) continue;
		uint32_t type = *(uint32_t *)b;
		if (type == T_ECHO) {
			sendto(usock, b, n, 0, (void *)&from, fl);
		} else if (type == T_STREAM && n >= (ssize_t)sizeof(struct req)) {
			struct req *r = (void *)b;
			pthread_mutex_lock(&smu);
			for (int i = 0; i < 512; i++) if (!streams[i].used) {
				streams[i] = (struct stream){ .to = from, .pps = r->rate,
					.size = r->size, .start = now_us(),
					.end = now_us() + r->dur * 1000000ULL, .used = 1 };
				break;
			}
			pthread_mutex_unlock(&smu);
		}
	}
	return NULL;
}

static void *srv_stream(void *arg)
{
	(void)arg;
	char b[2048] = { 0 };
	struct upkt *p = (void *)b;
	for (;;) {
		struct timespec ts = { 0, 1000000 };
		nanosleep(&ts, NULL);
		uint64_t t = now_us();
		pthread_mutex_lock(&smu);
		for (int i = 0; i < 512; i++) {
			struct stream *s = &streams[i];
			if (!s->used) continue;
			if (t > s->end) { s->used = 0; continue; }
			uint64_t due = (t - s->start) * s->pps / 1000000ULL;
			while (s->sent < due) {
				p->type = T_STREAM;
				p->seq = s->sent++;
				p->ts = t;
				sendto(usock, b, s->size, MSG_DONTWAIT, (void *)&s->to, sizeof(s->to));
			}
		}
		pthread_mutex_unlock(&smu);
	}
	return NULL;
}

static int server(int threads)
{
	usock = socket(AF_INET, SOCK_DGRAM, 0);
	int sz = 4 << 20;
	setsockopt(usock, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	setsockopt(usock, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	if (bind(usock, (void *)&a, sizeof(a))) { perror("udp bind"); return 1; }
	pthread_t t;
	for (int i = 0; i < threads; i++) pthread_create(&t, NULL, srv_tcp, NULL);
	pthread_create(&t, NULL, srv_udp, NULL);
	pthread_create(&t, NULL, srv_stream, NULL);
	fprintf(stderr, "mixgen server ready\n");
	pause();
	return 0;
}

/* ====================== client ====================== */
static struct sockaddr_in srv;
static const char *srcpfx = "10.1.0.";
static int dur = 15, web_loops = 2, bulk_mbit = 0, warm = 2;
static double video_mbit = 4.0;
static uint64_t t_begin, t_meas, t_end;

struct lat { uint32_t *v; size_t n, cap; };
static void lat_add(struct lat *l, uint32_t us)
{
	if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 1024; l->v = realloc(l->v, l->cap * 4); }
	l->v[l->n++] = us;
}

struct ures {
	uint64_t bulk_bytes, web_bytes, web_done, web_fail, vid_rx, vid_exp;
	uint64_t voip_tx, voip_rx, dns_tx, dns_rx;
	struct lat web_small, web_all, voip, dns;
};

enum { F_BULK, F_WEB, F_ECHO, F_VID };
struct flow { int kind, fd, idx, state; uint64_t t0, next, got, want; };

struct user { int id; struct sockaddr_in src; struct ures r; unsigned seed; };

static uint32_t web_size(unsigned *seed)
{
	double u = rand_r(seed) / (double)RAND_MAX, lo, hi;
	if (u < 0.50) { lo = 1e3; hi = 1e4; }       /* small objects */
	else if (u < 0.85) { lo = 1e4; hi = 1e5; }
	else if (u < 0.98) { lo = 1e5; hi = 1e6; }
	else { lo = 1e6; hi = 5e6; }                /* occasional big object */
	double v = rand_r(seed) / (double)RAND_MAX;
	return (uint32_t)exp(log(lo) + v * (log(hi) - log(lo)));
}
static uint64_t think_us(unsigned *seed)
{
	double v = (rand_r(seed) + 1.0) / ((double)RAND_MAX + 1.0);
	return (uint64_t)(-log(v) * 100000.0);
}

static int tcp_start(struct user *u, int ep, struct flow *f)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), one = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	struct linger lg = { 1, 0 }; /* RST on close: avoid TIME_WAIT pileup on client */
	if (f->kind == F_WEB) setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
	struct sockaddr_in s = u->src;
	s.sin_port = 0;
	bind(fd, (void *)&s, sizeof(s));
	connect(fd, (void *)&srv, sizeof(srv));
	f->fd = fd;
	f->state = 0; /* connecting */
	f->got = 0;
	f->t0 = now_us();
	struct epoll_event ev = { .events = EPOLLOUT | EPOLLIN | EPOLLRDHUP, .data.ptr = f };
	epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
	return fd;
}

static void *user_main(void *arg)
{
	struct user *u = arg;
	int ep = epoll_create1(0);
	struct flow flows[16];
	int nf = 0;
	char buf[1 << 16];
	struct ures *r = &u->r;

	/* bulk */
	flows[nf] = (struct flow){ .kind = F_BULK };
	tcp_start(u, ep, &flows[nf]); nf++;
	/* web loops */
	for (int i = 0; i < web_loops && nf < 12; i++) {
		flows[nf] = (struct flow){ .kind = F_WEB, .fd = -1,
			.next = now_us() + think_us(&u->seed) };
		nf++;
	}
	/* echo socket (voip + dns) */
	int es = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	bind(es, (void *)&u->src, sizeof(u->src));
	connect(es, (void *)&srv, sizeof(srv));
	struct flow *fe = &flows[nf++];
	*fe = (struct flow){ .kind = F_ECHO, .fd = es };
	struct epoll_event ev = { .events = EPOLLIN, .data.ptr = fe };
	epoll_ctl(ep, EPOLL_CTL_ADD, es, &ev);
	/* video socket */
	int vs = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	int sz = 4 << 20;
	setsockopt(vs, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	bind(vs, (void *)&u->src, sizeof(u->src));
	connect(vs, (void *)&srv, sizeof(srv));
	struct flow *fv = &flows[nf++];
	*fv = (struct flow){ .kind = F_VID, .fd = vs };
	ev.data.ptr = fv;
	epoll_ctl(ep, EPOLL_CTL_ADD, vs, &ev);
	uint32_t vpps = (uint32_t)(video_mbit * 1e6 / 8 / 1200);
	if (vpps) {
		struct req q = { T_STREAM, 1200, vpps, (uint32_t)(dur + 1) };
		send(vs, &q, sizeof(q), 0);
	}
	uint64_t vid_start = now_us();
	uint32_t vid_hi = 0;
	uint64_t vid_meas_rx = 0, vid_meas_seq0 = UINT32_MAX;

	uint64_t next_voip = now_us() + (rand_r(&u->seed) % 20000);
	uint64_t next_dns = now_us() + (rand_r(&u->seed) % 250000);
	uint32_t vseq = 0, dseq = 0;

	struct epoll_event evs[32];
	for (;;) {
		uint64_t t = now_us();
		if (t >= t_end) break;
		int meas = t >= t_meas;
		/* timers */
		if (t >= next_voip) {
			struct upkt p = { T_ECHO, vseq++, t, 1 };
			char b[160] = { 0 };
			memcpy(b, &p, sizeof(p));
			send(es, b, sizeof(b), 0);
			if (meas) r->voip_tx++;
			next_voip += 20000;
		}
		if (t >= next_dns) {
			struct upkt p = { T_ECHO, dseq++, t, 2 };
			char b[64] = { 0 };
			memcpy(b, &p, sizeof(p));
			send(es, b, sizeof(b), 0);
			if (meas) r->dns_tx++;
			next_dns += 250000;
		}
		uint64_t nxt = next_voip < next_dns ? next_voip : next_dns;
		for (int i = 0; i < nf; i++) {
			struct flow *f = &flows[i];
			if (f->kind != F_WEB || f->fd >= 0) continue;
			if (t >= f->next) { f->want = web_size(&u->seed); tcp_start(u, ep, f); }
			else if (f->next < nxt) nxt = f->next;
		}
		int to = nxt > t ? (int)((nxt - t + 999) / 1000) : 0;
		int n = epoll_wait(ep, evs, 32, to);
		t = now_us();
		meas = t >= t_meas && t < t_end;
		for (int i = 0; i < n; i++) {
			struct flow *f = evs[i].data.ptr;
			uint32_t e = evs[i].events;
			if (f->kind == F_ECHO) {
				ssize_t k;
				while ((k = recv(es, buf, sizeof(buf), 0)) >= (ssize_t)sizeof(struct upkt)) {
					struct upkt *p = (void *)buf;
					if (!meas || p->ts < t_meas) continue;
					uint32_t rtt = t - p->ts;
					if (p->flow == 1) { r->voip_rx++; lat_add(&r->voip, rtt); }
					else { r->dns_rx++; lat_add(&r->dns, rtt); }
				}
				continue;
			}
			if (f->kind == F_VID) {
				ssize_t k;
				while ((k = recv(vs, buf, sizeof(buf), 0)) >= (ssize_t)sizeof(struct upkt)) {
					struct upkt *p = (void *)buf;
					if (p->seq > vid_hi) vid_hi = p->seq;
					if (meas) {
						if (vid_meas_seq0 == UINT32_MAX) vid_meas_seq0 = p->seq;
						vid_meas_rx++;
					}
				}
				continue;
			}
			/* TCP flows */
			if (f->state == 0) {
				int err = 0; socklen_t el = sizeof(err);
				getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &err, &el);
				if (err || (e & (EPOLLERR | EPOLLHUP))) goto fail;
				if (!(e & EPOLLOUT)) continue;
				struct req q = { f->kind == F_BULK ? T_BULK : T_WEB,
						 (uint32_t)f->want, (uint32_t)bulk_mbit, 0 };
				if (send(f->fd, &q, sizeof(q), 0) != sizeof(q)) goto fail;
				f->state = 1;
				struct epoll_event ev2 = { .events = EPOLLIN | EPOLLRDHUP, .data.ptr = f };
				epoll_ctl(ep, EPOLL_CTL_MOD, f->fd, &ev2);
				continue;
			}
			for (;;) {
				ssize_t k = read(f->fd, buf, sizeof(buf));
				if (k > 0) {
					f->got += k;
					if (meas) {
						if (f->kind == F_BULK) r->bulk_bytes += k;
						else r->web_bytes += k;
					}
					continue;
				}
				if (k < 0 && errno == EAGAIN) break;
				/* EOF or error */
				if (f->kind == F_WEB && f->got >= f->want) {
					if (meas && f->t0 >= t_meas) {
						uint32_t us = t - f->t0;
						r->web_done++;
						lat_add(&r->web_all, us);
						if (f->want <= 10000) lat_add(&r->web_small, us);
					}
					epoll_ctl(ep, EPOLL_CTL_DEL, f->fd, NULL);
					close(f->fd);
					f->fd = -1;
					f->next = t + think_us(&u->seed);
					break;
				}
				goto fail;
			}
			continue;
fail:
			if (meas) r->web_fail += (f->kind == F_WEB);
			epoll_ctl(ep, EPOLL_CTL_DEL, f->fd, NULL);
			close(f->fd);
			f->fd = -1;
			if (f->kind == F_BULK) usleep(10000), tcp_start(u, ep, f);
			else f->next = t + 100000;
		}
	}
	if (vpps && vid_meas_seq0 != UINT32_MAX) {
		r->vid_rx = vid_meas_rx;
		r->vid_exp = vid_hi - vid_meas_seq0 + 1;
	}
	(void)vid_start;
	for (int i = 0; i < nf; i++) if (flows[i].fd >= 0) close(flows[i].fd);
	return NULL;
}

static int cmpu(const void *a, const void *b)
{
	uint32_t x = *(uint32_t *)a, y = *(uint32_t *)b;
	return x < y ? -1 : x > y;
}
static void pct(const char *name, struct lat *l)
{
	if (!l->n) { printf("\"%s\":null,", name); return; }
	qsort(l->v, l->n, 4, cmpu);
	printf("\"%s\":{\"n\":%zu,\"p50_ms\":%.3f,\"p90_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f},",
	       name, l->n, l->v[l->n / 2] / 1e3, l->v[l->n * 9 / 10] / 1e3,
	       l->v[l->n * 99 / 100] / 1e3, l->v[l->n - 1] / 1e3);
}
static void merge(struct lat *d, struct lat *s)
{
	for (size_t i = 0; i < s->n; i++) lat_add(d, s->v[i]);
}

static int client(const char *host, int users)
{
	srv.sin_family = AF_INET;
	srv.sin_port = htons(PORT);
	inet_pton(AF_INET, host, &srv.sin_addr);
	t_begin = now_us();
	t_meas = t_begin + warm * 1000000ULL;
	t_end = t_begin + (uint64_t)dur * 1000000ULL;
	struct user *us = calloc(users, sizeof(*us));
	pthread_t *th = calloc(users, sizeof(*th));
	for (int i = 0; i < users; i++) {
		char ip[32];
		snprintf(ip, sizeof(ip), "%s%d", srcpfx, 10 + i);
		us[i].id = i;
		us[i].seed = 12345 + i;
		us[i].src.sin_family = AF_INET;
		inet_pton(AF_INET, ip, &us[i].src.sin_addr);
		pthread_create(&th[i], NULL, user_main, &us[i]);
	}
	struct ures T = { 0 };
	for (int i = 0; i < users; i++) {
		pthread_join(th[i], NULL);
		struct ures *r = &us[i].r;
		T.bulk_bytes += r->bulk_bytes; T.web_bytes += r->web_bytes;
		T.web_done += r->web_done; T.web_fail += r->web_fail;
		T.vid_rx += r->vid_rx; T.vid_exp += r->vid_exp;
		T.voip_tx += r->voip_tx; T.voip_rx += r->voip_rx;
		T.dns_tx += r->dns_tx; T.dns_rx += r->dns_rx;
		merge(&T.web_small, &r->web_small); merge(&T.web_all, &r->web_all);
		merge(&T.voip, &r->voip); merge(&T.dns, &r->dns);
	}
	double secs = dur - warm;
	printf("{\"users\":%d,\"secs\":%.1f,\"bulk_mbps\":%.1f,\"web_mbps\":%.1f,"
	       "\"web_objs_per_s\":%.1f,\"web_fail\":%lu,",
	       users, secs, T.bulk_bytes * 8 / secs / 1e6, T.web_bytes * 8 / secs / 1e6,
	       T.web_done / secs, T.web_fail);
	pct("web_small", &T.web_small);
	pct("web_all", &T.web_all);
	pct("voip_rtt", &T.voip);
	pct("dns_rtt", &T.dns);
	printf("\"video_loss_pct\":%.3f,\"voip_loss_pct\":%.3f,\"dns_loss_pct\":%.3f,"
	       "\"video_mbps\":%.1f}\n",
	       T.vid_exp ? 100.0 * (1.0 - (double)T.vid_rx / T.vid_exp) : -1,
	       T.voip_tx ? 100.0 * (1.0 - (double)T.voip_rx / T.voip_tx) : -1,
	       T.dns_tx ? 100.0 * (1.0 - (double)T.dns_rx / T.dns_tx) : -1,
	       T.vid_rx * 1200.0 * 8 / secs / 1e6);
	return 0;
}

int main(int argc, char **argv)
{
	int c, is_srv = 0, users = 5, threads = 4;
	const char *host = NULL;
	while ((c = getopt(argc, argv, "sc:n:t:B:b:W:V:T:w:")) != -1) {
		switch (c) {
		case 's': is_srv = 1; break;
		case 'c': host = optarg; break;
		case 'n': users = atoi(optarg); break;
		case 't': dur = atoi(optarg); break;
		case 'B': srcpfx = optarg; break;
		case 'b': bulk_mbit = atoi(optarg); break;
		case 'W': web_loops = atoi(optarg); break;
		case 'V': video_mbit = atof(optarg); break;
		case 'T': threads = atoi(optarg); break;
		case 'w': warm = atoi(optarg); break;
		default: fprintf(stderr, "bad args\n"); return 1;
		}
	}
	signal(SIGPIPE, SIG_IGN);
	if (is_srv) return server(threads);
	if (!host) { fprintf(stderr, "need -s or -c host\n"); return 1; }
	return client(host, users);
}
