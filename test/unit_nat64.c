/*
 *  unit_nat64.c - Unit / fuzz test for nat64.c (handle_ip4, handle_ip6)
 *
 *  part of TAYGA <https://github.com/apalrd/tayga>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  Strategy
 *  --------
 *  handle_ip4 / handle_ip6 are called exactly the way tun_read() calls them:
 *    - struct pkt zeroed, only ->data and ->data_len set
 *    - data == recv_buf + sizeof(struct tun_pi), data_len in [0, 65535]
 *    - recv_buf is malloc-aligned, so data is 4-byte aligned
 *  Output is captured from gcfg.tun_fd (a SOCK_DGRAM socketpair, one datagram
 *  per writev()) and every emitted packet is sanity checked.
 *
 *  Memory safety: by default each packet lives in a heap block of EXACTLY
 *  sizeof(tun_pi)+len bytes, so AddressSanitizer flags any read/write outside
 *  the packet.  (-b switches to a full RECV_BUF_SIZE buffer like tun_read.)
 *
 *  Because MC/DC depends on configuration (log_opts, udp_cksum_mode, mtu,
 *  prefix length, ...), the same generator is run under several scenarios.
 *
 *  Usage: unit_nat64 [-s seed] [-n iters_per_scenario] [-S scenario]
 *                    [-b] [-v] [-r replayfile]
 *  Replay file format: 1 byte (4 or 6) followed by the raw packet.
 *  Failures write crash-<n>.bin in that format.
 */

#include "test/unit.h"
#include "tayga.h"
#include <signal.h>

/* handle_ip4 / handle_ip6 reach dynamic maps through addrmap.c only
 * We do not need this for the purposes of this test, so return null
 */
struct map6 *assign_dynamic(const struct in6_addr *addr6) {
    (void)addr6;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Scenarios                                                          */
/* ------------------------------------------------------------------ */
struct scenario {
    const char *name;
    const char *conf;
    uint16_t mtu;
};

#define COMMON \
    "tun-device nat64\n" \
    "ipv4-addr 192.168.255.1\n" \
    "map 192.168.5.42 2001:db8:1:4444::1\n" \
    "map 192.168.6.0/24 2001:db8:1:4445::/120\n"
#define LOGALL "log drop reject icmp self dyn\n"

static const struct scenario scenarios[] = {
    {"wkp /96, drop-zero-udp, all logging",
        COMMON "prefix 64:ff9b::/96\nwkpf-strict no\nudp-cksum-mode drop\n" LOGALL, 1500},
    {"wkp /96, calc-zero-udp, no logging, mtu 1280, flow-label 5tuple",
        COMMON "prefix 64:ff9b::/96\nwkpf-strict no\nudp-cksum-mode calc\nflow-label 5tuple\n", 1280},
    {"3fff:6464::/96, fwd-zero-udp, all logging, mtu 9000",
        COMMON "prefix 3fff:6464::/96\nipv6-addr 2001:db8:ffff::1\nudp-cksum-mode fwd\n" LOGALL, 9000},
    {"/64 prefix, calc, offlink-mtu 1280, flow-label 3tuple",
        COMMON "prefix 3fff:6464::/64\nipv6-addr 2001:db8:ffff::1\nudp-cksum-mode calc\nofflink-mtu 1280\nflow-label 3tuple\n" LOGALL, 1500},
    {"/56 prefix, drop, mtu 1400",
        COMMON "prefix 3fff:6464::/56\nipv6-addr 2001:db8:ffff::1\nudp-cksum-mode drop\nofflink-mtu 1500\n", 1400},
    {"/48 prefix, fwd, all logging",
        COMMON "prefix 3fff:6464::/48\nipv6-addr 2001:db8:ffff::1\nudp-cksum-mode fwd\n" LOGALL, 1500},
    {"/40 prefix, calc, mtu 65535",
        COMMON "prefix 3fff:6464::/40\nipv6-addr 2001:db8:ffff::1\nudp-cksum-mode calc\n", 65535},
    {"/32 prefix, drop, all logging, mtu 1280",
        COMMON "prefix 3fff:6464::/32\nipv6-addr 2001:db8:ffff::1\nudp-cksum-mode drop\nofflink-mtu 1500\n" LOGALL, 1280},
    {"no prefix (static maps only), calc, all logging",
        COMMON "ipv6-addr 2001:db8:ffff::1\nudp-cksum-mode calc\n" LOGALL, 1500},
};
#define NSCEN ((int)(sizeof(scenarios) / sizeof(scenarios[0])))

/* ------------------------------------------------------------------ */
/* RNG (xorshift64*), re-seeded per iteration so one iteration can be  */
/* reproduced with -s SEED -S scen with the same iteration count.      */
/* ------------------------------------------------------------------ */
static uint64_t rng_s = 1;
static uint32_t rnd(void) {
    rng_s ^= rng_s >> 12; rng_s ^= rng_s << 25; rng_s ^= rng_s >> 27;
    return (uint32_t)((rng_s * 0x2545F4914F6CDD1DULL) >> 32);
}
static uint32_t rndn(uint32_t n) { return n ? rnd() % n : 0; }
static int chance(int pct) { return (int)rndn(100) < pct; }
static void reseed(uint64_t s) { rng_s = s * 0x9E3779B97F4A7C15ULL + 0x1234567ULL; if (!rng_s) rng_s = 1; rnd(); rnd(); }
#define PICK(a) ((a)[rndn(sizeof(a) / sizeof((a)[0]))])

/* ------------------------------------------------------------------ */
/* Byte writer                                                        */
/* ------------------------------------------------------------------ */
struct w { uint8_t *b; size_t cap, n; };
static void w8(struct w *w, uint32_t v) { if (w->n < w->cap) w->b[w->n++] = (uint8_t)v; }
static void w16(struct w *w, uint32_t v) { w8(w, v >> 8); w8(w, v); }
static void w32(struct w *w, uint32_t v) { w16(w, v >> 16); w16(w, v); }
static void wcopy(struct w *w, const void *s, size_t n) { const uint8_t *p = s; while (n--) w8(w, *p++); }
static void wrand(struct w *w, size_t n) { while (n--) w8(w, rnd()); }
static void set16(uint8_t *b, size_t off, uint16_t v) { b[off] = v >> 8; b[off + 1] = (uint8_t)v; }

static uint32_t csum_add(uint32_t s, const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) s += (uint32_t)(p[n - 1] << 8);
    return s;
}
static uint16_t csum_fin(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* ------------------------------------------------------------------ */
/* Address pools (rebuilt per scenario from the live configuration)   */
/* ------------------------------------------------------------------ */
#define POOL_MAX 64
static uint8_t pool4[POOL_MAX][4]; static int npool4;
static uint8_t pool6[POOL_MAX][16]; static int npool6;

static void add4(uint32_t host_order) {
    if (npool4 < POOL_MAX) {
        uint32_t n = htonl(host_order);
        memcpy(pool4[npool4++], &n, 4);
    }
}
static void add6(const struct in6_addr *a) {
    if (npool6 < POOL_MAX) memcpy(pool6[npool6++], a, 16);
}

static void build_pools(void) {
    static const uint32_t v4[] = {
        0xc0a8ff01, 0xc0a8ff02, 0xc0a8052a, 0xc0a80501, 0xc0a80605, 0xc0a806ff,
        0x0a000001, 0x08080808, 0x7f000001, 0x00000000, 0xffffffff, 0xe0000001,
        0xa9fe0001, 0xc0000200, 0xc6336401, 0xac100001, 0x64400001, 0xf0000001,
    };
    unsigned i;
    struct in6_addr a6, t6;
    struct in_addr a4;

    npool4 = npool6 = 0;
    for (i = 0; i < sizeof(v4) / sizeof(v4[0]); i++) add4(v4[i]);

    /* IPv6 side: our own address, translations of every v4 pool addr,
     * explicit static maps, special addresses */
    add6(&gcfg.local_addr6);
    for (i = 0; i < (unsigned)npool4; i++) {
        memcpy(&a4, pool4[i], 4);
        memset(&a6, 0, sizeof(a6));
        if (map_ip4_to_ip6(&a6, &a4) == 0) add6(&a6);
    }
    inet_pton(AF_INET6, "2001:db8:1:4444::1", &t6); add6(&t6);
    inet_pton(AF_INET6, "2001:db8:1:4445::5", &t6); add6(&t6);
    inet_pton(AF_INET6, "2001:db8:1:4445::ff", &t6); add6(&t6);
    inet_pton(AF_INET6, "64:ff9b::c0a8:ff01", &t6); add6(&t6);
    inet_pton(AF_INET6, "64:ff9b::808:808", &t6); add6(&t6);
    inet_pton(AF_INET6, "2001:db8:ffff::2", &t6); add6(&t6);
    inet_pton(AF_INET6, "::1", &t6); add6(&t6);
    inet_pton(AF_INET6, "::", &t6); add6(&t6);
    inet_pton(AF_INET6, "fe80::1", &t6); add6(&t6);
    inet_pton(AF_INET6, "ff02::1", &t6); add6(&t6);
    inet_pton(AF_INET6, "fd00::1234", &t6); add6(&t6);
    /* prefix + arbitrary v4, including nonzero u-octet bytes */
    for (i = 0; i < 6; i++) {
        t6 = gcfg.local_addr6;
        t6.s6_addr32[3] = rnd();
        t6.s6_addr32[2] = rnd() & (i & 1 ? 0xffffffff : 0xffffff00);
        add6(&t6);
    }
}

static const uint8_t *pick4(void) {
    static uint8_t r[4];
    if (chance(8)) { uint32_t v = rnd(); memcpy(r, &v, 4); return r; }
    return pool4[rndn(npool4)];
}
static const uint8_t *pick6(void) {
    static uint8_t r[16];
    if (chance(8)) { uint32_t v; int i; for (i = 0; i < 4; i++) { v = rnd(); memcpy(r + 4 * i, &v, 4); } return r; }
    return pool6[rndn(npool6)];
}

/* ------------------------------------------------------------------ */
/* Packet generators                                                  */
/* ------------------------------------------------------------------ */
static size_t gen_ip4(uint8_t *out, size_t cap, int depth);
static size_t gen_ip6(uint8_t *out, size_t cap, int depth);

static uint32_t pick_mtu_word(void) {
    static const uint32_t m[] = {0, 1, 68, 69, 296, 508, 576, 1006, 1007, 1279, 1280, 1281, 1400, 1480, 1492,
        1500, 2002, 4352, 8166, 9000, 17914, 32000, 65535};
    return chance(80) ? PICK(m) : rnd();
}

/* Embedded (ICMP error) payload: valid inner packet, truncated inner packet or junk */
static void gen_embedded(struct w *w, int v6, int depth) {
    uint8_t tmp[1600];
    size_t n = 0;
    if (depth < 2 && chance(75))
        n = v6 ? gen_ip6(tmp, sizeof(tmp), depth + 1) : gen_ip4(tmp, sizeof(tmp), depth + 1);
    if (n && chance(30)) n = rndn((uint32_t)n + 1);
    if (!n) { wrand(w, rndn(100)); return; }
    wcopy(w, tmp, n);
}

/* L4 payload.  fam: 4 or 6.  src/dst used for pseudo-header checksums. */
static void gen_l4(struct w *w, int fam, uint8_t proto,
        const uint8_t *src, const uint8_t *dst, int depth) {
    uint8_t *start = w->b + w->n;
    size_t off = w->n, len, i;
    int good = chance(90);
    int alen = fam == 4 ? 4 : 16;

    switch (proto) {
    case IPPROTO_ICMP: case IPPROTO_ICMPV6: {
        static const uint8_t t4[] = {0, 8, 3, 3, 3, 11, 12, 4, 5, 13, 9, 18};
        static const uint8_t t6[] = {128, 129, 1, 1, 2, 3, 4, 4, 133, 135, 137, 0, 255};
        uint8_t type = chance(90) ? (fam == 4 ? PICK(t4) : PICK(t6)) : (uint8_t)rnd();
        uint8_t code = chance(40) ? 0 : (uint8_t)(chance(90) ? rndn(16) : rnd());
        int echo = fam == 4 ? (type == 0 || type == 8) : (type == 128 || type == 129);
        int err = fam == 4 ? (type == 3 || type == 11 || type == 12 || type == 4 || type == 5)
                           : (type >= 1 && type <= 4);
        w8(w, type); w8(w, code); w16(w, 0);
        if (echo) { w16(w, rnd()); w16(w, rnd()); wrand(w, chance(5) ? rndn(2000) : rndn(64)); }
        else if (err) {
            uint32_t k = rndn(100), word;
            if (k < 30) word = fam == 6 ? rndn(48) : (rndn(24) << 24);   /* param-problem pointer */
            else if (k < 65) word = pick_mtu_word();
            else if (k < 90) word = rnd() & 0xff000000;
            else word = rnd();
            w32(w, word); gen_embedded(w, fam == 6, depth);
        }
        else { w32(w, rnd()); wrand(w, rndn(32)); }
        break;
    }
    case IPPROTO_UDP: {
        size_t n = chance(5) ? rndn(1500) : rndn(100);
        w16(w, rnd()); w16(w, rnd());
        w16(w, good ? (uint32_t)(8 + n) : rnd());
        w16(w, 0);
        wrand(w, n);
        break;
    }
    case IPPROTO_TCP: {
        w16(w, rnd()); w16(w, rnd()); w32(w, rnd()); w32(w, rnd());
        w8(w, good ? 0x50 : rnd()); w8(w, rnd()); w16(w, rnd());
        w16(w, 0); w16(w, rnd());
        wrand(w, rndn(60));
        break;
    }
    default:
        wrand(w, rndn(64));
        return;
    }
    len = w->n - off;
    /* checksum: valid (mostly), zero (UDP, 10%), or random */
    {
        size_t coff = proto == 17 ? 6 : proto == 6 ? 16 : 2;
        uint32_t s = 0;
        uint16_t c;
        if (len < coff + 2) return;
        if (proto == 1) {
            c = csum_fin(csum_add(0, start, len));
        } else {
            uint8_t ph[2];
            s = csum_add(0, src, alen);
            s = csum_add(s, dst, alen);
            ph[0] = len >> 8; ph[1] = (uint8_t)len;
            s = csum_add(s, ph, 2);
            s += proto;
            s = csum_add(s, start, len);
            c = csum_fin(s);
            if (proto == 17 && c == 0) c = 0xffff;
        }
        (void)i;
        if (proto == 17 && chance(12)) c = 0;
        else if (!chance(92)) c = (uint16_t)rnd();
        set16(start, coff, c);
    }
}

static size_t gen_ip4(uint8_t *out, size_t cap, int depth) {
    struct w w = {out, cap, 0};
    static const uint8_t ttl[] = {0, 1, 2, 64, 255, 3};
    static const uint16_t fo[] = {0x4000, 0x4000, 0, 0, 0x2000, 0x2000 | 0x0010, 0x0020, 0x4000 | 0x0001};
    uint8_t proto = chance(90) ? (uint8_t)(chance(40) ? 1 : chance(55) ? 17 : chance(50) ? 6 : 58) : (uint8_t)rnd();
    uint8_t ihl = chance(90) ? 5 : (uint8_t)rndn(16);
    uint8_t src[4], dst[4];
    size_t hlen = (ihl > 5 ? ihl : 5) * 4u, total, i;

    memcpy(src, pick4(), 4); memcpy(dst, pick4(), 4);
    w8(&w, ((chance(96) ? 4 : rndn(16)) << 4) | ihl);
    w8(&w, rnd());
    w16(&w, 0);
    w16(&w, rnd());
    w16(&w, chance(85) ? PICK(fo) : rnd());
    w8(&w, chance(85) ? PICK(ttl) : rnd());
    w8(&w, proto);
    w16(&w, 0);
    wcopy(&w, src, 4); wcopy(&w, dst, 4);
    wrand(&w, hlen - 20);
    gen_l4(&w, 4, proto, src, dst, depth);

    total = w.n;
    if (chance(90)) set16(out, 2, (uint16_t)total);
    else { uint16_t t[] = {0, 1, 19, 20, (uint16_t)(total + 1), (uint16_t)(total - 1), 0xffff}; set16(out, 2, chance(80) ? PICK(t) : (uint16_t)rnd()); }
    {
        uint16_t c = csum_fin(csum_add(0, out, hlen < total ? hlen : total));
        if (!chance(93)) c = (uint16_t)rnd();
        set16(out, 10, c);
    }
    (void)i;
    return total;
}

static size_t gen_ip6(uint8_t *out, size_t cap, int depth) {
    struct w w = {out, cap, 0};
    static const uint8_t ext_t[] = {0, 43, 60, 44, 44, 51, 135};
    static const uint8_t hl[] = {0, 1, 255, 64, 2, 3};
    uint8_t proto = chance(90) ? (uint8_t)(chance(40) ? 58 : chance(55) ? 17 : chance(50) ? 6 : 1) : (uint8_t)rnd();
    int next = chance(70) ? 0 : 1 + (int)rndn(4);
    uint8_t chain[5];
    uint8_t src[16], dst[16];
    int i;
    size_t total, plen_off = 4;

    memcpy(src, pick6(), 16); memcpy(dst, pick6(), 16);
    for (i = 0; i < next; i++) chain[i] = chance(92) ? PICK(ext_t) : (uint8_t)rnd();
    w32(&w, ((chance(97) ? 6u : rndn(16)) << 28) | (rnd() & 0x0fffffff));
    w16(&w, 0);
    w8(&w, next ? chain[0] : proto);
    w8(&w, chance(85) ? PICK(hl) : rnd());
    wcopy(&w, src, 16); wcopy(&w, dst, 16);
    for (i = 0; i < next; i++) {
        uint8_t nh = i + 1 < next ? chain[i + 1] : proto;
        w8(&w, nh);
        if (chain[i] == 44) {
            static const uint16_t fo[] = {0x0000, 0x0001, 0x0009, 0x0008, 0x1000, 0xfff8, 0xfff9, 0x0003};
            w8(&w, chance(95) ? 0 : rnd());
            w16(&w, chance(85) ? PICK(fo) : rnd());
            w32(&w, rnd());
        } else {
            uint8_t l = chance(85) ? (uint8_t)rndn(3) : (uint8_t)rnd();
            w8(&w, l);
            wrand(&w, 6 + 8u * (l > 3 && chance(80) ? 3 : l));
        }
    }
    gen_l4(&w, 6, proto, src, dst, depth);

    total = w.n;
    if (chance(90)) set16(out, plen_off, (uint16_t)(total - 40));
    else { uint16_t t[] = {0, 1, 8, 40, (uint16_t)(total), (uint16_t)(total - 39), 0xffff}; set16(out, plen_off, chance(80) ? PICK(t) : (uint16_t)rnd()); }
    return total;
}

/* Byte-level mutation after generation */
static size_t mutate(uint8_t *b, size_t n, size_t cap) {
    int k = 1 + (int)rndn(4);
    static const uint8_t special[] = {0x00, 0xff, 0x7f, 0x80, 0x01, 0x40, 0x45, 0x60};
    static const size_t cut[] = {0, 1, 2, 3, 4, 7, 8, 9, 19, 20, 21, 27, 28, 29, 39, 40, 41, 47, 48, 49, 59, 60};
    while (k--) {
        switch (rndn(5)) {
        case 0: if (n) b[rndn((uint32_t)n)] ^= 1u << rndn(8); break;
        case 1: if (n) b[rndn((uint32_t)n)] = PICK(special); break;
        case 2: if (n) { size_t c = chance(70) ? PICK(cut) : rndn((uint32_t)n + 1); if (c < n) n = c; } break;
        case 3: { size_t a = rndn(40); while (a-- && n < cap) b[n++] = (uint8_t)rnd(); } break;
        case 4: if (n > 1) { size_t i = rndn((uint32_t)n); size_t j = rndn((uint32_t)n); uint8_t t = b[i]; b[i] = b[j]; b[j] = t; } break;
        }
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* Output capture + checks                                            */
/* ------------------------------------------------------------------ */
static int sv[2] = {-1, -1};
static uint8_t outbuf[RECV_BUF_SIZE + 64];
static int out_pkts;
static int verbose;
/* Copy of the start of the last IPv6 packet emitted (for directed checks) */
static uint8_t last6[128];
static size_t last6_len;

static void check_output(const uint8_t *b, size_t len) {
    const struct tun_pi *pi = (const struct tun_pi *)b;
    const uint8_t *ip = b + sizeof(struct tun_pi);
    size_t n;
    if (len < sizeof(struct tun_pi)) { expect(0, "output shorter than tun_pi"); return; }
    n = len - sizeof(struct tun_pi);
    switch (TUN_GET_PROTO(pi)) {
    case ETH_P_IP: {
        size_t ihl;
        if (n < 20) { expect(0, "output v4 shorter than header"); return; }
        ihl = (ip[0] & 0xf) * 4u;
        expect((ip[0] >> 4) == 4, "output v4 version");
        expect(ihl >= 20 && ihl <= n, "output v4 ihl");
        expect(((ip[2] << 8) | ip[3]) == (int)n, "output v4 total length == datagram");
        if (ihl >= 20 && ihl <= n)
            expect(csum_fin(csum_add(0, ip, ihl)) == 0, "output v4 header checksum");
        break;
    }
    case ETH_P_IPV6:
        if (n < 40) { expect(0, "output v6 shorter than header"); return; }
        expect((ip[0] >> 4) == 6, "output v6 version");
        expect(((ip[4] << 8) | ip[5]) == (int)(n - 40), "output v6 payload length == datagram");
        if (gcfg.flow_label_mode == FLOW_LABEL_NONE)
            expect(((ip[1] & 0xf) | ip[2] | ip[3]) == 0, "output v6 flow label zero when disabled");
        last6_len = n < sizeof(last6) ? n : sizeof(last6);
        memcpy(last6, ip, last6_len);
        break;
    default:
        expect(0, "output has unknown protocol");
    }
}

static void drain(void) {
    for (;;) {
        ssize_t r = recv(sv[1], outbuf, sizeof(outbuf), MSG_DONTWAIT);
        if (r < 0) break;
        out_pkts++;
        check_output(outbuf, (size_t)r);
    }
}

/* ------------------------------------------------------------------ */
/* Crash capture so a failing packet can be replayed with -r          */
/* ------------------------------------------------------------------ */
static const uint8_t *inflight; static size_t inflight_len; static int inflight_ver;
static volatile int crash_n;
static void crash_handler(int sig) {
    char name[] = "crash-0.bin";
    int fd;
    (void)sig;
    name[6] = (char)('0' + (crash_n++ % 10));
    fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        uint8_t v = (uint8_t)inflight_ver;
        if (write(fd, &v, 1) < 0) {}
        if (inflight && write(fd, inflight, inflight_len) < 0) {}
        close(fd);
    }
    (void)!write(2, "FATAL: packet saved to crash-N.bin (replay with -r)\n", 52);
    signal(sig, SIG_DFL);
    raise(sig);
}

/* ------------------------------------------------------------------ */
/* Run one packet through the real entry points                       */
/* ------------------------------------------------------------------ */
static int full_buffer;
static uint8_t *fullbuf;

static void run_packet(int ver, const uint8_t *pkt, size_t len) {
    struct pkt pbuf, *p = &pbuf;
    uint8_t *rb;
    struct tun_pi *pi;

    if (len > RECV_BUF_SIZE - sizeof(struct tun_pi) - 1) len = RECV_BUF_SIZE - sizeof(struct tun_pi) - 1;

    if (full_buffer) {
        rb = fullbuf;
        memset(rb, 0xA5, RECV_BUF_SIZE);
    } else {
        rb = malloc(sizeof(struct tun_pi) + len);   /* exact size: ASan sees any overrun */
        if (!rb) abort();
    }
    pi = (struct tun_pi *)rb;
    TUN_SET_PROTO(pi, ver == 4 ? ETH_P_IP : ETH_P_IPV6);
    memcpy(rb + sizeof(struct tun_pi), pkt, len);

    /* identical to tun_read() */
    memset(p, 0, sizeof(struct pkt));
    p->data = rb + sizeof(struct tun_pi);
    p->data_len = (uint32_t)len;

    inflight = pkt; inflight_len = len; inflight_ver = ver;
    if (ver == 4) handle_ip4(p); else handle_ip6(p);
    inflight = NULL;

    if (!full_buffer) free(rb);
    drain();
}

/* ------------------------------------------------------------------ */
/* Scenario setup                                                     */
/* ------------------------------------------------------------------ */
static int setup_scenario(const struct scenario *sc) {
    const char *conf = "unit_nat64.conf";
    FILE *f = fopen(conf, "w");
    if (!f) { expect(0, "fopen conf"); return -1; }
    fputs(sc->conf, f);
    fclose(f);

    config_init();
    if (config_read((char *)conf)) { printf("scenario '%s': config_read failed\n", sc->name); expect(0, "config_read"); return -1; }
    if (config_validate()) { printf("scenario '%s': config_validate failed\n", sc->name); expect(0, "config_validate"); return -1; }
    if (gcfg.cache_size) create_cache();

    gcfg.mtu = sc->mtu;          /* normally learned in tun_setup() */
    gcfg.tun_fd = sv[0];
    {
        int i;
        for (i = 0; i < MAX_WORKERS; i++) gcfg.tun_fd_addl[i] = sv[0];
    }
    build_pools();
    return 0;
}

/* A few hand-written edge vectors (always run, in addition to fuzzing) */
static void directed(void) {
    uint8_t z[80];
    size_t n;
    memset(z, 0, sizeof(z));
    for (n = 0; n <= sizeof(z); n++) { run_packet(4, z, n); run_packet(6, z, n); }
    z[0] = 0x45; for (n = 0; n <= sizeof(z); n++) run_packet(4, z, n);
    z[0] = 0x60; for (n = 0; n <= sizeof(z); n++) run_packet(6, z, n);
}

static void fuzz(int sc_idx, uint64_t seed, long iters) {
    static uint8_t gb[70000];
    long it;
    for (it = 0; it < iters; it++) {
        int ver = (it & 1) ? 6 : 4;
        size_t n;
        reseed(seed + (uint64_t)sc_idx * 1000003ULL + (uint64_t)it);
        n = ver == 4 ? gen_ip4(gb, 65535, 0) : gen_ip6(gb, 65535, 0);
        if (chance(35)) n = mutate(gb, n, 65535);
        if (chance(2)) { n = rndn(65536); wrand(&(struct w){gb, 65535, 0}, 0); { size_t i; for (i = 0; i < n && i < 65535; i++) gb[i] = (uint8_t)rnd(); if (n > 65535) n = 65535; } }
        gcfg.tun_fd = chance(3) ? -1 : sv[0];     /* exercise writev() error paths */
        if (it % 8 == 0) now += rndn(3) ? 1 : (time_t)rndn(300);
        run_packet(ver, gb, n);
    }
}

static int replay(const char *path) {
    static uint8_t buf[70000];
    FILE *f = fopen(path, "rb");
    size_t n;
    int s;
    if (!f) { perror(path); return 1; }
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n < 1) return 1;
    for (s = 0; s < NSCEN; s++) {
        if (setup_scenario(&scenarios[s])) continue;
        run_packet(buf[0] == 6 ? 6 : 4, buf + 1, n - 1);
    }
    return overall();
}

int main(int argc, char **argv) {
    uint64_t seed = 12345;
    long iters = 20000;
    int only = -1, opt, s;
    const char *rfile = NULL;

    while ((opt = getopt(argc, argv, "s:n:S:bvr:q")) != -1) {
        switch (opt) {
        case 's': seed = strtoull(optarg, NULL, 0); break;
        case 'n': iters = atol(optarg); break;
        case 'S': only = atoi(optarg); break;
        case 'b': full_buffer = 1; break;
        case 'v': verbose = 1; break;
        case 'q': print_fail_only = 1; break;
        case 'r': rfile = optarg; break;
        default: fprintf(stderr, "usage: %s [-s seed] [-n iters] [-S scenario] [-b] [-v] [-q] [-r file]\n", argv[0]); return 2;
        }
    }

    signal(SIGABRT, crash_handler); signal(SIGSEGV, crash_handler); signal(SIGFPE, crash_handler);
    print_slog = 0;
    now = time(NULL);
    setenv("STATE_DIRECTORY", "/tmp", 1);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)) { perror("socketpair"); return 2; }
    {
        int sz = 1 << 21;
        setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
        setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    }
    fullbuf = malloc(RECV_BUF_SIZE);
    if (!fullbuf) return 2;

    if (rfile) return replay(rfile);

    printf("TEST CASES FOR NAT64 (seed %llu, %ld iterations x %d scenarios)\n",
           (unsigned long long)seed, iters, NSCEN);
    for (s = 0; s < NSCEN; s++) {
        if (only >= 0 && s != only) continue;
        printf("TEST CASE: scenario %d: %s\n", s, scenarios[s].name);
        if (setup_scenario(&scenarios[s])) continue;
        out_pkts = 0; has_slogged = 0;
        directed();
        fuzz(s, seed, iters);
        if (verbose) printf("  scenario %d: %d packets emitted, %d log lines\n", s, out_pkts, has_slogged);
        /* sanity: the generator must actually reach the translation paths */
        expect(out_pkts > iters / 10, "fuzzer produced translated/ICMP output");
        if (scenarios[s].conf && strstr(scenarios[s].conf, "log drop")) expect(has_slogged > 0, "logging path reached");
        test_reset();
    }
    return overall();
}