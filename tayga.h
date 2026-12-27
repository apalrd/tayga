/*
 *  tayga.h -- main header file
 *
 *  part of TAYGA <https://github.com/apalrd/tayga>
 *  Copyright (C) 2010  Nathan Lutchansky <lutchann@litech.org>
 *  Copyright (C) 2025  Andrew Palardy <andrew@apalrd.net>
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
 */
#ifndef __TAYGA_H__
#define __TAYGA_H__

#include <stdio.h>
#include <assert.h>
#include <stdalign.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <poll.h>
#include <fcntl.h>
#include <syslog.h>
#include <errno.h>
#include <time.h>
#include <stdarg.h>
#include <pthread.h>
#include "version.h"
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#if defined(__linux__)
#include <linux/if_tun.h>
#include <linux/if_ether.h>
#elif defined(__FreeBSD__)
#include <net/if_tun.h>
#include <netinet/if_ether.h>
#include <net/ethernet.h>
#include <sys/uio.h>
#else
#error "Could not find headers for platform"
#endif
#include "list.h"

#ifdef COVERAGE_TESTING
//for coverage testing
inline static void dummy()
{
	static volatile int temp;
	temp++;
	(void)temp;
}
#else
#define dummy()
#endif


#ifdef __linux__
#define	TUN_SET_PROTO(_pi, _af)			{ (_pi)->flags = 0; (_pi)->proto = htons(_af); }
#define	TUN_GET_PROTO(_pi)			ntohs((_pi)->proto)
#endif

#ifdef __FreeBSD__
#define s6_addr8  __u6_addr.__u6_addr8
#define s6_addr16 __u6_addr.__u6_addr16
#define s6_addr32 __u6_addr.__u6_addr32

struct tun_pi {
	int	proto;
};

#define ETH_P_IP AF_INET
#define	ETH_P_IPV6 AF_INET6
#define	TUN_SET_PROTO(_pi, _af)			{ (_pi)->proto = htonl(_af); }
#define	TUN_GET_PROTO(_pi)			ntohl((_pi)->proto)
#endif

/* Definitions which some platforms (cough glibc) lack but some include */
#ifndef ICMP6_DST_UNREACH_POLICY
#define ICMP6_DST_UNREACH_POLICY 5
#endif

#ifndef ICMP_PARAMPROB_ERRATPTR
#define ICMP_PARAMPROB_ERRATPTR 0
#endif

#ifndef IPTOS_DSCP_MASK
#define IPTOS_DSCP_MASK	0xfc
#endif

/* These ones are lacking in musl */
#ifndef IPV6_VERSION
#define IPV6_VERSION 0x60
#endif

#ifndef IPV6_VERSION_MASK
#define IPV6_VERSION_MASK 0xf0
#endif

/* Configuration knobs */

/* Number of seconds of silence before a map ages out of the cache */
#define CACHE_MAX_AGE		120

/* Number of seconds between cache ageing passes */
#define CACHE_CHECK_INTERVAL	5

/* Number of seconds between dynamic pool ageing passes */
#define POOL_CHECK_INTERVAL	45

/* Valid token delimiters in config file and dynamic map file */
#define DELIM		" \t\r\n"

/// Default configuration path
#ifndef TAYGA_CONF_PATH
#define TAYGA_CONF_PATH "/etc/tayga.conf"
#endif

/* Maximum number of threads (sizes thread pool array) */
#ifdef __linux__
#define MAX_WORKERS 64
#endif
#ifdef __FreeBSD__
#define MAX_WORKERS 0
#endif

/* Size of receive buffer(s) */
#define RECV_BUF_SIZE (65536+sizeof(struct tun_pi))

/* Protocol structures (verify that compiler is correct) */
static_assert(alignof(struct ip) <= 4,"Struct IP4 must be at most 4-byte aligned");
static_assert(sizeof(struct ip) == 20,"Struct IP4 must be 20 bytes long");
static_assert(alignof(struct ip6_hdr) <= 4,"Struct IP6 must be at most 4-byte aligned");
static_assert(sizeof(struct ip6_hdr) == 40,"Struct IP6 must be 40 bytes long");
static_assert(alignof(struct ip6_frag) <= 4,"Struct ip6_frag must be at most 4-byte aligned");
static_assert(sizeof(struct ip6_frag) == 8,"Struct ip6_frag must be 8 bytes long");



#define	WKPF	(htonl(0x0064ff9b))

/* Default source for translated ICMPv6 errors from unmappable sources (192.0.0.8) */
#define ICMP_UNMAPPED_SRC_DEFAULT (htonl(0xc0000008))
/* Magic value for `icmp-unmapped-src self`, resolved to ipv4-addr */
#define ICMP_UNMAPPED_SRC_SELF (htonl(0xffffffff))

/* Adjusting the MTU by 20 does not leave room for the IP6 fragmentation
   header, for fragments with the DF bit set.  Follow up with BEHAVE on this.

   (See http://www.ietf.org/mail-archive/web/behave/current/msg08499.html)
 */
#define MTU_ADJ		20u

/* Minimum MTU allowed by IPv6 */
#define MTU_MIN 1280

/* Maximum config arguments in parser */
#define MAX_ARGS 10


/* TAYGA data definitions */

/// Packet structure
struct pkt {
	struct ip *ip4;
	struct ip6_hdr *ip6;
	struct ip6_frag *ip6_frag;
	struct icmp6_hdr *icmp; /* Same header used for both IPv4 and IPv6 */
	uint8_t data_proto;
	uint8_t *data;
	uint32_t data_len;
	uint32_t header_len; /* inc IP hdr for v4 but excl IP hdr for v6 */
};

// Ensure that the data field has enough alignment for ip4 and ip6 structs
static_assert((offsetof(struct pkt, data) & (alignof(struct ip) - 1)) == 0,"Packet data must be aligned for IP4");
static_assert((offsetof(struct pkt, data) & (alignof(struct ip6_hdr) - 1)) == 0,"Packet data must be aligned for IP6");

/// Type of mapping in mapping list
enum {
	MAP_TYPE_STATIC,			//Static map
	MAP_TYPE_RFC6052,			//Map generated from RFC6052 prefix
	MAP_TYPE_DYNAMIC_POOL,		//Dynamic map pool without specific host mapping
	MAP_TYPE_DYNAMIC_HOST,		//Dynamic map host
	MAP_TYPE_MAX
};

/// String verson of mapping list above
#define MAP_TYPE_LIST {"STATIC","RFC6052","DYNAMIC_POOL","DYNAMIC_HOST","UNKNOWN"}

/// Mapping entry (IPv4)
struct map4 {
	struct in_addr addr;
	struct in_addr mask;
	int prefix_len;
	int type;
	struct list_head list; /* gcfg.map4_list */
};

/// Mapping entry (IPv6)
struct map6 {
	struct in6_addr addr;
	struct in6_addr mask;
	int prefix_len;
	int type;
	struct list_head list; /* gcfg.map6_list */
};

/// Origin of static mapping entry
enum {
	MAP_ORIGIN_SELF,			//Map is Tayga's own address
	MAP_ORIGIN_CONFFILE,		//Map originated from tayga.conf
	MAP_ORIGIN_MAPFILE,			//Map originated from map-file
	MAP_ORIGIN_MAX
};

/// String verson of origin above
#define MAP_ORIGIN_LIST {"SELF","CONF-FILE","MAP-FILE","UNKNOWN"}

/// Mapping entry (Static Maps)
struct map_static {
	struct map4 map4;
	struct map6 map6;
	int line_no;
	int origin;
};

/// Free addresses
struct free_addr {
	uint32_t addr; /* in-use address (host order) */
	uint32_t count; /* num of free addresses after addr */
	struct list_head list; /* list of struct free_addr */
};

/// Mapping entry (Dynamic Map)
struct map_dynamic {
	struct map4 map4;
	struct map6 map6;
	struct cache_entry *cache_entry;
	time_t last_use;
	struct list_head list; /* referenced by struct dynamic_pool */
	struct free_addr free;
};

static_assert(sizeof(time_t) == 8, "64-bit time_t is required");

/// Mapping entry (Dynamic Pool)
struct dynamic_pool {
	struct map4 map4;
	struct list_head mapped_list;  /* list of struct map_dynamic */
	struct list_head dormant_list; /* list of struct map_dynamic */
	struct list_head free_list;    /* list of struct free_addr */
	struct free_addr free_head;
};

/// IP Cache entry
struct cache_entry {
	struct in6_addr addr6;
	struct in_addr addr4;
	time_t last_use;
	uint32_t flags;
	uint16_t ip4_ident;
	struct list_head list;  /* gcfg.cache_active or gcfg.cache_pool */
	struct list_head hash4; /* gcfg.hash_table4 */
	struct list_head hash6; /* gcfg.hash_table6 */
};

/// IP Address or Route Entry (IPv4)
struct tun_ip4 {
	struct in_addr addr;
	int prefix_len;
	struct list_head list; /* gcfg.tun_ip4_list and gcfg.tun_rt4_list */
};

/// IP Address or Route Entry (IPv6)
struct tun_ip6 {
	struct in6_addr addr;
	int prefix_len;
	struct list_head list; /* gcfg.tun_ip6_list and gcfg.tun_rt6_list */
};

/// Cache flag bits
enum {
	CACHE_F_SEEN_4TO6	= (1<<0),
	CACHE_F_SEEN_6TO4	= (1<<1),
	CACHE_F_GEN_IDENT	= (1<<2),
	CACHE_F_REP_AGEOUT	= (1<<3),
};

/// UDP Checksum options
enum udp_cksum_mode {
	UDP_CKSUM_DROP,
	UDP_CKSUM_CALC,
	UDP_CKSUM_FWD
};

/// Flow label options (IPv4 to IPv6)
enum flow_label_mode {
	FLOW_LABEL_NONE,	//Always zero
	FLOW_LABEL_3TUPLE,	//Hash of src addr, dst addr, protocol
	FLOW_LABEL_5TUPLE	//3-tuple plus ports / ICMP identifier
};

/// DiffServ options (IPv4 TOS / IPv6 Traffic Class)
/// diffserv_4to6 / diffserv_6to4 hold DIFFSERV_COPY or a DSCP value 0-63
#define DIFFSERV_COPY	-1
#define DSCP_MAX		(IPTOS_DSCP_MASK >> 2)	//63

/// HalfSipHash-1-3 state, see addr_hash_init / addr_hash / addr_hash_final
struct addr_hash_state {
	uint32_t v[4];
	uint32_t len; /* bytes absorbed so far */
};

/// Configuration structure
struct config {
	// Tunnel parameters
	char tundev[IFNAMSIZ];
	int tun_fd;
	uint16_t mtu;
	int tun_up;
	int tun_backpressure;
	struct list_head tun_ip4_list;
	struct list_head tun_ip6_list;
	struct list_head tun_rt4_list;
	struct list_head tun_rt6_list;

	//Map paramters
	struct in_addr local_addr4;
	struct in_addr icmp_unmapped_src;
	struct in6_addr local_addr6;
	struct list_head map4_list;
	struct list_head map6_list;

	//Dynamic map parameters
	char data_dir[512];
	int dyn_min_lease;
	int dyn_max_lease;
	int max_commit_delay;
	struct dynamic_pool *dynamic_pool;

	//Reloadable map file parameters
	char map_file[512];

	//Cache
	int hash_bits;
	int cache_size;
	uint32_t rand[8];
	struct list_head cache_pool;
	struct cache_entry *cache_pool_begin;
	struct list_head cache_active;
	time_t last_cache_maint;
	struct list_head *hash_table4;
	struct list_head *hash_table6;
	time_t last_dynamic_maint;
	time_t last_map_write;
	int map_write_pending;

	//Other config parameters
	uint32_t ipv6_offlink_mtu;
	int wkpf_strict;
	int log_opts;
	enum udp_cksum_mode udp_cksum_mode;	
	enum flow_label_mode flow_label_mode;
	int diffserv_4to6;	//DIFFSERV_COPY or DSCP 0-63
	int diffserv_6to4;	//DIFFSERV_COPY or DSCP 0-63
	enum {
		LOG_TO_SYSLOG = 0,
		LOG_TO_STDOUT = 1,
		LOG_TO_JOURNAL = 2,
	} log_out;

	//Multiqueue related
	int workers;
	pthread_mutex_t cache_mutex;
	pthread_mutex_t map_mutex;
	pthread_t threads[MAX_WORKERS];
	int tun_fd_addl[MAX_WORKERS];
};

/// Logging flags
enum {
	LOG_OPT_REJECT = (1<<0),	//Packet was rejected
	LOG_OPT_DROP   = (1<<1),	//Packet was dropped
	LOG_OPT_ICMP   = (1<<2),	//Packet kicked back an ICMP for any reason
	LOG_OPT_SELF   = (1<<3),	//Packet was destined to ourselves
	LOG_OPT_DYN    = (1<<4),	//Events involving dynamic pool
	LOG_OPT_CONFIG = (1<<15),	//Log has been configured (used in conf file validation)
};

/// Packet error codes
enum {
	ERROR_NONE = 0,
	ERROR_REJECT = -1,
	ERROR_DROP = -2,
	ERROR_LOCAL = -3,
};


/* Macros and static functions */
#if defined(__BYTE_ORDER__) &&  __BYTE_ORDER__== __ORDER_BIG_ENDIAN__
#  define BIG_LITTLE(x, y) (x)
#elif defined(__BYTE_ORDER__) &&  __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#  define BIG_LITTLE(x, y) (y)
#elif defined(__BYTE_ORDER__) &&  __BYTE_ORDER__ == __ORDER_PDP_ENDIAN__
# error How did you compile Tayga on a PDP-endian machine?
#elif defined(__FreeBSD__)
# error Unsupported or Unknown byte order
#endif

/* Get a pointer to the object containing x, which is of type "type" and
 * embeds x as a field called "field" */
#define container_of(x, type, field) ({ \
		const typeof( ((type *)0)->field ) *__mptr = (x); \
		(type *)( (char *)__mptr - offsetof(type, field) );})

#define IN6_IS_IN_NET(addr,net,mask) \
		((net)->s6_addr32[0] == ((addr)->s6_addr32[0] & \
						(mask)->s6_addr32[0]) && \
		 (net)->s6_addr32[1] == ((addr)->s6_addr32[1] & \
			 			(mask)->s6_addr32[1]) && \
		 (net)->s6_addr32[2] == ((addr)->s6_addr32[2] & \
			 			(mask)->s6_addr32[2]) && \
		 (net)->s6_addr32[3] == ((addr)->s6_addr32[3] & \
			 			(mask)->s6_addr32[3]))


/* TAYGA function prototypes */
extern struct config gcfg;
extern time_t now;

/* addrmap.c */
int validate_ip4_addr(const struct in_addr *a);
int validate_ip6_addr(const struct in6_addr *a);
int is_private_ip4_addr(const struct in_addr *a);
int calc_ip4_mask(struct in_addr *mask, const struct in_addr *addr, int len);
int calc_ip6_mask(struct in6_addr *mask, const struct in6_addr *addr, int len);
void create_cache(void);
int insert_map4(struct map4 *m, struct map4 **conflict);
int insert_map6(struct map6 *m, struct map6 **conflict);
struct map4 *find_map4(const struct in_addr *addr4);
struct map6 *find_map6(const struct in6_addr *addr6);
int append_to_prefix(struct in6_addr *addr6, const struct in_addr *addr4,
		const struct in6_addr *prefix, int prefix_len);
int map_ip4_to_ip6(struct in6_addr *addr6, const struct in_addr *addr4);
int map_ip6_to_ip4(struct in_addr *addr4, const struct in6_addr *addr6, int dyn_alloc);
void addr_hash_init(struct addr_hash_state *s);
void addr_hash(struct addr_hash_state *s, uint32_t m);
uint32_t addr_hash_final(const struct addr_hash_state *s);
void addrmap_maint(void);
int addrmap_reload(void);

/* conffile.c */
int config_init(void);
int config_read(char *conffile);
int config_validate(void);

/* dynamic.c */
struct map6 *assign_dynamic(const struct in6_addr *addr6);
void load_dynamic(struct dynamic_pool *pool);
void dynamic_maint(struct dynamic_pool *pool, int shutdown);

/* nat64.c */
void handle_ip4(struct pkt *p);
void handle_ip6(struct pkt *p);

/* log.c */
#define STRINGIFY_IMPL(x) #x
#define STRINGIFY(x) STRINGIFY_IMPL(x)
#define slog(prio, ...) slog_impl(prio, "CODE_FILE=" __FILE__, "CODE_LINE=" STRINGIFY(__LINE__), __func__, __VA_ARGS__)
void slog_impl(int priority, const char *file, const char *line, const char *func, const char *format, ...);
int notify(const char *msg);
int journal_init(const char *progname);
void journal_cleanup(void);
int journal_printv_with_location(
        int priority, const char *file, const char *line, const char *func,
        const char *format, va_list ap);

/* tun.c */
int tun_setup(int do_mktun, int do_rmtun);
int set_nonblock(int fd);
void tun_read(uint8_t * recv_buf,int tun_fd);


#endif /* #ifndef __TAYGA_H__ */