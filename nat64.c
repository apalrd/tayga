/*
 *  nat64.c -- IPv4/IPv6 header rewriting routines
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

#include "tayga.h"
#include <netinet/udp.h>

/* Protocol headers */
struct ip6_data {
    struct tun_pi pi;
    struct ip6_hdr ip6;
    struct ip6_frag ip6_frag;
};

struct ip6_icmp {
    struct tun_pi pi;
    struct ip6_hdr ip6;
    struct icmp6_hdr icmp;
};

struct ip6_error {
    struct tun_pi pi;
    struct ip6_hdr ip6;
    struct icmp6_hdr icmp;
    struct ip6_hdr ip6_em;
};

struct ip4_data {
    struct tun_pi pi;
    struct ip ip4;
};

struct ip4_icmp {
    struct tun_pi pi;
    struct ip ip4;
    struct icmp6_hdr icmp;
};

struct ip4_error {
    struct tun_pi pi;
    struct ip ip4;
    struct icmp6_hdr icmp;
    struct ip ip4_em;
};

/**
 * @brief Print an IPv4 packet to the log
 *
 * @param err Bitmask of LOG_OPT to report this packet
 * @param p   struct pkt which encountered the error
 * @param msg string message to include in the log
 */
static void log_pkt4(int err, struct pkt *p, const char *msg)
{
	const char * type = "";
	if	   (gcfg.log_opts & err & LOG_OPT_SELF) 	type = "SELF";
	else if(gcfg.log_opts & err & LOG_OPT_DROP) 	type = "DROP";
	else if(gcfg.log_opts & err & LOG_OPT_REJECT) 	type = "REJECT";
	else if(gcfg.log_opts & err & LOG_OPT_ICMP) 	type = "ICMP";
	else return;

	/* Convert the src / dest IPv4 to strings */
	char saddr[INET_ADDRSTRLEN],daddr[INET_ADDRSTRLEN];
	const char * ret;
	ret = inet_ntop(AF_INET,&p->ip4->ip_src,saddr,sizeof(saddr));
	if(!ret) {
		/* ntop got an error */
		sprintf(saddr,"ERROR:%d",errno);
	}
	ret = inet_ntop(AF_INET,&p->ip4->ip_dst,daddr,sizeof(daddr));
	if(!ret) {
		/* ntop got an error */
		sprintf(daddr,"ERROR:%d",errno);
	}
	/* Build final string */
	int sev = LOG_INFO;
	if(err & (LOG_OPT_DROP | LOG_OPT_REJECT)) sev = LOG_NOTICE;
	slog(sev,"%s: [v4] [%s]->[%s] (%d bytes) (proto %d) %s\n",
		type, saddr, daddr, (p->header_len + p->data_len),p->data_proto,msg);
}

/**
 * @brief Print an IPv6 packet to the log
 *
 * @param err Bitmask of LOG_OPT to report this packet
 * @param p   struct pkt which encountered the error
 * @param msg string message to include in the log
 */
static void log_pkt6(int err, struct pkt *p, const char *msg)
{
	const char * type = "";
	if	   (gcfg.log_opts & err & LOG_OPT_SELF) 	type = "SELF";
	else if(gcfg.log_opts & err & LOG_OPT_DROP) 	type = "DROP";
	else if(gcfg.log_opts & err & LOG_OPT_REJECT) 	type = "REJECT";
	else if(gcfg.log_opts & err & LOG_OPT_ICMP) 	type = "ICMP";
	else return;

	/* Convert the src / dest IPv6 to strings */
	char saddr[INET6_ADDRSTRLEN],daddr[INET6_ADDRSTRLEN];
	const char * ret = inet_ntop(AF_INET6,&p->ip6->ip6_src,saddr,sizeof(saddr));
	if(!ret) {
		/* ntop got an error */
		sprintf(saddr,"ERROR:%d",errno);
	}
	ret = inet_ntop(AF_INET6,&p->ip6->ip6_dst,daddr,sizeof(daddr));
	if(!ret) {
		/* ntop got an error */
		sprintf(daddr,"ERROR:%d",errno);
	}
	/* Build final string */
	int sev = LOG_INFO;
	if(err & (LOG_OPT_DROP | LOG_OPT_REJECT)) sev = LOG_NOTICE;
	slog(sev,"%s: [v6] [%s]->[%s] (%d bytes) (proto %d) %s\n",
		type, saddr, daddr, (p->header_len + p->data_len),p->data_proto,msg);
}

static uint16_t ip_checksum(void *d, uint32_t c)
{
	uint32_t sum = 0xffff;
	/* d may point to any struct (e.g. struct ip), so it must be read via a
	 * may_alias type, or the compiler may reorder prior stores to d after
	 * the checksum is computed under strict aliasing rules */
	typedef uint16_t __attribute__((__may_alias__)) u16_alias;
	const u16_alias *p = d;

	while (c > 1) {
		sum += *p++;
		c -= 2;
	}

	if (c)
		sum += *((uint8_t *)p) << BIG_LITTLE(8,0);

	while (sum > 0xffff)
		sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

static inline uint16_t ones_add(uint16_t a, uint16_t b)
{
	uint32_t sum = (uint16_t)~a + (uint16_t)~b;

	return ~((sum & 0xffff) + (sum >> 16));
}


static uint16_t ip4_checksum(struct ip *ip4, uint32_t data_len, uint8_t proto)
{
	uint32_t sum = 0;

	sum += (ip4->ip_src.s_addr & 0xffff) + (ip4->ip_src.s_addr >> 16);
	sum += (ip4->ip_dst.s_addr & 0xffff) + (ip4->ip_dst.s_addr >> 16);
	sum += htonl(data_len) >> 16;
	sum += htonl(data_len) & 0xffff;
	sum += htons(proto);

	/* Fold carries, cannot require more than two interations */
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

static uint16_t ip6_checksum(struct ip6_hdr *ip6, uint32_t data_len, uint8_t proto)
{
	uint32_t sum = 0;
	uint16_t *p;
	int i;

	for (i = 0, p = ip6->ip6_src.s6_addr16; i < 16; ++i)
		sum += *p++;
	sum += htonl(data_len) >> 16;
	sum += htonl(data_len) & 0xffff;
	sum += htons(proto);

	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);

	return ~sum;
}

static uint16_t convert_cksum(struct ip6_hdr *ip6, struct ip *ip4)
{
	uint64_t sum = 0;

	sum += ~ip4->ip_src.s_addr;
	sum += ~ip4->ip_dst.s_addr;
	sum += ip6->ip6_src.s6_addr32[0];
	sum += ip6->ip6_src.s6_addr32[1];
	sum += ip6->ip6_src.s6_addr32[2];
	sum += ip6->ip6_src.s6_addr32[3];
	sum += ip6->ip6_dst.s6_addr32[0];
	sum += ip6->ip6_dst.s6_addr32[1];
	sum += ip6->ip6_dst.s6_addr32[2];
	sum += ip6->ip6_dst.s6_addr32[3];

	/* Fold carry-arounds */
	if(sum > 0xffffffff) sum = (sum & 0xffffffff) + (sum >> 32);
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
	if(sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);

	return sum;
}

static void host_send_icmp4(uint8_t ds, struct in_addr *src,
		struct in_addr *dest, struct icmp6_hdr *icmp,
		uint8_t *data, uint32_t data_len)
{
	struct ip4_icmp header = {0};
	struct iovec iov[2];

	TUN_SET_PROTO(&header.pi,  ETH_P_IP);
	header.ip4.ip_v = IPVERSION;
	header.ip4.ip_hl = sizeof(header.ip4)/4;
	header.ip4.ip_tos = ds & IPTOS_DSCP_MASK;
	header.ip4.ip_len = htons(sizeof(header.ip4) + sizeof(header.icmp) +
				data_len);
	header.ip4.ip_id = 0;
	header.ip4.ip_off = 0;
	header.ip4.ip_ttl = IPDEFTTL;
	header.ip4.ip_p = IPPROTO_ICMP;
	header.ip4.ip_sum = 0;
	header.ip4.ip_src = *src;
	header.ip4.ip_dst = *dest;
	header.ip4.ip_sum = ip_checksum(&header.ip4, sizeof(header.ip4));
	header.icmp = *icmp;
	header.icmp.icmp6_cksum = 0;
	header.icmp.icmp6_cksum = ones_add(ip_checksum(data, data_len),
			ip_checksum(&header.icmp, sizeof(header.icmp)));
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
	iov[1].iov_base = data;
	iov[1].iov_len = data_len;
	if (writev(gcfg.tun_fd, iov, data_len ? 2 : 1) < 0)
		slog(LOG_WARNING, "error writing packet to tun device: %s\n",
			strerror(errno));
}

static void host_send_icmp4_error(uint8_t type, uint8_t code, uint32_t word,
		struct pkt *orig)
{
	struct icmp6_hdr icmp = {0};
	uint32_t orig_len;

	/* Don't send ICMP errors in response to ICMP messages other than
	   echo request */
	if (orig->data_proto == IPPROTO_ICMP && orig->icmp->icmp6_type != ICMP_ECHO)
		return;

	/* Don't send ICMP errors in response to non-first fragments (RFC 1812 4.3.2.7) */
	if (orig->ip4->ip_off & htons(IP_OFFMASK))
		return;

	orig_len = orig->header_len + orig->data_len;
	if (orig_len > IP_MSS - sizeof(struct ip) - sizeof(struct icmp6_hdr))
		orig_len = IP_MSS - sizeof(struct ip) - sizeof(struct icmp6_hdr);
	icmp.icmp6_type = type;
	icmp.icmp6_code = code;
	icmp.icmp6_data32[0] = htonl(word);
	host_send_icmp4(0, &gcfg.local_addr4, &orig->ip4->ip_src, &icmp,
			(uint8_t *)orig->ip4, orig_len);
}

static void host_handle_icmp4(struct pkt *p)
{
	char temp[32];
	p->data += sizeof(struct icmp6_hdr);
	p->data_len -= sizeof(struct icmp6_hdr);

	switch (p->icmp->icmp6_type) {
	case ICMP_ECHO:
		p->icmp->icmp6_type = ICMP_ECHOREPLY;
		log_pkt4(LOG_OPT_SELF,p,"Echo Request");
		host_send_icmp4(p->ip4->ip_tos, &p->ip4->ip_dst, &p->ip4->ip_src,
				p->icmp, p->data, p->data_len);
		break;
	default:
		sprintf(temp,"ICMP Unknown Type %d",p->icmp->icmp6_type);
		log_pkt4(LOG_OPT_SELF | LOG_OPT_DROP,p,temp);
	}
}


/* Translate the TOS / Traffic Class octet (RFC 7915-bis 3.1, 4.1): the DSCP
 * is copied or set to the configured value, and ECN is always copied */
static inline uint8_t xlate_tc(uint8_t tc, int diffserv)
{
	if (diffserv == DIFFSERV_COPY)
		return tc;
	return (uint8_t)(diffserv << 2) | (tc & IPTOS_ECN_MASK);
}

static void xlate_header_4to6(struct pkt *p, struct ip6_hdr *ip6,
		int payload_length)
{
	uint32_t tc = xlate_tc(p->ip4->ip_tos, gcfg.diffserv_4to6);

	ip6->ip6_flow = htonl((0x6 << 28) | (tc << 20));
	ip6->ip6_plen = htons(payload_length);
	ip6->ip6_nxt = p->data_proto == IPPROTO_ICMP ? IPPROTO_ICMPV6 : p->data_proto;
	ip6->ip6_hlim = p->ip4->ip_ttl;
}

/* Overwrite the 20-bit flow label, keeping version and traffic class.
 * A hash result of zero is replaced so that the label is never zero. */
static void set_flow_label(struct ip6_hdr *ip6, uint32_t hash)
{
	uint32_t fl = hash & 0xfffff;

	if (!fl)
		fl = 67; //lol
	ip6->ip6_flow = (ip6->ip6_flow & htonl(0xfff00000)) | htonl(fl);
}

/* Start a flow hash from the IPv4 3-tuple and write the 3-tuple flow label.
 * The state is left unfinalized so flow_label_5tuple can extend it. */
static void flow_label_3tuple(const struct ip *ip4, struct ip6_hdr *ip6,
		struct addr_hash_state *fl)
{
	addr_hash_init(fl);
	addr_hash(fl, ntohl(ip4->ip_src.s_addr));
	addr_hash(fl, ntohl(ip4->ip_dst.s_addr));
	addr_hash(fl, ip4->ip_p);
	set_flow_label(ip6, addr_hash_final(fl));
}

/* Extend a 3-tuple flow hash with the ports (or ICMP identifier) and
 * overwrite the flow label with the 5-tuple result. */
static void flow_label_5tuple(struct addr_hash_state *fl, struct ip6_hdr *ip6,
		uint32_t ports)
{
	addr_hash(fl, ports);
	set_flow_label(ip6, addr_hash_final(fl));
}

/* Source and destination ports of a TCP/UDP header, as one 32-bit word.
 * The caller has checked that at least 4 bytes are present. */
static uint32_t get_ports(const uint8_t *d)
{
	return ((uint32_t)d[0] << 24) | ((uint32_t)d[1] << 16) |
		((uint32_t)d[2] << 8) | d[3];
}

/* The caller has checked that the UDP header is present. */
static int calc_udp_checksum_4to6(struct pkt *p, struct ip6_hdr *ip6, int em)
{
	struct udphdr *udp = (struct udphdr *)p->data;
	uint16_t len = ntohs(udp->uh_ulen);
	uint16_t cksum;

	/* Without reassembly we cannot checksum a first fragment (RFC 7915 4.5). */
	if ((p->ip4->ip_off & htons(IP_MF)) ||
			len < sizeof(*udp) || len > p->data_len) {
		/* An ICMP error may legitimately quote only the UDP header. */
		if (em)
			return ERROR_NONE;
		if (gcfg.log_opts & LOG_OPT_DROP) {
			char msg[80];
			snprintf(msg, sizeof(msg), "Incomplete UDP datagram (ports %u -> %u)",
					ntohs(udp->uh_sport), ntohs(udp->uh_dport));
			log_pkt4(LOG_OPT_DROP, p, msg);
		}
		return ERROR_DROP;
	}

	/* Use the UDP length for both the data and the IPv6 pseudo-header. */
	cksum = ones_add(ip_checksum(udp, len), ip6_checksum(ip6, len, IPPROTO_UDP));
	udp->uh_sum = cksum ? cksum : UINT16_MAX;
	return ERROR_NONE;
}

static int xlate_payload_4to6(struct pkt *p, struct ip6_hdr *ip6, int em)
{
	uint16_t *tck;
	uint16_t cksum;
	struct addr_hash_state fl;
	int fl5 = 0;

	/* Flow label: always the 3-tuple first. Extend to the 5-tuple below only
	 * for unfragmented packets, so every fragment gets the same label. */
	if (gcfg.flow_label_mode != FLOW_LABEL_NONE) {
		flow_label_3tuple(p->ip4, ip6, &fl);
		fl5 = gcfg.flow_label_mode == FLOW_LABEL_5TUPLE &&
			!(p->ip4->ip_off & htons(IP_MF | IP_OFFMASK));
	}

	/* Do not adjust fragment packets */
	if (p->ip4->ip_off & htons(IP_OFFMASK))
		return ERROR_NONE;

	switch (p->data_proto) {
	/* ICMPv4 */
	case IPPROTO_ICMP:
		/* parse_ip4 has checked the ICMP header is present */
		if (fl5)
			flow_label_5tuple(&fl, ip6, ntohs(p->icmp->icmp6_id));
		cksum = ip6_checksum(ip6, htons(p->ip4->ip_len) -
						p->header_len, IPPROTO_ICMPV6);
		cksum = ones_add(p->icmp->icmp6_cksum, cksum);
		if (p->icmp->icmp6_type == ICMP_ECHO) {
			p->icmp->icmp6_type = ICMP6_ECHO_REQUEST;
			p->icmp->icmp6_cksum = ones_add(cksum, (uint16_t)~((ICMP6_ECHO_REQUEST - ICMP_ECHO)<<BIG_LITTLE(8,0)));
		} else {
			p->icmp->icmp6_type = ICMP6_ECHO_REPLY;
			p->icmp->icmp6_cksum = ones_add(cksum, (uint16_t)~((ICMP6_ECHO_REPLY - ICMP_ECHOREPLY)<<BIG_LITTLE(8,0)));
		}
		return ERROR_NONE;
	/* UDP */
	case IPPROTO_UDP:
		if (p->data_len < 8) {
			if (!em) log_pkt4(LOG_OPT_DROP,p,"Insufficient payload length for UDP Header");
			return ERROR_DROP;
		}
		if (fl5)
			flow_label_5tuple(&fl, ip6, get_ports(p->data));
		tck = (uint16_t *)(p->data + 6);
		if (!*tck) {
			/* UDP packet has no checksum, how do we deal? */
			switch(gcfg.udp_cksum_mode) {
			default:
			case UDP_CKSUM_DROP:
				/* Do not handle zero checksum packets */
				if (!em) log_pkt4(LOG_OPT_DROP,p,"Not configured to handle Zero UDP Checksum");
				return ERROR_DROP;
			case UDP_CKSUM_FWD:
				/* Ignore the lack of checksum and forward anyway */
				return ERROR_NONE;
			case UDP_CKSUM_CALC:
				return calc_udp_checksum_4to6(p, ip6, em);
			}
		}
		break;
	/* TCP */
	case IPPROTO_TCP:
		/* Before the length check: an em packet may quote only 8 bytes */
		if (fl5 && p->data_len >= 4)
			flow_label_5tuple(&fl, ip6, get_ports(p->data));
		if (p->data_len < 20) {
			/* For em packets, do not drop, ignore checksum adjustment */
			if(em) return ERROR_NONE;
			/* For non-em packets enforce length */
			log_pkt4(LOG_OPT_DROP,p,"Insufficient payload length for TCP Header");
			return ERROR_DROP;
		}
		tck = (uint16_t *)(p->data + 16);
		break;
	/* Any other protocol */
	default:
		return ERROR_NONE;
	}
	/* Calculate checksum adjustment */
	*tck = ones_add(*tck, ~convert_cksum(ip6, p->ip4));
	/* A computed UDP checksum of zero is transmitted as all ones (RFC 8200 8.1). */
	if (p->data_proto == IPPROTO_UDP && !*tck)
		*tck = UINT16_MAX;
	return ERROR_NONE;
}

static void xlate_4to6_data(struct pkt *p)
{
	struct ip6_data header = {0};
	struct iovec iov[2];
	int no_frag_hdr = 0;
	uint16_t off = ntohs(p->ip4->ip_off);
	uint32_t frag_size;
	int ret;

	frag_size = gcfg.ipv6_offlink_mtu;
	if (frag_size > gcfg.mtu)
		frag_size = gcfg.mtu;
	frag_size -= sizeof(struct ip6_hdr);

	ret = map_ip4_to_ip6(&header.ip6.ip6_dst, &p->ip4->ip_dst);
	if (ret == ERROR_REJECT) {
		log_pkt4(LOG_OPT_REJECT,p,"Unable to map destination address");
		host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_HOST, 0, p);

		return;
	}
	else if(ret == ERROR_DROP) {
		log_pkt4(LOG_OPT_DROP,p,"Unable to map destination address");
		return;
	}

	ret = map_ip4_to_ip6(&header.ip6.ip6_src, &p->ip4->ip_src);
	if (ret == ERROR_REJECT) {
		log_pkt4(LOG_OPT_REJECT,p,"Unable to map source address");
		host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_HOST_PROHIB, 0, p);
		return;
	}
	else if(ret == ERROR_DROP) {
		log_pkt4(LOG_OPT_DROP,p,"Unable to map source address");
		return;
	}

	/* We do not respect the DF flag for IP4 packets that are already
	   fragmented, because the IP6 fragmentation header takes an extra
	   eight bytes, which we don't have space for because the IP4 source
	   thinks the MTU is only 20 bytes smaller than the actual MTU on
	   the IP6 side.  (E.g. if the IP6 MTU is 1496, the IP4 source thinks
	   the path MTU is 1476, which means it sends fragments with 1456
	   bytes of fragmented payload.  Translating this to IP6 requires
	   40 bytes of IP6 header + 8 bytes of fragmentation header +
	   1456 bytes of payload == 1504 bytes.) */
	if ((off & (IP_OFFMASK | IP_MF)) == 0) {
		if (off & IP_DF) {
			if (gcfg.mtu - MTU_ADJ < p->header_len + p->data_len) {
				log_pkt4(LOG_OPT_ICMP,p,"Packet Too Big");
				host_send_icmp4_error(ICMP_UNREACH, 
									  ICMP_UNREACH_NEEDFRAG, 
									  gcfg.mtu - MTU_ADJ, 
									  p);
				return;
			}
			no_frag_hdr = 1;
		} else if (p->data_len <= frag_size) {
			no_frag_hdr = 1;
		}
	}

	xlate_header_4to6(p, &header.ip6, p->data_len);
	--header.ip6.ip6_hlim;

	if (xlate_payload_4to6(p, &header.ip6,0) < 0)
		return;

	TUN_SET_PROTO(&header.pi,  ETH_P_IPV6);

	if (no_frag_hdr) {
		iov[0].iov_base = &header;
		iov[0].iov_len = sizeof(struct tun_pi) + sizeof(struct ip6_hdr);
		iov[1].iov_base = p->data;
		iov[1].iov_len = p->data_len;

		if (writev(gcfg.tun_fd, iov, 2) < 0)
			slog(LOG_WARNING, "error writing packet to tun "
					"device: %s\n", strerror(errno));
	} else {
		header.ip6_frag.ip6f_nxt = header.ip6.ip6_nxt;
		header.ip6_frag.ip6f_reserved = 0;
		header.ip6_frag.ip6f_offlg = 0;
		header.ip6_frag.ip6f_ident = htonl(ntohs(p->ip4->ip_id));

		header.ip6.ip6_nxt = IPPROTO_FRAGMENT;

		iov[0].iov_base = &header;
		iov[0].iov_len = sizeof(header);

		off = (off & IP_OFFMASK) * 8;
		frag_size = (frag_size - sizeof(header.ip6_frag)) & ~7;

		while (p->data_len > 0) {
			if (p->data_len < frag_size)
				frag_size = p->data_len;

			header.ip6.ip6_plen =
				htons(sizeof(struct ip6_frag) + frag_size);
			header.ip6_frag.ip6f_offlg = htons(off);

			iov[1].iov_base = p->data;
			iov[1].iov_len = frag_size;

			p->data += frag_size;
			p->data_len -= frag_size;
			off += frag_size;

			if (p->data_len || (p->ip4->ip_off &
							htons(IP_MF)))
				header.ip6_frag.ip6f_offlg |= IP6F_MORE_FRAG;

			if (writev(gcfg.tun_fd, iov, 2) < 0) {
				slog(LOG_WARNING, "error writing packet to "
						"tun device: %s\n",
						strerror(errno));
				return;
			}
		}
	}
}

static int parse_ip4(struct pkt *p,int em)
{
	int srcrt = 0;

	p->ip4 = (struct ip *)(p->data);

	/* Not long enough for IPv4 header */
	if (p->data_len < sizeof(struct ip)) {
		// Cannot log, since that would dereference a short buffer
		return ERROR_DROP;
	}

	/* Read IHL field for actual header len */
	p->header_len = p->ip4->ip_hl * 4;

	if (p->ip4->ip_v != IPVERSION || p->header_len < sizeof(struct ip) ||
			p->data_len < p->header_len ||
			ntohs(p->ip4->ip_len) < p->header_len ||
			(validate_ip4_addr(&p->ip4->ip_src) == ERROR_DROP) ||
			(validate_ip4_addr(&p->ip4->ip_dst) == ERROR_DROP)) {
		log_pkt4(LOG_OPT_DROP,p,"IP Header Invalid");
		return ERROR_DROP;
	}

	/* Checks which only apply to packets we forward, not em packets
	 * (em packets may be truncated, and their TTL / checksum are not ours to judge) */
	if (!em && (p->ip4->ip_ttl == 0 ||
			ip_checksum(p->ip4, p->header_len) ||
			p->data_len < ntohs(p->ip4->ip_len))) {
		log_pkt4(LOG_OPT_DROP,p,"IP Header Invalid");
		return ERROR_DROP;
	}

	/* Read option headers if there are additional bytes in the IP header */
	const uint8_t *o = (const uint8_t *)p->ip4 + sizeof(struct ip);
	size_t left = p->header_len - sizeof(struct ip);
	while (left > 0) {
		uint8_t type = o[0];
		if (type == IPOPT_EOL) break;
		if (type == IPOPT_NOP) { o++; left--; continue; }
		if (left < 2 || o[1] < 2 || o[1] > left) break;      /* malformed: stop scanning */
		/* Source Specific Routes shall be discarded per RFC7915 4.1, but only for non-em packets.
		 * The error is sent once parsing is complete, as p is not yet adjusted here. */
		if ((type == IPOPT_LSRR || type == IPOPT_SSRR) && o[1] >= 3 && o[2] <= o[1] && !em) {
			srcrt = 1;
			break;
		}
		left -= o[1]; o += o[1];
	}

	if (p->data_len > ntohs(p->ip4->ip_len))
		p->data_len = ntohs(p->ip4->ip_len);

	p->data += p->header_len;
	p->data_len -= p->header_len;
	p->data_proto = p->ip4->ip_p;

	if (p->data_proto == IPPROTO_ICMP) { /* ICMPv4 */
		if (p->ip4->ip_off & htons(IP_OFFMASK | IP_MF)) {
			log_pkt4(LOG_OPT_DROP,p,"ICMP Fragmented");
			return ERROR_DROP;
		}
		if (p->data_len < sizeof(struct icmp6_hdr)) {
			log_pkt4(LOG_OPT_DROP,p,"ICMP Header Length");
			return ERROR_DROP;
		}
		p->icmp = (struct icmp6_hdr *)(p->data);
	} else if(p->data_proto == IPPROTO_HOPOPTS  || /* IPv6 Hop By Hop */
		      p->data_proto == IPPROTO_ROUTING  || /* IPv6 Routing Header */
		      p->data_proto == IPPROTO_FRAGMENT || /* IPv6 Fragment Header */
		      p->data_proto == IPPROTO_ICMPV6   || /* IPv6 ICMPv6 */
			  p->data_proto == IPPROTO_DSTOPTS) {  /* IPv6 Destination Options Header */
		log_pkt4(LOG_OPT_DROP,p,"IPv4 Packet with IPv6-Only Proto");
		return ERROR_DROP;
	} else if (!em) {
		/* Fragment checks only apply to packets we forward: an em packet
		 * is a quote, which may be truncated at any length */
		if ((p->ip4->ip_off & htons(IP_MF)) &&
				(p->data_len & 0x7)) {
			log_pkt4(LOG_OPT_DROP,p,"Fragment Misalignment");
			return ERROR_DROP;
		}

		if ((uint32_t)((ntohs(p->ip4->ip_off) & IP_OFFMASK) * 8) +
				p->data_len > IP_MAXPACKET) {
			log_pkt4(LOG_OPT_DROP,p,"Fragment Exceeds Max Length");
			return ERROR_DROP;
		}
	}

	if (!em && p->icmp && ip_checksum(p->data, p->data_len)) {
		log_pkt4(LOG_OPT_DROP,p,"ICMP Checksum is invalid");
		return ERROR_DROP;
	}

	/* Unexpired source route: packet is fully parsed, so p now describes
	 * exactly the received datagram and can be quoted in the error */
	if (srcrt) {
		log_pkt4(LOG_OPT_REJECT,p,"Unexpired Source Route");
		host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_SRCFAIL, 0, p);
		return ERROR_DROP;
	}

	return ERROR_NONE;
}

/* Estimates the most likely MTU of the link that the datagram in question was
 * too large to fit through, using the algorithm from RFC 1191. */
static unsigned int est_mtu(unsigned int too_big)
{
	static const unsigned int table[] = {
		65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 0
	};
	int i;

	for (i = 0; table[i]; ++i)
		if (too_big > table[i])
			return table[i];
	return 68;
}

static void xlate_4to6_icmp_error(struct pkt *p)
{
	struct ip6_error header = {0};
	struct iovec iov[2];
	struct pkt p_em;
	uint32_t mtu;
	uint16_t em_len;
	char temp[64];

	memset(&p_em, 0, sizeof(p_em));
	p_em.data = p->data + sizeof(struct icmp6_hdr);
	p_em.data_len = p->data_len - sizeof(struct icmp6_hdr);

	if (p->icmp->icmp6_type == ICMP_UNREACH ||
		p->icmp->icmp6_type == ICMP_TIMXCEED || 
		p->icmp->icmp6_type == ICMP_PARAMPROB) {
		em_len = p->icmp->icmp6_data8[1] * 4;
		if (em_len) {
			if (p_em.data_len < em_len) {
				log_pkt4(LOG_OPT_DROP,p,"ICMP Option Length and Packet Too Short");
				return;
			}
			p_em.data_len = em_len;
		}
	}

	if (parse_ip4(&p_em,1) < 0) {
		log_pkt4(LOG_OPT_DROP,p,"Failed to parse em packet");
		return;
	}

	if (p_em.data_proto == IPPROTO_ICMP && p_em.icmp->icmp6_type != ICMP_ECHO) {
		log_pkt4(LOG_OPT_DROP,p,"ICMP Error of ICMP Error");
		return;
	}

	if (sizeof(struct ip6_hdr) * 2 + sizeof(struct icmp6_hdr) + p_em.data_len > MTU_MIN)
		p_em.data_len = MTU_MIN - sizeof(struct ip6_hdr) * 2 - sizeof(struct icmp6_hdr);

	if (map_ip4_to_ip6(&header.ip6_em.ip6_src, &p_em.ip4->ip_src) ||
			map_ip4_to_ip6(&header.ip6_em.ip6_dst,
					&p_em.ip4->ip_dst)) {
		log_pkt4(LOG_OPT_DROP,p,"ICMP Failed to map em src or em dest");
		return;
	}

	xlate_header_4to6(&p_em, &header.ip6_em,
				ntohs(p_em.ip4->ip_len) - p_em.header_len);

	switch (p->icmp->icmp6_type) {
	case ICMP_UNREACH:
		header.icmp.icmp6_type = ICMP6_DST_UNREACH;
		header.icmp.icmp6_data32[0] = 0;
		switch (p->icmp->icmp6_code) {
		case ICMP_UNREACH_NET:
			dummy();
		case ICMP_UNREACH_HOST:
			dummy();
		case ICMP_UNREACH_SRCFAIL:
			dummy();
		case ICMP_UNREACH_NET_UNKNOWN:
			dummy();
		case ICMP_UNREACH_HOST_UNKNOWN:
			dummy();
		case ICMP_UNREACH_ISOLATED:
			dummy();
		case ICMP_UNREACH_TOSHOST:
			dummy();
		case ICMP_UNREACH_TOSNET:
			header.icmp.icmp6_code = ICMP6_DST_UNREACH_NOROUTE; /* No route to destination */
			break;
		case ICMP_UNREACH_PROTOCOL:
			header.icmp.icmp6_type = ICMP6_PARAM_PROB;
			header.icmp.icmp6_code = ICMP6_PARAMPROB_NEXTHEADER;
			header.icmp.icmp6_data32[0] = htonl(6);
			break;
		case ICMP_UNREACH_PORT:
			header.icmp.icmp6_code = ICMP6_DST_UNREACH_NOPORT;
			break;
		case ICMP_UNREACH_NEEDFRAG:
			header.icmp.icmp6_type = ICMP6_PACKET_TOO_BIG;
			header.icmp.icmp6_code = 0;
			mtu = ntohs(p->icmp->icmp6_data16[1]);
			if (mtu < 68)
				mtu = est_mtu(ntohs(p_em.ip4->ip_len));
			mtu += MTU_ADJ;
			/* Path MTU > our own MTU */
			if (mtu > gcfg.mtu)
				mtu = gcfg.mtu;
			/* Set MTU to 1280 to prevent generation of atomic fragments */
			if (mtu < MTU_MIN) {
				mtu = MTU_MIN;
			}
			header.icmp.icmp6_mtu = htonl(mtu);
			break;
		case ICMP_UNREACH_HOST_PROHIB:
			dummy();
		case ICMP_UNREACH_NET_PROHIB:
			dummy();
		case ICMP_UNREACH_FILTER_PROHIB:
			dummy();
		case ICMP_UNREACH_PRECEDENCE_CUTOFF:
			header.icmp.icmp6_code = ICMP6_DST_UNREACH_ADMIN;
			break;
		default:
			sprintf(temp,"ICMP Unknown Dest Unreach Code %d",p->icmp->icmp6_code);
			log_pkt4(LOG_OPT_DROP,p,temp);
			return;
		}
		break;
	case ICMP_TIMXCEED:
		header.icmp.icmp6_type = ICMP6_TIME_EXCEEDED;
		header.icmp.icmp6_code = p->icmp->icmp6_code;
		header.icmp.icmp6_data32[0] = 0;
		break;
	case ICMP_PARAMPROB:
		/* 0 = Parameter Problem - Pointer Indicates Error */
		/* 2 = Parameter Problem - Bad Length */
		if (p->icmp->icmp6_code != 0 && p->icmp->icmp6_code != 2) {
			log_pkt4(LOG_OPT_DROP,p,"Parameter Problem Invalid Code");
			return;
		}
		static const int32_t new_ptr_tbl[] = {0,1,4,4,-1,-1,-1,-1,7,6,-1,-1,8,8,8,8,24,24,24,24};
		uint32_t old_ptr = (p->icmp->icmp6_data8[0]);
		if(old_ptr > 19) {
			log_pkt4(LOG_OPT_DROP,p,"Parameter Problem Invalid Pointer");
			return;
		}
		if(new_ptr_tbl[old_ptr] < 0) {
			log_pkt4(LOG_OPT_DROP,p,"Parameter Problem Not Translatable");
			return;
		}
		header.icmp.icmp6_type = ICMP6_PARAM_PROB;
		header.icmp.icmp6_code = ICMP6_PARAMPROB_HEADER;
		header.icmp.icmp6_pptr = htonl(new_ptr_tbl[old_ptr]);
		break;
	default:
		sprintf(temp,"ICMP Unknown Type %d",p->icmp->icmp6_type);
		log_pkt4(LOG_OPT_DROP,p,temp);
		return;
	}

	if (xlate_payload_4to6(&p_em, &header.ip6_em,1) < 0) {
		log_pkt4(LOG_OPT_DROP,p,"Unable to translate ICMP embedded payload");
		return;
	}

	if (map_ip4_to_ip6(&header.ip6.ip6_src, &p->ip4->ip_src)) {
		log_pkt4(LOG_OPT_DROP,p,"Need to rely on fake source");
		//Fake source IP is our own IP
		header.ip6.ip6_src = gcfg.local_addr6;
	}

	if (map_ip4_to_ip6(&header.ip6.ip6_dst, &p->ip4->ip_dst)) {
		log_pkt4(LOG_OPT_DROP,p,"Unable to map destination address");
		return;
	}

	xlate_header_4to6(p, &header.ip6,
		sizeof(header.icmp) + sizeof(header.ip6_em) + p_em.data_len);
	--header.ip6.ip6_hlim;

	/* Flow label of the outer ICMP error (the inner header's label was set
	 * by xlate_payload_4to6 above) */
	if (gcfg.flow_label_mode != FLOW_LABEL_NONE) {
		struct addr_hash_state fl;

		flow_label_3tuple(p->ip4, &header.ip6, &fl);
		if (gcfg.flow_label_mode == FLOW_LABEL_5TUPLE)
			flow_label_5tuple(&fl, &header.ip6, ntohs(p->icmp->icmp6_id));
	}

	header.icmp.icmp6_cksum = 0;
	header.icmp.icmp6_cksum = ones_add(ip6_checksum(&header.ip6,
					ntohs(header.ip6.ip6_plen), IPPROTO_ICMPV6),
			ones_add(ip_checksum(&header.icmp,
						sizeof(header.icmp) +
						sizeof(header.ip6_em)),
				ip_checksum(p_em.data, p_em.data_len)));

	TUN_SET_PROTO(&header.pi,  ETH_P_IPV6);

	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
	iov[1].iov_base = p_em.data;
	iov[1].iov_len = p_em.data_len;

	if (writev(gcfg.tun_fd, iov, 2) < 0)
		slog(LOG_WARNING, "error writing packet to tun device: %s\n",
			strerror(errno));
}

void handle_ip4(struct pkt *p)
{
	if (parse_ip4(p,0) < 0) return; //error already logged

	/* Packet for ourselves*/
	if (p->ip4->ip_dst.s_addr == gcfg.local_addr4.s_addr) {
		if (p->data_proto == IPPROTO_ICMP)
			host_handle_icmp4(p);
		else {
			log_pkt4(LOG_OPT_SELF | LOG_OPT_REJECT,p,"Self-Assigned Packet w/ Invalid Proto");
			host_send_icmp4_error(ICMP_UNREACH, ICMP_UNREACH_PROTOCOL, 0, p);
		}
	} else {
		/* Time Exceeded*/
		if (p->ip4->ip_ttl == 1) {
			log_pkt4(LOG_OPT_ICMP,p,"Time Exceeded");
			host_send_icmp4_error(ICMP_TIMXCEED, ICMP_TIMXCEED_INTRANS, 0, p);
			return;
		}
		if (p->data_proto != IPPROTO_ICMP || p->icmp->icmp6_type == ICMP_ECHO ||
				p->icmp->icmp6_type == ICMP_ECHOREPLY)
			xlate_4to6_data(p);
		else
			xlate_4to6_icmp_error(p);
	}
}

static void host_send_icmp6(uint8_t ds, struct in6_addr *src,
		struct in6_addr *dest, struct icmp6_hdr *icmp,
		uint8_t *data, uint32_t data_len)
{
	struct ip6_icmp header = {0};
	struct iovec iov[2];

	TUN_SET_PROTO(&header.pi,  ETH_P_IPV6);
	header.ip6.ip6_flow = htonl((0x6 << 28) | ((uint32_t)(ds & IPTOS_DSCP_MASK) << 20));
	header.ip6.ip6_plen = htons(sizeof(header.icmp) + data_len);
	header.ip6.ip6_nxt = IPPROTO_ICMPV6;
	header.ip6.ip6_hlim = IPDEFTTL;
	header.ip6.ip6_src = *src;
	header.ip6.ip6_dst = *dest;
	header.icmp = *icmp;
	header.icmp.icmp6_cksum = 0;
	header.icmp.icmp6_cksum = ones_add(ip_checksum(data, data_len),
			ip_checksum(&header.icmp, sizeof(header.icmp)));
	header.icmp.icmp6_cksum = ones_add(header.icmp.icmp6_cksum,
			ip6_checksum(&header.ip6,
					data_len + sizeof(header.icmp), IPPROTO_ICMPV6));
	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
	iov[1].iov_base = data;
	iov[1].iov_len = data_len;
	if (writev(gcfg.tun_fd, iov, data_len ? 2 : 1) < 0)
		slog(LOG_WARNING, "error writing packet to tun device: %s\n",
			strerror(errno));
}

static void host_send_icmp6_error(uint8_t type, uint8_t code, uint32_t word,
				struct pkt *orig)
{
	struct icmp6_hdr icmp = {0};
	uint32_t orig_len;

	/* Don't send ICMP errors in response to ICMP messages other than
	   echo request */
	if (orig->data_proto == IPPROTO_ICMPV6 && orig->icmp->icmp6_type != ICMP6_ECHO_REQUEST)
		return;

	orig_len = sizeof(struct ip6_hdr) + orig->header_len + orig->data_len;
	if (orig_len > MTU_MIN - sizeof(struct ip6_hdr) - sizeof(struct icmp6_hdr))
		orig_len = MTU_MIN - sizeof(struct ip6_hdr) - sizeof(struct icmp6_hdr);
	icmp.icmp6_type = type;
	icmp.icmp6_code = code;
	icmp.icmp6_data32[0] = htonl(word);
	host_send_icmp6(0, &gcfg.local_addr6, &orig->ip6->ip6_src, &icmp,
			(uint8_t *)orig->ip6, orig_len);
}

static void host_handle_icmp6(struct pkt *p)
{
	char temp[32];
	p->data += sizeof(struct icmp6_hdr);
	p->data_len -= sizeof(struct icmp6_hdr);

	switch (p->icmp->icmp6_type) {
	case ICMP6_ECHO_REQUEST:
		p->icmp->icmp6_type = ICMP6_ECHO_REPLY;
		log_pkt6(LOG_OPT_SELF,p,"Echo Request");
		host_send_icmp6((ntohl(p->ip6->ip6_flow) >> 20) & 0xff,
				&p->ip6->ip6_dst, &p->ip6->ip6_src,
				p->icmp, p->data, p->data_len);
		break;
	default:
		sprintf(temp,"ICMP Unknown Type %d",p->icmp->icmp6_type);
		log_pkt6(LOG_OPT_SELF | LOG_OPT_DROP,p,temp);
		break;
	}
}

static void xlate_header_6to4(struct pkt *p, struct ip *ip4,
		int payload_length)
{
	ip4->ip_v = IPVERSION;
	ip4->ip_hl = sizeof(struct ip) / 4;
	ip4->ip_tos = xlate_tc((ntohl(p->ip6->ip6_flow) >> 20) & 0xff, gcfg.diffserv_6to4);
	ip4->ip_len = htons(sizeof(struct ip) + payload_length);
	/* Have an IPv6 fragment header, translate to a v4 fragment */
	if (p->ip6_frag) {
		ip4->ip_id = htons(ntohl(p->ip6_frag->ip6f_ident) & 0xffff);
		ip4->ip_off =
			htons(ntohs(p->ip6_frag->ip6f_offlg) >> 3);
		if (p->ip6_frag->ip6f_offlg & IP6F_MORE_FRAG)
			ip4->ip_off |= htons(IP_MF);
		/* Always clear DF bit */
		ip4->ip_off &= ~htons(IP_DF);
	/* Smol packets can be fragmented downstream */
	} else if ((int)sizeof(struct ip) + payload_length <= (int)(MTU_MIN - sizeof(struct ip))) {
		/* Need to generate a psuedo-random ident value
		 * A simple counter is not secure enough
		 * However, it doesn't actually seem to be that random in practice
		 * ref. https://datatracker.ietf.org/doc/html/rfc7739#appendix-B
		 * */
		static uint32_t ident = 0xb00b;
		if(ident & 0x1) ident ^= 0x6464beef;
		ident >>= 1;
		ip4->ip_id = (ident& 0xffff);
		ip4->ip_off = 0;
	/* Packets > 1280 must kick back a Packet Too Big */
	} else {
		ip4->ip_id = 0;
		ip4->ip_off = htons(IP_DF);
	}
	ip4->ip_ttl = p->ip6->ip6_hlim;
	ip4->ip_p = p->data_proto == IPPROTO_ICMPV6 ? IPPROTO_ICMP : p->data_proto;
	ip4->ip_sum = 0;
}

/* The caller has checked that the UDP header is present, and that this is
 * not a non-first fragment. ip4 must already have its addresses set. */
static int calc_udp_checksum_6to4(struct pkt *p, struct ip *ip4, int em)
{
	struct udphdr *udp = (struct udphdr *)p->data;
	uint16_t len = ntohs(udp->uh_ulen);
	uint16_t cksum;

	/* Without reassembly we cannot checksum a first fragment (RFC 7915 4.5). */
	if ((p->ip6_frag && (p->ip6_frag->ip6f_offlg & IP6F_MORE_FRAG)) ||
			len < sizeof(*udp) || len > p->data_len) {
		/* An ICMP error may legitimately quote only the UDP header. */
		if (em)
			return ERROR_NONE;
		if (gcfg.log_opts & LOG_OPT_DROP) {
			char msg[80];
			snprintf(msg, sizeof(msg), "Incomplete UDP datagram (ports %u -> %u)",
					ntohs(udp->uh_sport), ntohs(udp->uh_dport));
			log_pkt6(LOG_OPT_DROP, p, msg);
		}
		return ERROR_DROP;
	}

	/* Use the UDP length for both the data and the IPv4 pseudo-header. */
	cksum = ones_add(ip_checksum(udp, len), ip4_checksum(ip4, len, IPPROTO_UDP));
	/* A computed checksum of zero is transmitted as all ones (RFC 768) */
	udp->uh_sum = cksum ? cksum : UINT16_MAX;
	return ERROR_NONE;
}

static int xlate_payload_6to4(struct pkt *p, struct ip *ip4, int em)
{
	uint16_t *tck;
	uint16_t cksum;

	/* Do not adjust fragments */
	if (p->ip6_frag && (p->ip6_frag->ip6f_offlg & IP6F_OFF_MASK))
		return ERROR_NONE;

	switch (p->data_proto) {
	/* ICMPv6 */
	case IPPROTO_ICMPV6:
		cksum = ~ip6_checksum(p->ip6, htons(p->ip6->ip6_plen) -
							p->header_len, IPPROTO_ICMPV6);
		cksum = ones_add(p->icmp->icmp6_cksum, cksum);
		if (p->icmp->icmp6_type == ICMP6_ECHO_REQUEST) {
			p->icmp->icmp6_type = ICMP_ECHO;
			p->icmp->icmp6_cksum = ones_add(cksum, (ICMP6_ECHO_REQUEST - ICMP_ECHO)<<BIG_LITTLE(8,0));
		} else {
			p->icmp->icmp6_type = ICMP_ECHOREPLY;
			p->icmp->icmp6_cksum = ones_add(cksum, (ICMP6_ECHO_REPLY - ICMP_ECHOREPLY)<<BIG_LITTLE(8,0));
		}
		return ERROR_NONE;
	/* UDP */
	case IPPROTO_UDP:
		if (p->data_len < 8) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Insufficient UDP Header Length");
			return ERROR_DROP;
		}
		tck = (uint16_t *)(p->data + 6);
		if (!*tck) {
			/* UDP packet has no checksum, how do we deal? */
			switch(gcfg.udp_cksum_mode) {
			default:
			case UDP_CKSUM_DROP:
				/* Do not handle zero checksum packets */
				if(!em) log_pkt6(LOG_OPT_DROP,p,"UDP Zero Checksum");
				return ERROR_DROP;
			case UDP_CKSUM_FWD:
				/* Ignore the lack of checksum and forward anyway */
				return ERROR_NONE;
			case UDP_CKSUM_CALC:
				return calc_udp_checksum_6to4(p, ip4, em);
			}
		}
		break;
	/* TCP */
	case IPPROTO_TCP:
		if (p->data_len < 20) {
			/* For em packets, do not drop, ignore checksum adjustment */
			if(em) return ERROR_NONE;
			/* For non-em packets enforce length */
			log_pkt6(LOG_OPT_DROP,p,"Insufficient TCP Header Length");
			return ERROR_DROP;
		}
		tck = (uint16_t *)(p->data + 16);
		break;
	/* Other */
	default:
		return ERROR_NONE;
	}
	/* Adjust checksum */
	*tck = ones_add(*tck, convert_cksum(p->ip6, ip4));
	/* A computed UDP checksum of zero is transmitted as all ones (RFC 768),
	 * as zero would tell the IPv4 receiver there is no checksum at all */
	if (p->data_proto == IPPROTO_UDP && !*tck)
		*tck = UINT16_MAX;
	return ERROR_NONE;
}

static void xlate_6to4_data(struct pkt *p)
{
	struct ip4_data header = {0};
	int ret;
	struct iovec iov[2];

	ret = map_ip6_to_ip4(&header.ip4.ip_dst, &p->ip6->ip6_dst, 0);
	if (ret == ERROR_REJECT) {
		log_pkt6(LOG_OPT_REJECT,p,"Failed to map dest addr");
		host_send_icmp6_error(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE, 0, p);
		return;
	}
	else if (ret == ERROR_DROP){
		/* Drop packet */
		log_pkt6(LOG_OPT_DROP,p,"Failed to map dest addr");
		return;
	}

	ret = map_ip6_to_ip4(&header.ip4.ip_src, &p->ip6->ip6_src, 1);
	if (ret == ERROR_REJECT) {
		log_pkt6(LOG_OPT_REJECT,p,"Failed to map src addr");
		host_send_icmp6_error(ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_POLICY, 0, p);
		return;
	}
	else if (ret == ERROR_DROP){
		/* Drop packet */
		log_pkt6(LOG_OPT_DROP,p,"Failed to map src addr");
		return;
	}

	if (sizeof(struct ip6_hdr) + p->header_len + p->data_len > gcfg.mtu) {
		log_pkt6(LOG_OPT_ICMP,p,"Packet Too Big");
		host_send_icmp6_error(ICMP6_PACKET_TOO_BIG, 0, gcfg.mtu, p);
		return;
	}

	xlate_header_6to4(p, &header.ip4, p->data_len);
	--header.ip4.ip_ttl;

	if (xlate_payload_6to4(p, &header.ip4,0) < 0)
		return;

	TUN_SET_PROTO(&header.pi, ETH_P_IP);

	header.ip4.ip_sum = ip_checksum(&header.ip4, sizeof(header.ip4));

	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
	iov[1].iov_base = p->data;
	iov[1].iov_len = p->data_len;

	if (writev(gcfg.tun_fd, iov, 2) < 0)
		slog(LOG_WARNING, "error writing packet to tun device: %s\n",
			strerror(errno));
}

static int parse_ip6(struct pkt *p,int em)
{
	uint32_t hdr_len;
	uint8_t seg_left = 0;
	uint16_t seg_ptr = sizeof(struct ip6_hdr);

	p->ip6 = (struct ip6_hdr *)(p->data);

	if (p->data_len < sizeof(struct ip6_hdr)) {
		//Cannot log this error, since we cannot safely dereference the IPs
		return ERROR_DROP;
	} else if(((p->ip6->ip6_vfc & IPV6_VERSION_MASK) != IPV6_VERSION) ||
			   validate_ip6_addr(&p->ip6->ip6_src) ||
			   validate_ip6_addr(&p->ip6->ip6_dst)) {
		/* Do not log if the src or dest was multicast */
		if(IN6_IS_ADDR_MULTICAST(&p->ip6->ip6_src)) return ERROR_DROP;
		if(IN6_IS_ADDR_MULTICAST(&p->ip6->ip6_dst)) return ERROR_DROP;
		if(!em) log_pkt6(LOG_OPT_DROP,p,"Failed to parse IPv6 Header");
		return ERROR_DROP;
	}

	p->data_proto = p->ip6->ip6_nxt;
	p->data += sizeof(struct ip6_hdr);
	p->data_len -= sizeof(struct ip6_hdr);

	/* Limit data size to payload size from IP header */
	if (p->data_len > ntohs(p->ip6->ip6_plen))
		p->data_len = ntohs(p->ip6->ip6_plen);

	/* Walk header chain to discard non-translatable headers */
	while (p->data_proto == IPPROTO_HOPOPTS || 
		   p->data_proto == IPPROTO_ROUTING ||
		   p->data_proto == IPPROTO_DSTOPTS ||
		   p->data_proto == IPPROTO_FRAGMENT) {

		/* Check for Fragment Headers and process them */
		if (p->data_proto == IPPROTO_FRAGMENT) {
			/* If frag is already set, then we have multiple fragment headers */
			if (p->ip6_frag) {
				if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragment Header Defined Multiple Times");
				return ERROR_DROP;
			}
			if (p->data_len < sizeof(struct ip6_frag)) {
				if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragment Header Invalid Length");
				return ERROR_DROP;
			}
			p->ip6_frag = (struct ip6_frag *)p->data;
			p->data_proto = p->ip6_frag->ip6f_nxt;
			p->data += sizeof(struct ip6_frag);
			p->data_len -= sizeof(struct ip6_frag);
			p->header_len += sizeof(struct ip6_frag);

			/* Fragment checks only apply to packets we forward: an em packet
			 * is a quote, which may be truncated at any length */
			if (!em && (p->ip6_frag->ip6f_offlg & IP6F_MORE_FRAG) &&
					(p->data_len & 0x7)) {
				log_pkt6(LOG_OPT_DROP,p,"Fragment Misaligned");
				return ERROR_DROP;
			}

			if (!em && (uint32_t)ntohs((p->ip6_frag->ip6f_offlg & IP6F_OFF_MASK)) +
					p->data_len > IP_MAXPACKET) {
				log_pkt6(LOG_OPT_DROP,p,"Fragment Reassembly exceeds max size");
				return ERROR_DROP;
			}
		} else {
			/* Otherwise, it's an extension header we should drop */
			if (p->data_len < 2) {
				if(!em) log_pkt6(LOG_OPT_DROP,p,"Extension Header Invalid Length");
				return ERROR_DROP;
			}
			hdr_len = (p->data[1] + 1) * 8;
			if (p->data_len < hdr_len) {
				if(!em) log_pkt6(LOG_OPT_DROP,p,"Extension Header Invalid Length");
				return ERROR_DROP;
			}
			/* If it's a routing header, extract segments left
			* We will drop the packet, but need to finish parsing it first
			*/
			if(p->data_proto == IPPROTO_ROUTING && !seg_left) {
				/* Keep the first Routing Header with Segments Left: a later one
				 * with Segments Left == 0 must not clear it (RFC7915 5.1).
				 * header_len counts every header so far */
				seg_left = ((struct ip6_rthdr *)p->data)->ip6r_segleft;
				seg_ptr = sizeof(struct ip6_hdr) + p->header_len;
			}

			/* Extract next header from extension header */
			p->data_proto = p->data[0];
			p->data += hdr_len;
			p->data_len -= hdr_len;
			p->header_len += hdr_len;
		}
	}

	if (p->data_proto == IPPROTO_ICMPV6) {
		if (p->ip6_frag && (p->ip6_frag->ip6f_offlg & (IP6F_OFF_MASK | IP6F_MORE_FRAG))) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"Fragmented ICMP");
			return ERROR_DROP;
		}
		if (p->data_len < sizeof(struct icmp6_hdr)) {
			if(!em) log_pkt6(LOG_OPT_DROP,p,"ICMP with insufficient header size");
			return ERROR_DROP;
		}
		p->icmp = (struct icmp6_hdr *)(p->data);
	} else if(p->data_proto == IPPROTO_ICMP) { /* ICMPv4, which is not valid to translate */
		if(!em) log_pkt6(LOG_OPT_DROP,p,"IPv6 with IPv4-only Proto");
		return ERROR_DROP;
	}

	/* IF we got a routing header with segments left (non-em packet)
	 * kick back a Parameter Problem pointing to the seg field
	 */
	if(seg_left && !em) {
		seg_ptr += 3;
		log_pkt6(LOG_OPT_REJECT,p,"Routing Header with Segments Left");
		host_send_icmp6_error(ICMP6_PARAM_PROB, ICMP6_PARAMPROB_HEADER, seg_ptr, p);
		return ERROR_DROP;
	}

	return ERROR_NONE;
}

static void xlate_6to4_icmp_error(struct pkt *p)
{
	struct ip4_error header = {0};
	struct iovec iov[2];
	struct pkt p_em;
	uint32_t mtu;
	uint16_t em_len;

	memset(&p_em, 0, sizeof(p_em));
	p_em.data = p->data + sizeof(struct icmp6_hdr);
	p_em.data_len = p->data_len - sizeof(struct icmp6_hdr);

	if (p->icmp->icmp6_type == ICMP6_DST_UNREACH || p->icmp->icmp6_type == ICMP6_TIME_EXCEEDED) {
		em_len = (ntohl(p->icmp->icmp6_data32[0]) >> 21) & 0x7f8;
		if (em_len) {
			if (p_em.data_len < em_len) {
				log_pkt6(LOG_OPT_DROP,p,"ICMP Length Too Short");
				return;
			}
			p_em.data_len = em_len;
		}
	}

	if (parse_ip6(&p_em,1) < 0) {
		log_pkt6(LOG_OPT_DROP,p,"ICMP Error Parsing Embedded Packet");
		return;
	}

	if (p_em.data_proto == IPPROTO_ICMPV6 && p_em.icmp->icmp6_type != ICMP6_ECHO_REQUEST) {
		log_pkt6(LOG_OPT_DROP,p,"ICMP Error with ICMP Error");
		return;
	}

	if (sizeof(struct ip) * 2 + sizeof(struct icmp6_hdr) + p_em.data_len > 576)
		p_em.data_len = 576 - sizeof(struct ip) * 2 -
						sizeof(struct icmp6_hdr);

	switch (p->icmp->icmp6_type) {
	case ICMP6_DST_UNREACH:
		header.icmp.icmp6_type = ICMP_UNREACH;
		header.icmp.icmp6_data32[0] = 0;
		switch (p->icmp->icmp6_code) {
		case ICMP6_DST_UNREACH_NOROUTE:
		dummy();
		case ICMP6_DST_UNREACH_BEYONDSCOPE:
		dummy();
		case ICMP6_DST_UNREACH_ADDR:
			header.icmp.icmp6_code = ICMP_UNREACH_HOST;
			break;
		case ICMP6_DST_UNREACH_ADMIN:
			header.icmp.icmp6_code = ICMP_UNREACH_HOST_PROHIB;
			break;
		case ICMP6_DST_UNREACH_NOPORT:
			header.icmp.icmp6_code = ICMP_UNREACH_PORT;
			break;
		default:
			return;
		}
		break;
	case ICMP6_PACKET_TOO_BIG:
		header.icmp.icmp6_type = ICMP_UNREACH;
		header.icmp.icmp6_code = ICMP_UNREACH_NEEDFRAG;
		mtu = ntohl(p->icmp->icmp6_data32[0]);
		if (mtu < 68) {
			log_pkt6(LOG_OPT_DROP,p,"No MTU in Packet Too Big");
			return;
		}
		if (mtu > gcfg.mtu)
			mtu = gcfg.mtu;
		mtu -= MTU_ADJ;
		header.icmp.icmp6_data32[0] = htonl(mtu);
		break;
	case ICMP6_TIME_EXCEEDED:
		header.icmp.icmp6_type = ICMP_TIMXCEED;
		header.icmp.icmp6_code = p->icmp->icmp6_code;
		header.icmp.icmp6_data32[0] = 0;
		break;
	case ICMP6_PARAM_PROB:
		if (p->icmp->icmp6_code == ICMP6_PARAMPROB_HEADER) {
			static const int32_t new_ptr_tbl[] = {0,1,-1,-1,2,2,9,8};
			int32_t old_ptr = ntohl(p->icmp->icmp6_data32[0]);
			int32_t new_ptr;
			if(old_ptr < 0 || old_ptr > 39) {
				log_pkt6(LOG_OPT_DROP,p,"Parameter Problem Invalid Pointer");
				return;
			} else if(old_ptr > 23) {
				new_ptr = 16;
			} else if(old_ptr > 7) {
				new_ptr = 12;
			} else {
				new_ptr = new_ptr_tbl[old_ptr];
			}
			if(new_ptr < 0) {
				log_pkt6(LOG_OPT_DROP,p,"Parameter Problem Not Translatable");
				return;
			}
			header.icmp.icmp6_type = ICMP_PARAMPROB;
			header.icmp.icmp6_code = ICMP_PARAMPROB_ERRATPTR;
			header.icmp.icmp6_data8[0] = new_ptr;
			break;
		} else if (p->icmp->icmp6_code == ICMP6_PARAMPROB_NEXTHEADER) {
			header.icmp.icmp6_type = ICMP_UNREACH;
			header.icmp.icmp6_code = ICMP_UNREACH_PROTOCOL;
			header.icmp.icmp6_data32[0] = 0;
			break;
		}
		log_pkt6(LOG_OPT_DROP,p,"Parameter Problem Unknown Code");
		return;
	default:
		log_pkt6(LOG_OPT_DROP,p,"ICMP Unknown Type");
		return;
	}

	if (map_ip6_to_ip4(&header.ip4_em.ip_src, &p_em.ip6->ip6_src, 0) ||
			map_ip6_to_ip4(&header.ip4_em.ip_dst,
						&p_em.ip6->ip6_dst, 0)) {
		log_pkt6(LOG_OPT_DROP,p,"Failed to map em src or dest");
		return;
	}
	if(xlate_payload_6to4(&p_em, &header.ip4_em,1) < 0) {
		log_pkt6(LOG_OPT_DROP,p,"Failed to translate em payload");
		return;
	}

	xlate_header_6to4(&p_em, &header.ip4_em,
		ntohs(p_em.ip6->ip6_plen) - p_em.header_len);

	header.ip4_em.ip_sum =
		ip_checksum(&header.ip4_em, sizeof(header.ip4_em));

	//As this is an ICMP error packet, we will not further
	//send errors, so treat return of REJECT = DROP
	if (map_ip6_to_ip4(&header.ip4.ip_src, &p->ip6->ip6_src, 0)) {
		log_pkt6(LOG_OPT_ICMP,p,"Need to rely on fake source");
		//fake source IP is icmp-unmapped-src (default 192.0.0.8)
		header.ip4.ip_src = gcfg.icmp_unmapped_src;
	}

	if (map_ip6_to_ip4(&header.ip4.ip_dst, &p->ip6->ip6_dst, 0)) {
		log_pkt6(LOG_OPT_DROP,p,"Failed to map dest");
		return;
	}

	xlate_header_6to4(p, &header.ip4, sizeof(header.icmp) +
				sizeof(header.ip4_em) + p_em.data_len);
	--header.ip4.ip_ttl;

	header.ip4.ip_sum = ip_checksum(&header.ip4, sizeof(header.ip4));

	header.icmp.icmp6_cksum = 0;
	header.icmp.icmp6_cksum = ones_add(ip_checksum(&header.icmp,
							sizeof(header.icmp) +
							sizeof(header.ip4_em)),
				ip_checksum(p_em.data, p_em.data_len));

	TUN_SET_PROTO(&header.pi, ETH_P_IP);

	iov[0].iov_base = &header;
	iov[0].iov_len = sizeof(header);
	iov[1].iov_base = p_em.data;
	iov[1].iov_len = p_em.data_len;

	if (writev(gcfg.tun_fd, iov, 2) < 0)
		slog(LOG_WARNING, "error writing packet to tun device: %s\n",
			strerror(errno));
}

void handle_ip6(struct pkt *p)
{
	if (parse_ip6(p,0)) return;
	if (p->ip6->ip6_hlim == 0 ||
			p->header_len + p->data_len !=
				ntohs(p->ip6->ip6_plen)) {
		log_pkt6(LOG_OPT_DROP,p,"Insufficient Length");
		return;
	}

	if (p->icmp && ones_add(ip_checksum(p->data, p->data_len),
				ip6_checksum(p->ip6, p->data_len, IPPROTO_ICMPV6))) {
		log_pkt6(LOG_OPT_DROP,p,"ICMP Invalid Checksum");
		return;
	}

	if (IN6_ARE_ADDR_EQUAL(&p->ip6->ip6_dst, &gcfg.local_addr6)) {
		if (p->data_proto == IPPROTO_ICMPV6)
			host_handle_icmp6(p);
		else {
			log_pkt6(LOG_OPT_SELF | LOG_OPT_REJECT,p,"Unknown protocol to self");
			host_send_icmp6_error(ICMP6_PARAM_PROB, ICMP6_PARAMPROB_NEXTHEADER, 6, p);
		}
	} else {
		if (p->ip6->ip6_hlim == 1) {
			log_pkt6(LOG_OPT_ICMP,p,"Time Exceeded");
			host_send_icmp6_error(ICMP6_TIME_EXCEEDED, ICMP6_TIME_EXCEED_TRANSIT, 0, p);
			return;
		}

		if (p->data_proto != IPPROTO_ICMPV6 || 
			p->icmp->icmp6_type == ICMP6_ECHO_REQUEST ||
			p->icmp->icmp6_type == ICMP6_ECHO_REPLY)
			xlate_6to4_data(p);
		else
			xlate_6to4_icmp_error(p);
	}
}
