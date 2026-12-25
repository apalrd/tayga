/*
 * tc ingress "fast path" for the tunbench 1:1 NAT44 translation.
 *
 * Packets for the translated prefixes (10.99/16, 10.98/16) are rewritten in
 * the kernel and redirected straight to the egress interface, bypassing tun.
 * Packets that "cannot take the shortcut" are passed up the stack untouched,
 * where the route to tun0 delivers them to the userspace translator:
 *   - non TCP/UDP (ICMP etc.), IP options, fragments  (always)
 *   - SLOW_PCT % of flows  (SLOW_MODE 0, chosen by flow hash)
 *   - SLOW_PCT % of packets (SLOW_MODE 1, random per skb - causes reordering)
 *
 * Runs after GRO, so it sees (and translates) GSO super-packets.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef SLOW_PCT
#define SLOW_PCT 5
#endif
#ifndef SLOW_MODE
#define SLOW_MODE 0
#endif
#define AF_INET 2

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} sc_stats SEC(".maps");

static __always_inline void count(__u32 k, __u64 bytes)
{
	__u64 *v = bpf_map_lookup_elem(&sc_stats, &k);
	if (v) *v += 1;
	k++;
	v = bpf_map_lookup_elem(&sc_stats, &k);
	if (v) *v += bytes;
}

#define IP_OFF ETH_HLEN
#define CSUM_OFF (IP_OFF + 10)
#define SADDR_OFF (IP_OFF + 12)
#define DADDR_OFF (IP_OFF + 16)

SEC("tc")
int shortcut(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip = data + ETH_HLEN;

	if ((void *)(ip + 1) > end) return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

	__u8 *d = (__u8 *)&ip->daddr, *s = (__u8 *)&ip->saddr;
	if (d[0] != 10 || (d[1] != 99 && d[1] != 98)) return TC_ACT_OK; /* not ours */

	int slow = 0;
	if (ip->ihl != 5 || (ip->frag_off & bpf_htons(0x3fff)) ||
	    (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP))
		slow = 1;
#if SLOW_PCT > 0
#if SLOW_MODE == 1
	else if (bpf_get_prandom_u32() % 100 < SLOW_PCT)
		slow = 1;
#else
	else if (bpf_get_hash_recalc(skb) % 100 < SLOW_PCT)
		slow = 1;
#endif
#endif
	if (slow) {
		count(2, skb->len);
		return TC_ACT_OK; /* normal routing -> tun0 -> userspace */
	}

	__u32 os = ip->saddr, od = ip->daddr, ns = os, nd = od;
	__u8 *nsb = (__u8 *)&ns, *ndb = (__u8 *)&nd;
	ndb[1] = (d[1] == 99) ? 2 : 1;
	if (s[1] == 1) nsb[1] = 98;
	else if (s[1] == 2) nsb[1] = 99;
	else return TC_ACT_OK;

	__u8 proto = ip->protocol;
	__u32 l4c = IP_OFF + 20 + (proto == IPPROTO_TCP ? 16 : 6);
	__u64 l4f = BPF_F_PSEUDO_HDR | 4 |
		    (proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0);

	/* TTL decrement (we're a router) */
	__u16 oldttl = *(__u16 *)&ip->ttl;
	if (ip->ttl <= 1) return TC_ACT_OK;
	__u16 newttl = bpf_htons(bpf_ntohs(oldttl) - 0x100);

	bpf_l4_csum_replace(skb, l4c, os, ns, l4f);
	bpf_l4_csum_replace(skb, l4c, od, nd, l4f);
	bpf_l3_csum_replace(skb, CSUM_OFF, os, ns, 4);
	bpf_l3_csum_replace(skb, CSUM_OFF, od, nd, 4);
	bpf_l3_csum_replace(skb, CSUM_OFF, oldttl, newttl, 2);
	bpf_skb_store_bytes(skb, SADDR_OFF, &ns, 4, 0);
	bpf_skb_store_bytes(skb, DADDR_OFF, &nd, 4, 0);
	bpf_skb_store_bytes(skb, IP_OFF + 8, &newttl, 2, 0);

	struct bpf_fib_lookup fib = {};
	fib.family = AF_INET;
	fib.ipv4_src = ns;
	fib.ipv4_dst = nd;
	fib.l4_protocol = proto;
	fib.ifindex = skb->ingress_ifindex;
	/* tot_len = 0: kernel checks MTU against the skb (GSO aware) */

	int rc = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
	count(0, skb->len);
	if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
		bpf_skb_store_bytes(skb, 0, fib.dmac, ETH_ALEN, 0);
		bpf_skb_store_bytes(skb, ETH_ALEN, fib.smac, ETH_ALEN, 0);
		return bpf_redirect(fib.ifindex, 0);
	}
	if (rc == BPF_FIB_LKUP_RET_NO_NEIGH)
		return bpf_redirect_neigh(fib.ifindex, NULL, 0, 0);
	return TC_ACT_OK; /* already translated; let the stack route it */
}

char _license[] SEC("license") = "GPL";
