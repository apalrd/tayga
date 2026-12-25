# tunbench: Linux tun I/O methods for tayga

A minimal tun "translator" (stateless 1:1 NAT44 address rewrite with incremental
checksums, a cheap stand-in for SIIT header work), used to compare these approaches:
single queue, IFF_MULTI_QUEUE, virtio-net header offloads (GSO/GRO), io_uring,
and a tc-eBPF fast path that sends only a fraction of traffic to userspace.

## Files

| file | what |
|---|---|
| `tunbench.c` | the tun program. `-q 0` single queue + poll (tayga `workers=0`), `-q N` multiqueue (tayga `workers=N`, writes via the detached main fd like tayga; `-o` = write via own queue), `-v` IFF_VNET_HDR + TUNSETOFFLOAD, `-u` io_uring (multishot read + provided buffer ring, batched writes) |
| `shortcut.bpf.c` | tc ingress program: translates in kernel, `bpf_fib_lookup` + `bpf_redirect`; ICMP/fragments/options plus 5% of flows (`_flow5`) or 5% of packets (`_pkt5`) go to tun instead |
| `mixgen.c` | traffic generator for the "internet mix" (per user: 1 bulk TCP download, 2 web loops with new TCP connection per object and heavy-tailed sizes 1KB-5MB, 4 Mbit/s 1200B UDP video, 160B/20ms VoIP echo, 64B/250ms DNS echo) |
| `setup.sh` | 3-namespace topology (cli - rtr - srv), NIC emulation, CPU pinning |
| `run.py` / `analyze.py` | matrix runner (JSONL) and table generator |
| `extra.py` | perf profile + UDP (QUIC-like) GRO-forwarding experiment |
| `results*.jsonl`, `extra.jsonl`, `profile.txt` | raw results from the run summarised below; [RESULTS.md](RESULTS.md) has every table |

```
make && sudo ./setup.sh up && sudo ./run.py -r 3 && ./analyze.py
```

## Test setup

* 8 vCPU KVM guest (i5-1235U), kernel 6.12. Router = CPUs 0-3 (tun workers **and** the
  router's NIC NAPI threads, like a real box), endpoints = CPUs 4-7.
* **Physical NIC emulation.** Endpoint veths have TSO/GSO off, so only MTU-sized frames go on the
  "wire". Router ingress veths have GRO on (NAPI, 4 RSS-like queues, threaded), like a NIC driver.
  Router egress keeps TSO on, like hardware TSO. Without this, veth would pass 64 KB TSO skbs
  end-to-end and every offload result would be wildly inflated.
* Workloads (10 s each, 3 repeats, median shown):
  * `tcp1` / `tcp8`: iperf3, 1 or 8 streams, plus a 20 Hz ping for latency under load.
  * `mix5` / `mix30`: 5 or 30 users with greedy bulk downloads (a capacity test).
  * `mix5p` / `mix30p`: the same users, with bulk paced to 500 or 100 Mbit/s per user. This fixed,
    realistic load of 2.6 / 3.66 Gbit/s measures CPU cost and latency rather than capacity.
* "Router cores" = busy time on CPUs 0-3 (user + sys + softirq), i.e. everything the router spends,
  including GRO, forwarding, and the eBPF program.

## Results (median of 3)

Throughput (Gbit/s) and router CPU (cores of the 4 available):

| config | tcp1 | Gbit/s per core (tcp1) | tcp8 | mix5 greedy | mix30 greedy | mix30p: CPU for 3.66 Gbit/s | mix30p web<10KB p99 |
|---|---|---|---|---|---|---|---|
| single (tayga workers=0) | 2.97 | 2.1 | 2.97 | 2.97 | 2.41 | can't keep up (2.19 Gbit/s) | 1035 ms |
| mq1 | 3.69 | 2.6 | 3.71 | 3.62 | 2.88 | can't keep up (2.57) | 1029 ms |
| mq4 (tayga workers=4) | 4.95 | 2.0 | 5.77 | 5.71 | 5.17 | 2.88 cores | 8 ms |
| mq4, write own queue | 3.48 | 2.4 | 6.34 | 6.67 | 5.41 | 2.80 | 9 ms |
| uring1 | 4.70 | 3.2 | 4.47 | 4.63 | 3.50 | can't keep up (3.06) | 1025 ms |
| uring4 | 6.25 | 2.6 | 7.76 | 7.44 | 6.82 | 2.43 | 4 ms |
| **vnet1** (GSO, 1 queue) | **23.7** | **13.7** | 13.8 | 14.7 | 10.6 | **0.71** | 1 ms |
| **vnet4** | **26.0** | 13.0 | **26.0** | **25.7** | **23.7** | 1.05 | 0 ms |
| vnet + uring4 | 20.4 | 10.4 | 22.4 | 22.8 | 20.2 | 1.11 | 0 ms |
| eBPF, 5% flows slow (mq4) | 34.3* | 30.8 | 41.4 | 42.7 | 39.7 | 0.59 | 0 ms |
| eBPF, 5% packets slow (mq4) | 19.3 | 11.6 | 28.4 | 27.7 | 26.5 | 0.64 | 0 ms |
| eBPF, 5% flows slow (vnet4) | 34.0* | 30.3 | 42.7 | 37.1 | 39.6 | 0.52 | 0 ms |
| **eBPF, 5% packets slow (vnet4)** | **33.8** | 25.5 | **38.0** | **39.6** | **33.3** | **0.54** | 0 ms |
| eBPF 100% (ceiling) | 34.1 | 30.4 | 43.2 | 43.9 | 40.5 | 0.49 | 0 ms |

\* With per-flow selection, a single stream is either all fast or all slow; here it hashed fast.
The ~34-43 Gbit/s eBPF ceiling is the **endpoints'** limit (CPUs 4-7 saturated), not the router's.
Full per-workload tables (latency, loss, bytes per read, slow-path share) can be regenerated with
`./analyze.py`.

### Findings

1. **Segmentation offload (IFF_VNET_HDR) is the dominant win among tun-based options: 5-6x per core.**
   One worker moves 23.7 Gbit/s of a single TCP stream (vs 3.7 for mq1). Reads average
   24 KB for one stream, falling to 15-18 KB with 30 greedy users and about 7 KB with 30 paced users.
   With many slower, interleaved flows, each NAPI poll has less to coalesce. At a realistic paced
   load (mix30p) the router needs 0.7-1.05 cores instead of 2.9.
   *Caveat:* the gain scales with how well the ingress NIC's GRO coalesces. Thousands of low-rate flows
   coalesce less than this test does, so expect the per-packet regime to come back gradually. The
   egress side needs TSO on the NIC; without it the kernel does software GSO, which costs CPU but is
   still far cheaper than per-packet tun writes.
2. **io_uring adds 20-35% in the per-packet regime, and is slightly negative with GSO.** The profile
   (`profile.txt`) shows why. Syscall entry/exit is only ~6% of a worker's time, and all userspace work
   (translation + libc) ~4%. The rest is per-skb kernel work (alloc, copy, FIB lookup, forwarding, NAPI
   scheduling), and batching submissions can't remove it. With 64 KB GSO reads the cost is the copy,
   and io_uring's multishot/buffer-ring overhead makes it slightly slower (20.4 vs 26.0 Gbit/s).
3. **Multiqueue scales poorly per core:** 4 workers give 1.6-1.8x one worker (2.0 vs 2.6 Gbit/s per core).
   They share the 4 router cores with the NIC NAPI threads, and every packet crosses CPUs.
   It is still required to absorb a many-user load at all: single/mq1/uring1 cannot carry the
   3.66 Gbit/s paced 30-user mix, and their latency collapses (1 s p99, 3-4% video loss).
4. **tayga's "workers write through the detached main fd" is a reasonable accident.** When a worker
   writes on its own queue, tun's automq flow steering sends the reverse direction of that flow back
   to the same queue. That puts data and ACKs of one TCP stream on one core (single stream 3.5 vs
   4.95 Gbit/s), but it is 5-17% better with many flows. It is not a major lever either way.
5. **tayga's `workers=0` loop pays for one poll() per packet:** single is 20% slower than mq1, which is
   the same code doing blocking reads. Reading until EAGAIN after each poll() would recover most of that.
6. **eBPF fast path: with 5% slow, it stays close to the 100%-fast ceiling, as long as whole flows stay
   on one path.** Per-flow selection is within noise of the ceiling. Random per-packet selection
   with a vnet slow path is 5-18% lower at the (endpoint-limited) greedy rates. At the paced 30-user mix the router uses 0.52-0.64 cores (vs 0.49 for 100% fast, 1.05 for
   vnet4, 2.88 for mq4). Per-*packet* splitting causes reordering. With an mq4 (non-GSO) slow path a
   single stream falls from 34 to 19 Gbit/s with 360k retransmits, because a diverted 64 KB GRO
   packet is re-segmented and arrives late. With a vnet4 slow path the diverted super-packet goes
   through whole and the loss nearly vanishes (33.8 Gbit/s, 20k retransmits). So pair the eBPF path
   with a vnet-capable slow path, and steer by flow or packet type, not randomly.
7. **Bufferbloat with GSO.** tun gets an fq_codel qdisc, but tun accepts packets into its own
   `txqueuelen`-sized ring and tail-drops when that's full, so fq_codel never sees a backlog. With
   GSO each slot can hold 64 KB, so the default 500 slots means up to ~32 MB of buffering (vnet1 tcp8:
   10.5 ms ping under load). `txqueuelen 100` cut that to 2.4 ms at about the same throughput
   (13.8 vs 14.6 Gbit/s); `32` reached 0.4 ms but with heavy drops. A vnet-enabled tayga should
   lower txqueuelen or size it in bytes.
8. **UDP/QUIC gets no GSO benefit by default.** In the QUIC-like UDP test (`extra.jsonl`, overloaded
   4 x 1350B senders, so noisy), every tun mode tops out around 4-6 Gbit/s. With
   `ethtool -K <nic> rx-udp-gro-forwarding on` plus TUN_F_USO4/6, GRO only coalesced about 2.5 KB per
   read. The eBPF path forwarded ~15 Gbit/s.

### What changes for real NAT64 (vs this NAT44 stand-in)

* **vnet header:** tayga must rewrite `gso_type` (TCPV4 <-> TCPV6, UDP_L4), `hdr_len`, and
  `csum_start` (+/-20). With NEEDS_CSUM the L4 field holds the *non-complemented pseudo-header sum*,
  which must be recomputed for the new address family (DATA_VALID packets get the normal update).
  For 4->6 the segments grow by 20 bytes: lower `gso_size` by 20 (the kernel re-segments to fit;
  TCP doesn't care), or send PTB/fragment as today. Non-GSO packets (ICMP, fragments) keep the
  existing code path.
* **eBPF:** NAT64 in tc is a known pattern (Android's clatd, Cilium). It uses `bpf_skb_change_proto()`,
  which also fixes GSO metadata. Dynamic-pool mapping creation, ICMP errors, fragments, and
  extension headers would be the natural slow path, which is per-flow/per-type rather than random.

### Caveats

Everything runs in one VM on veth. Real NIC drivers add their own per-packet cost (same in every
mode), and GRO coalescing on real hardware depends on interrupt moderation. TCP retransmit counts
above ~20 Gbit/s also appear in `ebpf-100%`, which never touches tun, so they are endpoint
artifacts. `perf` in the guest has no PMU, so samples bunch at irq-enable points (the inflated
`_raw_spin_unlock_irqrestore`).
