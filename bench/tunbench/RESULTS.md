# tunbench results

Full results from the tun I/O comparison run on 2026-12-24. See [README.md](README.md) for
how the test works, the topology, and the summary of findings; this file has all the numbers.

**Environment:** 8 vCPU KVM guest (Intel i5-1235U), Debian 13, kernel 6.12, liburing 2.9.
Router = CPUs 0-3 (tun workers plus the router's NIC NAPI threads), endpoints = CPUs 4-7.
All traffic crosses veth pairs with physical-NIC emulation: endpoint senders have TSO/GSO off,
router ingress does GRO, router egress keeps TSO.

**Caveat on scope:** the translator is a 1:1 NAT44 address rewrite, not NAT64. The eBPF "5%" runs
use two synthetic models (5% of flows chosen by hash, 5% of packets chosen at random). Neither
matches the intended definition of the slow path (ICMP, new mappings, ICMP generation, fragments);
see "Open questions" at the end.

## Configurations

| name | tunbench flags | what it models |
|---|---|---|
| single | `-q 0` | tayga `workers=0`: one queue, non-blocking fd, poll()+read()+write() per packet |
| mq1 / mq4 | `-q 1` / `-q 4` | tayga `workers=N`: IFF_MULTI_QUEUE, blocking reads, all workers write via the detached main fd |
| mq4-own | `-q 4 -o` | as mq4, but each worker writes back through its own queue fd |
| vnet1 / vnet4 | `-q N -v` | IFF_VNET_HDR + TUNSETOFFLOAD (CSUM, TSO4/6, ECN, USO4/6): reads/writes GSO packets up to 64 KB |
| uring1 / uring4 | `-q N -u` | io_uring per worker: multishot read into a provided-buffer ring, writes batched per io_uring_enter() |
| vnet-uring4 | `-q 4 -v -u` | both |
| ebpf-flow5+X | tc program `shortcut_flow5.o` | in-kernel translation; ICMP/fragments/options plus 5% of flows (by hash) go to tun, handled by X |
| ebpf-pkt5+X | tc program `shortcut_pkt5.o` | same, but 5% of packets chosen at random (causes reordering inside flows) |
| ebpf-100% | tc program `shortcut_all.o` | everything translatable stays in the kernel (ceiling) |

## Workloads

| name | traffic |
|---|---|
| tcp1 / tcp8 | iperf3 client to server, 1 or 8 streams, 10 s, plus 20 Hz ping for latency under load |
| mix5 / mix30 | mixgen, 5 or 30 users, greedy bulk download per user (capacity test) |
| mix5p / mix30p | same users, bulk paced to 500 / 100 Mbit/s per user (fixed load of ~2.6 / 3.66 Gbit/s) |

Each mixgen user also runs 2 web loops (new TCP connection per object, sizes 1 KB-5 MB, heavy
tailed, ~100 ms think time), a 4 Mbit/s 1200 B UDP video stream, 160 B VoIP echo every 20 ms, and
64 B DNS echo every 250 ms. The first 2 s of each run are excluded.

## Column definitions

* **n**: number of runs (median shown). A few cells have 2 runs: rows from the first pass that ran
  with a stale eBPF filter attached were discarded.
* **router cores**: busy time on CPUs 0-3 (user + sys + softirq), in cores. Includes GRO,
  forwarding and the eBPF program, not just tunbench.
* **tunbench cores**: CPU time of the tunbench process only.
* **B/read**: average L3 bytes per read from tun (about 1100-1400 means one wire packet per read;
  larger means GSO packets).
* **slow %B**: share of bytes the eBPF program sent to userspace (measured from BPF counters).
* **retrans**: TCP retransmitted segments in both endpoint namespaces. Counts above ~20 Gbit/s also
  appear in `ebpf-100%`, which never touches tun, so at those rates they reflect endpoint limits.
* **web<10K**: completion time of web objects up to 10 KB, including TCP connect. p99 values near
  1000 ms are SYN retransmits (1 s initial RTO) after drops in an overloaded queue.

## Main matrix

### tcp1

| config | n | Gbit/s | router cores | Gbit/s per router core | tunbench cores | B/read | slow %B | ping avg/max ms | retrans |
|---|---|---|---|---|---|---|---|---|---|
| single | 3 | 2.97 | 1.42 | 2.09 | 1.00 | 1070 | - | 1.85 / 3.5 | 124 |
| mq1 | 3 | 3.69 | 1.44 | 2.57 | 1.00 | 1091 | - | 1.59 / 2.3 | 216 |
| mq4 | 3 | 4.95 | 2.48 | 2.01 | 1.79 | 1092 | - | 0.11 / 0.7 | 469 |
| mq4-own | 3 | 3.48 | 1.45 | 2.37 | 1.00 | 1094 | - | 1.61 / 3.8 | 148 |
| vnet1 | 3 | 23.72 | 1.73 | 13.69 | 0.92 | 24517 | - | 0.40 / 1.3 | 11778 |
| vnet4 | 3 | 25.95 | 2.16 | 12.96 | 1.25 | 24247 | - | 0.20 / 1.2 | 8239 |
| uring1 | 3 | 4.70 | 1.49 | 3.18 | 1.00 | 1235 | - | 1.48 / 3.3 | 265 |
| uring4 | 3 | 6.25 | 2.44 | 2.56 | 1.69 | 1193 | - | 0.15 / 1.0 | 891 |
| vnet-uring4 | 3 | 20.40 | 1.99 | 10.37 | 1.25 | 26525 | - | 0.19 / 0.6 | 8884 |
| ebpf-flow5+mq4 | 3 | 34.31 | 1.11 | 30.78 | 0.00 | 84 | 0.0 | 0.24 / 3.7 | 13670 |
| ebpf-pkt5+mq4 | 3 | 19.28 | 1.72 | 11.57 | 0.48 | 1396 | 5.0 | 0.17 / 0.8 | 364241 |
| ebpf-flow5+vnet4 | 3 | 34.01 | 1.11 | 30.28 | 0.00 | 84 | 0.0 | 0.25 / 2.1 | 14309 |
| ebpf-pkt5+vnet4 | 3 | 33.83 | 1.31 | 25.48 | 0.15 | 25521 | 5.0 | 0.15 / 0.6 | 20272 |
| ebpf-100% | 3 | 34.09 | 1.09 | 30.43 | 0.00 | 84 | 0.0 | 0.22 / 2.0 | 13774 |

### tcp8

| config | n | Gbit/s | router cores | Gbit/s per router core | tunbench cores | B/read | slow %B | ping avg/max ms | retrans |
|---|---|---|---|---|---|---|---|---|---|
| single | 3 | 2.97 | 1.43 | 2.06 | 1.00 | 1107 | - | 2.20 / 4.4 | 8670 |
| mq1 | 3 | 3.71 | 1.49 | 2.48 | 1.00 | 1134 | - | 1.81 / 2.3 | 10948 |
| mq4 | 3 | 5.77 | 3.86 | 1.50 | 2.84 | 1091 | - | 1.69 / 6.3 | 13624 |
| mq4-own | 3 | 6.34 | 3.98 | 1.59 | 2.83 | 1105 | - | 3.51 / 7.2 | 12715 |
| vnet1 | 3 | 13.82 | 1.46 | 9.34 | 1.00 | 27317 | - | 8.48 / 11.2 | 1919 |
| vnet4 | 3 | 26.01 | 3.57 | 7.31 | 2.52 | 22745 | - | 0.49 / 3.8 | 346676 |
| uring1 | 3 | 4.47 | 1.52 | 2.92 | 1.00 | 1265 | - | 1.65 / 3.0 | 16340 |
| uring4 | 3 | 7.76 | 3.89 | 2.02 | 2.64 | 1159 | - | 1.98 / 7.7 | 22734 |
| vnet-uring4 | 3 | 22.40 | 3.67 | 6.16 | 2.47 | 23582 | - | 0.65 / 4.1 | 253618 |
| ebpf-flow5+mq4 | 3 | 41.35 | 2.95 | 14.00 | 0.31 | 1411 | 1.3 | 0.63 / 5.3 | 428977 |
| ebpf-pkt5+mq4 | 3 | 28.37 | 3.56 | 8.23 | 0.78 | 1384 | 5.0 | 1.03 / 8.2 | 618162 |
| ebpf-flow5+vnet4 | 3 | 42.73 | 2.84 | 15.34 | 0.03 | 27284 | 0.4 | 0.51 / 6.3 | 476348 |
| ebpf-pkt5+vnet4 | 3 | 38.02 | 3.21 | 11.93 | 0.28 | 20357 | 5.0 | 0.57 / 4.7 | 509156 |
| ebpf-100% | 3 | 43.21 | 2.79 | 15.62 | 0.00 | 84 | 0.0 | 0.53 / 4.1 | 474965 |

### mix5

| config | n | Gbit/s | router cores | Gbit/s per router core | tunbench cores | B/read | slow %B | web<10K p50/p99 ms | voip p99 ms | video loss % |
|---|---|---|---|---|---|---|---|---|---|---|
| single | 3 | 2.97 | 1.43 | 2.08 | 1.00 | 1075 | - | 3.9 / 223 | 2.9 | 0.53 |
| mq1 | 3 | 3.62 | 1.49 | 2.43 | 1.00 | 1105 | - | 3.4 / 219 | 2.6 | 0.36 |
| mq4 | 3 | 5.71 | 3.68 | 1.64 | 2.65 | 1085 | - | 2.8 / 11 | 4.0 | 0.27 |
| mq4-own | 3 | 6.67 | 3.68 | 1.81 | 2.73 | 1089 | - | 3.0 / 11 | 4.5 | 0.15 |
| vnet1 | 3 | 14.67 | 1.51 | 9.67 | 1.00 | 25963 | - | 11.4 / 15 | 7.8 | 0.00 |
| vnet4 | 3 | 25.72 | 3.48 | 7.48 | 2.44 | 23308 | - | 1.0 / 1010 | 2.9 | 1.92 |
| uring1 | 3 | 4.63 | 1.51 | 3.08 | 1.00 | 1240 | - | 3.0 / 222 | 2.2 | 0.43 |
| uring4 | 3 | 7.44 | 3.78 | 2.09 | 2.59 | 1159 | - | 2.3 / 10 | 4.0 | 0.72 |
| vnet-uring4 | 3 | 22.84 | 3.49 | 6.57 | 2.37 | 23550 | - | 1.1 / 1011 | 2.1 | 1.03 |
| ebpf-flow5+mq4 | 3 | 42.71 | 2.32 | 18.38 | 0.00 | 847 | 0.0 | 1.6 / 204 | 5.2 | 1.06 |
| ebpf-pkt5+mq4 | 3 | 27.69 | 3.26 | 8.15 | 0.77 | 1390 | 5.0 | 0.5 / 6 | 2.0 | 0.20 |
| ebpf-flow5+vnet4 | 3 | 37.12 | 1.65 | 21.25 | 0.06 | 1562 | 0.0 | 0.5 / 1005 | 1.7 | 0.24 |
| ebpf-pkt5+vnet4 | 3 | 39.58 | 2.68 | 14.36 | 0.25 | 23721 | 5.0 | 1.1 / 29 | 4.6 | 0.35 |
| ebpf-100% | 3 | 43.85 | 2.44 | 17.74 | 0.00 | 488 | 0.0 | 1.7 / 36 | 4.9 | 1.06 |

### mix5p

| config | n | Gbit/s | router cores | Gbit/s per router core | tunbench cores | B/read | slow %B | web<10K p50/p99 ms | voip p99 ms | video loss % |
|---|---|---|---|---|---|---|---|---|---|---|
| single | 3 | 2.54 | 1.24 | 2.06 | 0.85 | 1084 | - | 0.5 / 6 | 3.4 | 0.09 |
| mq1 | 3 | 2.57 | 1.06 | 2.45 | 0.70 | 1120 | - | 0.3 / 6 | 3.2 | 0.03 |
| mq4 | 3 | 2.61 | 1.68 | 1.55 | 1.24 | 1057 | - | 0.2 / 1 | 1.0 | 0.00 |
| mq4-own | 3 | 2.61 | 1.51 | 1.73 | 1.11 | 1066 | - | 0.2 / 3 | 1.1 | 0.00 |
| vnet1 | 3 | 2.61 | 0.39 | 6.67 | 0.19 | 20807 | - | 0.1 / 0 | 0.2 | 0.00 |
| vnet4 | 3 | 2.61 | 0.46 | 5.72 | 0.25 | 19655 | - | 0.2 / 0 | 0.2 | 0.00 |
| uring1 | 3 | 2.60 | 0.91 | 2.85 | 0.57 | 1243 | - | 0.3 / 5 | 2.5 | 0.03 |
| uring4 | 3 | 2.61 | 1.45 | 1.80 | 1.03 | 1121 | - | 0.2 / 1 | 0.6 | 0.00 |
| vnet-uring4 | 2 | 2.61 | 0.48 | 5.45 | 0.27 | 20372 | - | 0.2 / 0 | 0.2 | 0.01 |
| ebpf-flow5+mq4 | 3 | 2.61 | 0.31 | 8.32 | 0.00 | 1222 | 0.2 | 0.1 / 0 | 0.1 | 0.00 |
| ebpf-pkt5+mq4 | 3 | 2.61 | 0.34 | 7.71 | 0.06 | 1414 | 5.0 | 0.1 / 0 | 0.1 | 0.01 |
| ebpf-flow5+vnet4 | 3 | 2.61 | 0.30 | 8.84 | 0.02 | 1001 | 0.3 | 0.1 / 0 | 0.1 | 0.01 |
| ebpf-pkt5+vnet4 | 3 | 2.61 | 0.32 | 8.25 | 0.02 | 15847 | 5.0 | 0.1 / 0 | 0.1 | 0.00 |
| ebpf-100% | 3 | 2.61 | 0.28 | 9.35 | 0.00 | 576 | 0.0 | 0.1 / 0 | 0.1 | 0.00 |

### mix30

| config | n | Gbit/s | router cores | Gbit/s per router core | tunbench cores | B/read | slow %B | web<10K p50/p99 ms | voip p99 ms | video loss % |
|---|---|---|---|---|---|---|---|---|---|---|
| single | 3 | 2.41 | 1.47 | 1.63 | 1.00 | 1054 | - | 5.9 / 1035 | 4.0 | 3.12 |
| mq1 | 3 | 2.88 | 1.52 | 1.89 | 1.00 | 1092 | - | 5.1 / 1033 | 4.7 | 4.03 |
| mq4 | 3 | 5.17 | 3.99 | 1.30 | 2.83 | 1059 | - | 8.5 / 1017 | 13.3 | 1.03 |
| mq4-own | 3 | 5.41 | 4.00 | 1.35 | 2.66 | 1079 | - | 9.0 / 1028 | 10.2 | 1.22 |
| vnet1 | 3 | 10.64 | 1.44 | 7.37 | 1.00 | 15033 | - | 18.0 / 26 | 13.0 | 0.33 |
| vnet4 | 3 | 23.68 | 3.99 | 5.93 | 2.55 | 18147 | - | 3.4 / 1020 | 5.2 | 2.05 |
| uring1 | 3 | 3.50 | 1.54 | 2.28 | 1.00 | 1172 | - | 4.5 / 1032 | 3.4 | 2.36 |
| uring4 | 3 | 6.82 | 4.00 | 1.71 | 2.45 | 1138 | - | 7.8 / 1024 | 8.6 | 1.41 |
| vnet-uring4 | 2 | 20.22 | 3.99 | 5.07 | 2.28 | 17271 | - | 3.3 / 1022 | 3.8 | 1.94 |
| ebpf-flow5+mq4 | 3 | 39.69 | 3.56 | 11.17 | 0.15 | 1192 | 0.5 | 2.5 / 1033 | 4.5 | 4.62 |
| ebpf-pkt5+mq4 | 3 | 26.50 | 3.96 | 6.68 | 0.60 | 1336 | 5.0 | 0.9 / 214 | 14.4 | 0.70 |
| ebpf-flow5+vnet4 | 3 | 39.59 | 3.56 | 11.21 | 0.07 | 7701 | 0.7 | 2.5 / 1032 | 5.4 | 4.95 |
| ebpf-pkt5+vnet4 | 3 | 33.25 | 3.88 | 8.58 | 0.30 | 9597 | 5.0 | 1.1 / 1018 | 7.8 | 2.06 |
| ebpf-100% | 3 | 40.49 | 3.46 | 11.57 | 0.00 | 501 | 0.0 | 3.1 / 1046 | 4.9 | 4.70 |

### mix30p

| config | n | Gbit/s | router cores | Gbit/s per router core | tunbench cores | B/read | slow %B | web<10K p50/p99 ms | voip p99 ms | video loss % |
|---|---|---|---|---|---|---|---|---|---|---|
| single | 3 | 2.19 | 1.42 | 1.53 | 1.00 | 1049 | - | 6.4 / 1035 | 5.6 | 3.64 |
| mq1 | 3 | 2.57 | 1.44 | 1.78 | 1.00 | 1079 | - | 5.2 / 1029 | 6.3 | 3.47 |
| mq4 | 3 | 3.63 | 2.88 | 1.26 | 2.15 | 1027 | - | 0.5 / 8 | 4.8 | 0.10 |
| mq4-own | 3 | 3.63 | 2.80 | 1.29 | 2.10 | 1024 | - | 0.4 / 9 | 5.1 | 0.08 |
| vnet1 | 3 | 3.66 | 0.71 | 5.15 | 0.44 | 9328 | - | 0.2 / 1 | 0.5 | 0.01 |
| vnet4 | 3 | 3.66 | 1.05 | 3.49 | 0.66 | 7093 | - | 0.1 / 0 | 0.2 | 0.01 |
| uring1 | 3 | 3.06 | 1.44 | 2.12 | 0.97 | 1151 | - | 3.4 / 1025 | 4.8 | 1.58 |
| uring4 | 3 | 3.65 | 2.43 | 1.50 | 1.74 | 1073 | - | 0.3 / 4 | 2.3 | 0.05 |
| vnet-uring4 | 2 | 3.66 | 1.11 | 3.30 | 0.70 | 7207 | - | 0.2 / 0 | 0.2 | 0.01 |
| ebpf-flow5+mq4 | 3 | 3.66 | 0.59 | 6.17 | 0.09 | 1348 | 3.8 | 0.1 / 0 | 0.1 | 0.02 |
| ebpf-pkt5+mq4 | 3 | 3.66 | 0.64 | 5.76 | 0.11 | 1339 | 5.0 | 0.1 / 0 | 0.1 | 0.01 |
| ebpf-flow5+vnet4 | 3 | 3.66 | 0.52 | 6.98 | 0.04 | 6725 | 6.4 | 0.1 / 0 | 0.2 | 0.01 |
| ebpf-pkt5+vnet4 | 3 | 3.66 | 0.54 | 6.75 | 0.05 | 6686 | 5.0 | 0.1 / 0 | 0.1 | 0.01 |
| ebpf-100% | 3 | 3.66 | 0.49 | 7.44 | 0.00 | 576 | 0.0 | 0.1 / 0 | 0.1 | 0.01 |

## Follow-up: tun txqueuelen and latency with GSO

tun0 gets an `mq` + `fq_codel` qdisc, but tun accepts packets into its own `txqueuelen`-sized ring
and tail-drops when that ring is full, so fq_codel never sees a backlog. With GSO each ring slot
can hold a 64 KB packet. Workload `tcp8`, 1 run each:

| config | txqueuelen | Gbit/s | ping avg / max ms | TCP retrans | tun0 tx drops |
|---|---|---|---|---|---|
| vnet1 | 500 (default) | 14.58 | 10.48 / 16.0 | 1483 | 0 |
| vnet1 | 100 | 13.76 | 2.44 / 3.4 | 6937 | 442 |
| vnet1 | 32 | 14.25 | 0.42 / 0.9 | 168424 | 12681 |
| mq1 | 500 (default) | 3.62 | 1.87 / 2.4 | 9345 | 12544 |
| mq1 | 100 | 3.46 | 0.39 / 0.8 | 35659 | 43828 |
| mq1 | 32 | 3.14 | 0.11 / 0.3 | 58419 | 80011 |

## Follow-up: UDP (QUIC-like) bulk and UDP GRO forwarding

`iperf3 -u -b 0 -l 1350 -P 4` for 10 s, with `rx-udp-gro-forwarding` off/on on the router
interfaces. The senders are unlimited, so every config is heavily overloaded and loss is high;
treat throughput as a rough ceiling from a single run. "GSO reads" counts tun reads that were
UDP GSO packets.

| config | udp-gro-fwd | received Gbit/s | loss % | router cores | B/read | GSO reads |
|---|---|---|---|---|---|---|
| mq4 | off | 5.21 | 70.4 | 3.78 | 1377 | 0 |
| mq4 | on | 3.88 | 82.5 | 3.93 | 1377 | 0 |
| uring4 | off | 4.92 | 73.7 | 3.88 | 1377 | 0 |
| uring4 | on | 6.50 | 65.2 | 3.92 | 1377 | 0 |
| vnet4 | off | 3.73 | 79.8 | 3.75 | 1377 | 0 |
| vnet4 | on | 5.06 | 73.3 | 3.77 | 2521 | 1411137 |
| ebpf-pkt5+vnet4 | off | 15.24 | 8.4 | 2.38 | 1377 | 0 |
| ebpf-pkt5+vnet4 | on | 14.81 | 34.2 | 2.24 | 7377 | 169429 |

## Follow-up: eBPF fast-path skb sizes

From the BPF counters: the fast path gets GRO'd packets from the ingress NIC whether or not tun has
offloads enabled. Without tun offloads, packets diverted to userspace are segmented back to wire
size before tun. Representative runs:

| config | workload | fast path B/skb | slow path B/skb | tun B/read |
|---|---|---|---|---|
| ebpf-flow5+mq4 | tcp1 | ~26,700 | 98 (ICMP only) | 83 |
| ebpf-pkt5+mq4 | tcp1 | ~11,900 | ~11,900 | ~1,400 |
| ebpf-pkt5+vnet4 | tcp1 | ~25,750 | ~25,600 | ~25,500 |
| ebpf-flow5+mq4 | mix30p | ~6,900 | 2,900-8,900 | ~1,300 |
| ebpf-pkt5+mq4 | mix30p | ~6,200 | ~6,300 | ~1,340 |
| ebpf-pkt5+vnet4 | mix30p | ~6,700 | ~6,700 | ~6,700 |

## Follow-up: CPU profile of one tun worker

`perf record -C 0` for 5 s during `tcp1`, single worker pinned to CPU 0 (shared with router NAPI
threads). Top symbols, self time. The guest has no PMU, so samples bunch at irq-enable points
(`_raw_spin_unlock_irqrestore` is inflated). The unresolved `[.]` entry is userspace (translation
plus libc). "-" means below the 0.7% reporting cutoff. Full output: [profile.txt](profile.txt).

| symbol | mq1 | uring1 | vnet1 |
|---|---|---|---|
| _raw_spin_unlock_irqrestore | 8.73% | 5.12% | 6.49% |
| _copy_to_iter (read copy) | 5.63% | 7.18% | 19.66% |
| _copy_from_iter (write copy) | 1.16% | 1.78% | 7.36% |
| userspace `[.]` | 4.31% | - | 1.15% |
| __alloc_skb | 4.22% | 5.54% | 2.10% |
| do_syscall_64 | 3.81% | - | 0.97% |
| fib_table_lookup | 3.13% | 3.24% | 0.93% |
| net_rx_action | 2.27% | 2.73% | 0.70% |
| vfs_write + fdget_pos | 2.60% | - | - |
| io_submit_sqes | - | 1.26% | - |
| pv_native_safe_halt (idle) | - | - | 10.00% |
| clear_page_erms | - | - | 6.94% |

Syscall entry/exit is about 6% of the mq1 worker's time; the rest is per-skb kernel work, which
is why io_uring gains only 20-35%. With GSO the copy dominates and the core is partly idle.

## Open questions

* **Slow-path model.** The intended 5% is packets that are hard to translate: ICMP, new mappings,
  ICMP generation, and possibly fragments. These are small, mostly non-GRO packets that do not
  split bulk flows, so:
  * the random-packet results (reordering, 19 Gbit/s single stream) are overly pessimistic;
  * slow-path load is about packets per second: one plain worker handled ~420k packets/s here,
    so at 5% of packets one slow-path core covers ~8 Mpps of total traffic;
  * "new mapping" has a race: once userspace installs the BPF map entry, later packets take the
    fast path and can overtake earlier packets still queued in tun (matters for back-to-back UDP,
    not for a TCP SYN).
  A test mode matching this definition (ICMP, fragments and unmapped hosts to userspace; traffic
  mix with 5% ICMP/fragmented packets; userspace installing map entries) has not been run yet.
* **eBPF and GSO are independent.** The fast path uses ingress NIC GRO and egress NIC TSO; tun
  offloads only affect the userspace path. For NAT64, newer kernels reportedly no longer adjust
  `gso_size` in `bpf_skb_change_proto()`, so 4->6 GSO packets whose segments only just fit the
  IPv4 MTU may exceed the IPv6 MTU when MTUs differ. Not verified here.
