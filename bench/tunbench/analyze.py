#!/usr/bin/env python3
"""Summarise results*.jsonl into markdown tables (median across repeats)."""
import json, statistics, sys, glob, os
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
files = sys.argv[1:] or glob.glob(os.path.join(HERE, "results*.jsonl"))
rows = []
for f in files:
    for l in open(f):
        r = json.loads(l)
        if r["mbps"] > 0:
            rows.append(r)

order = ["single", "mq1", "mq4", "mq4-own", "vnet1", "vnet4", "uring1", "uring4",
         "vnet-uring4", "ebpf-flow5+mq4", "ebpf-pkt5+mq4", "ebpf-flow5+vnet4",
         "ebpf-pkt5+vnet4", "ebpf-100%"]
g = defaultdict(list)
for r in rows:
    g[(r["workload"], r["config"])].append(r)


def med(rs, fn):
    v = [x for x in (fn(r) for r in rs) if x is not None]
    return statistics.median(v) if v else None


def lat(r, k, p):
    v = r.get(k)
    return v[p] if v else None


def fmt(v, f="{:.0f}"):
    return "-" if v is None else f.format(v)


def slow_share(r):
    b = r["bpf"]
    tot = b["fast_B"] + b["slow_B"]
    return 100.0 * b["slow_B"] / tot if tot else None


for wl in ["tcp1", "tcp8", "mix5", "mix5p", "mix30", "mix30p"]:
    print(f"\n### {wl}\n")
    mix = wl.startswith("mix")
    hdr = ["config", "n", "Gbit/s", "router cores", "Gbit/s per router core",
           "tunbench cores", "B/read", "slow %B"]
    hdr += ["web<10K p50/p99 ms", "voip p99 ms", "video loss %"] if mix else ["ping avg/max ms", "retrans"]
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    for c in order:
        rs = g.get((wl, c))
        if not rs:
            continue
        gb = med(rs, lambda r: r["mbps"] / 1000)
        rc = med(rs, lambda r: r["router_cpu_cores"])
        eff = med(rs, lambda r: r["mbps"] / 1000 / r["router_cpu_cores"])
        tc = med(rs, lambda r: r["tunbench_cpu_cores"])
        bpr = med(rs, lambda r: r["tun"]["bytes"] / r["tun"]["pkts"] if r["tun"]["pkts"] else None)
        ss = med(rs, slow_share) if "ebpf" in c else None
        cells = [c, str(len(rs)), fmt(gb, "{:.2f}"), fmt(rc, "{:.2f}"), fmt(eff, "{:.2f}"),
                 fmt(tc, "{:.2f}"), fmt(bpr), fmt(ss, "{:.1f}")]
        if mix:
            cells += [fmt(med(rs, lambda r: lat(r, "web_small", "p50_ms")), "{:.1f}") + " / " +
                      fmt(med(rs, lambda r: lat(r, "web_small", "p99_ms")), "{:.0f}"),
                      fmt(med(rs, lambda r: lat(r, "voip_rtt", "p99_ms")), "{:.1f}"),
                      fmt(med(rs, lambda r: r["video_loss_pct"]), "{:.2f}")]
        else:
            cells += [fmt(med(rs, lambda r: r.get("ping_avg_ms")), "{:.2f}") + " / " +
                      fmt(med(rs, lambda r: r.get("ping_max_ms")), "{:.1f}"),
                      fmt(med(rs, lambda r: r["tcp_retrans"]))]
        print("| " + " | ".join(cells) + " |")
