#!/usr/bin/env python3
"""Follow-up experiments (run as root after setup.sh up):
  profile : perf profile of the single tun worker (CPU 0) during one TCP stream
  udp     : QUIC-like UDP bulk (4 x 1350B streams), with/without UDP GRO forwarding
"""
import json, re, subprocess, sys, time, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run
from run import sh, ns, Tun, HERE

OUT = os.path.join(HERE, "extra.jsonl")


def profile(cfg, args, sp):
    t = Tun(args, None)
    try:
        ip = subprocess.Popen(ns("cli", "taskset -c 4-7 iperf3 -c 10.99.0.2 -t 9").split(),
                              stdout=subprocess.DEVNULL)
        time.sleep(2)
        data = f"{sp}/perf-{cfg}.data"
        sh(f"perf record -q -C 0 -g -o {data} -- sleep 5")
        ip.wait()
        r = sh(f"perf report -i {data} --no-children --sort sym --stdio -g none --percent-limit 0.7 2>/dev/null")
        rep = "\n".join(l for l in r.stdout.splitlines() if l.strip() and not l.startswith("#"))
        print(f"===== {cfg} =====\n{rep}\n", flush=True)
    finally:
        t.close()


def udp(cfg, args, bpf, gro_fwd):
    for d in ("r0", "r1"):
        sh(ns("rtr", f"ethtool -K {d} rx-udp-gro-forwarding {'on' if gro_fwd else 'off'}"))
    t = Tun(args, bpf)
    try:
        s0 = t.stats()
        c0 = run.cpu_snapshot()
        r = sh(ns("cli", "taskset -c 4-7 iperf3 -c 10.99.0.2 -u -b 0 -l 1350 -P 4 -t 10 -J"))
        c1 = run.cpu_snapshot()
        s1 = t.stats()
        j = json.loads(r.stdout)["end"]["sum"]
        busy, _ = run.cpu_delta(c0, c1)
        a, b = run.sum_workers(s0), run.sum_workers(s1)
        d = {k: b[k] - a[k] for k in a}
        res = dict(exp="udp", config=cfg, udp_gro_fwd=gro_fwd,
                   rx_mbps=j["bits_per_second"] * (1 - j["lost_percent"] / 100) / 1e6,
                   lost_pct=j["lost_percent"],
                   router_cores=sum(busy[c] for c in range(4)) / 100,
                   reads=d["pkts"], gso_reads=d["gso"],
                   B_per_read=d["bytes"] / d["pkts"] if d["pkts"] else 0)
        print(res, flush=True)
        open(OUT, "a").write(json.dumps(res) + "\n")
    finally:
        t.close()
        for d in ("r0", "r1"):
            sh(ns("rtr", f"ethtool -K {d} rx-udp-gro-forwarding off"))


if __name__ == "__main__":
    what = sys.argv[1]
    sh(ns("srv", "taskset -c 4-7 iperf3 -s -D"))
    time.sleep(0.5)
    try:
        if what == "profile":
            sp = sys.argv[2]
            for cfg, args in [("mq1", "-q 1"), ("uring1", "-q 1 -u"), ("vnet1", "-q 1 -v")]:
                profile(cfg, args, sp)
        elif what == "udp":
            for cfg, args, bpf in [("mq4", "-q 4", None), ("uring4", "-q 4 -u", None),
                                   ("vnet4", "-q 4 -v", None),
                                   ("ebpf-pkt5+vnet4", "-q 4 -v", "shortcut_pkt5.o")]:
                for g in (False, True):
                    udp(cfg, args, bpf, g)
    finally:
        sh("pkill -x iperf3")
