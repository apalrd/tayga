#!/usr/bin/env python3
"""Run the tun I/O benchmark matrix. Must run as root (after setup.sh up).

usage: run.py [-o results.jsonl] [-r repeats] [-c config,...] [-w workload,...]
"""
import argparse, json, os, re, signal, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
RCPUS, ECPUS = list(range(0, 4)), list(range(4, 8))
ECPU_STR = "4-7"

CONFIGS = {
    # name: (tunbench args, bpf object or None)
    "single":       ("-q 0", None),        # tayga workers=0
    "mq1":          ("-q 1", None),        # tayga workers=1
    "mq4":          ("-q 4", None),        # tayga workers=4
    "mq4-own":      ("-q 4 -o", None),     # mq, each worker writes its own queue
    "vnet1":        ("-q 1 -v", None),
    "vnet4":        ("-q 4 -v", None),
    "uring1":       ("-q 1 -u", None),
    "uring4":       ("-q 4 -u", None),
    "vnet-uring4":  ("-q 4 -v -u", None),
    "ebpf-flow5+mq4":   ("-q 4", "shortcut_flow5.o"),
    "ebpf-pkt5+mq4":    ("-q 4", "shortcut_pkt5.o"),
    "ebpf-flow5+vnet4": ("-q 4 -v", "shortcut_flow5.o"),
    "ebpf-pkt5+vnet4":  ("-q 4 -v", "shortcut_pkt5.o"),
    "ebpf-100%":        ("-q 4", "shortcut_all.o"),  # ceiling: nothing to userspace
}

WORKLOADS = {
    "tcp1":    ("iperf", 1),
    "tcp8":    ("iperf", 8),
    "mix5":    ("mix", "-n 5"),             # 5 users, greedy bulk download each
    "mix5p":   ("mix", "-n 5 -b 500"),      # 5 users, bulk paced to 500 Mbit/s each
    "mix30":   ("mix", "-n 30"),            # 30 users, greedy
    "mix30p":  ("mix", "-n 30 -b 100"),     # 30 users, bulk paced to 100 Mbit/s each
}
DUR = 10


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def ns(n, cmd):
    return f"ip netns exec {n} {cmd}"


def cpu_snapshot():
    out = {}
    with open("/proc/stat") as f:
        for line in f:
            m = re.match(r"cpu(\d+) (.*)", line)
            if m:
                v = list(map(int, m.group(2).split()))
                idle = v[3] + v[4]
                out[int(m.group(1))] = (sum(v), idle, v[5] + v[6])  # total, idle, irq+softirq
    return out


def cpu_delta(a, b):
    busy, soft = {}, {}
    for c in a:
        tot = b[c][0] - a[c][0]
        busy[c] = 100.0 * (tot - (b[c][1] - a[c][1])) / tot if tot else 0
        soft[c] = 100.0 * (b[c][2] - a[c][2]) / tot if tot else 0
    return busy, soft


def proc_cpu(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            v = f.read().rsplit(")", 1)[1].split()
        return int(v[11]) + int(v[12])  # utime+stime, ticks
    except Exception:
        return 0


def link_stats(nsname, dev):
    r = sh(f"ip -n {nsname} -s -j link show {dev}")
    try:
        s = json.loads(r.stdout)[0]["stats64"]
        return {"rx_drop": s["rx"]["dropped"], "tx_drop": s["tx"]["dropped"],
                "rx_pk": s["rx"]["packets"], "tx_pk": s["tx"]["packets"]}
    except Exception:
        return {}


def bpf_stats():
    r = sh("bpftool map dump name sc_stats -j")
    tot = [0, 0, 0, 0]
    try:
        for m in json.loads(r.stdout):
            for e in m["elements"]:
                f = e["formatted"]
                tot[f["key"]] += sum(v["value"] for v in f["values"])
    except Exception:
        pass
    return tot


def tcp_retrans():
    # cumulative retransmitted segments in the sender namespaces
    t = 0
    for n in ("cli", "srv"):
        r = sh(ns(n, "nstat -az TcpRetransSegs"))
        m = re.search(r"TcpRetransSegs\s+(\d+)", r.stdout)
        if m:
            t += int(m.group(1))
    return t


class Tun:
    def __init__(self, args, bpf):
        self.bpf = bpf
        self.p = subprocess.Popen(ns("rtr", f"{HERE}/tunbench {args}").split(),
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        assert self.p.stdout.readline().strip() == "READY"
        time.sleep(0.2)
        self.pid = int(sh("pgrep -n -x tunbench").stdout.strip())
        sh(ns("rtr", "ip link set tun0 up"))
        sh(ns("rtr", "ip route add 10.99.0.0/16 dev tun0"))
        sh(ns("rtr", "ip route add 10.98.0.0/16 dev tun0"))
        for d in ("r0", "r1"):  # never inherit a stale filter
            sh(ns("rtr", f"tc qdisc del dev {d} clsact"))
        if bpf:
            for d in ("r0", "r1"):
                sh(ns("rtr", f"tc qdisc add dev {d} clsact"))
                r = sh(ns("rtr", f"tc filter add dev {d} ingress bpf da obj {HERE}/{bpf} sec tc"))
                if r.returncode:
                    raise RuntimeError(r.stderr)
        r = sh(ns("cli", "ping -c 3 -i 0.2 -W 1 10.99.0.2"))
        if " 0% packet loss" not in r.stdout:
            raise RuntimeError("no connectivity: " + r.stdout)

    def stats(self):
        os.kill(self.pid, signal.SIGUSR1)
        return json.loads(self.p.stdout.readline())

    def close(self):
        if self.bpf:
            for d in ("r0", "r1"):
                sh(ns("rtr", f"tc qdisc del dev {d} clsact"))
        os.kill(self.pid, signal.SIGTERM)
        try:
            self.p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.kill(self.pid, signal.SIGKILL)
        time.sleep(0.5)


def sum_workers(s):
    keys = s["workers"][0].keys()
    return {k: sum(w[k] for w in s["workers"]) for k in keys}


def run_one(tun, wl):
    kind, arg = WORKLOADS[wl]
    t0s, bpf0, ret0 = tun.stats(), bpf_stats(), tcp_retrans()
    l0 = {d: link_stats("rtr", d) for d in ("tun0", "r0", "r1")}
    c0, pc0, t0 = cpu_snapshot(), proc_cpu(tun.pid), time.time()
    res = {}
    if kind == "iperf":
        ping = subprocess.Popen(ns("cli", f"ping -q -i 0.05 -w {DUR} 10.99.0.2").split(),
                                stdout=subprocess.PIPE, text=True)
        r = sh(ns("cli", f"taskset -c {ECPU_STR} iperf3 -c 10.99.0.2 -t {DUR} -P {arg} -J -O 1"))
        j = json.loads(r.stdout)
        res["mbps"] = j["end"]["sum_received"]["bits_per_second"] / 1e6
        res["retrans_iperf"] = j["end"]["sum_sent"].get("retransmits", 0)
        pout = ping.communicate()[0]
        m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", pout)
        lm = re.search(r"(\d+)% packet loss", pout)
        if m:
            res["ping_avg_ms"], res["ping_max_ms"] = float(m.group(2)), float(m.group(3))
        if lm:
            res["ping_loss_pct"] = int(lm.group(1))
    else:
        r = sh(ns("cli", f"taskset -c {ECPU_STR} {HERE}/mixgen -c 10.99.0.2 -t {DUR + 2} {arg}"))
        j = json.loads(r.stdout)
        res.update(j)
        res["mbps"] = j["bulk_mbps"] + j["web_mbps"] + j["video_mbps"]
    el = time.time() - t0
    c1, pc1 = cpu_snapshot(), proc_cpu(tun.pid)
    t1s, bpf1, ret1 = tun.stats(), bpf_stats(), tcp_retrans()
    l1 = {d: link_stats("rtr", d) for d in ("tun0", "r0", "r1")}
    busy, soft = cpu_delta(c0, c1)
    a, b = sum_workers(t0s), sum_workers(t1s)
    res["tun"] = {k: b[k] - a[k] for k in a}
    res["tun_per_worker_pkts"] = [w1["pkts"] - w0["pkts"] for w0, w1 in zip(t0s["workers"], t1s["workers"])]
    res["bpf"] = {"fast_pk": bpf1[0] - bpf0[0], "fast_B": bpf1[1] - bpf0[1],
                  "slow_pk": bpf1[2] - bpf0[2], "slow_B": bpf1[3] - bpf0[3]}
    res["tcp_retrans"] = ret1 - ret0
    res["drops"] = {d: {k: l1[d].get(k, 0) - l0[d].get(k, 0) for k in ("rx_drop", "tx_drop")} for d in l0}
    res["router_cpu_cores"] = sum(busy[c] for c in RCPUS) / 100
    res["router_softirq_cores"] = sum(soft[c] for c in RCPUS) / 100
    res["endpoint_cpu_cores"] = sum(busy[c] for c in ECPUS) / 100
    res["tunbench_cpu_cores"] = (pc1 - pc0) / os.sysconf("SC_CLK_TCK") / el
    res["per_cpu_busy"] = [round(busy[c], 1) for c in sorted(busy)]
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default=os.path.join(HERE, "results.jsonl"))
    ap.add_argument("-r", type=int, default=1)
    ap.add_argument("-c", default=",".join(CONFIGS))
    ap.add_argument("-w", default=",".join(WORKLOADS))
    a = ap.parse_args()
    sh(ns("srv", f"taskset -c {ECPU_STR} iperf3 -s -D"))
    mg = subprocess.Popen(ns("srv", f"taskset -c {ECPU_STR} {HERE}/mixgen -s").split(),
                          stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    out = open(a.o, "a")
    try:
        for rep in range(a.r):
            for cname in a.c.split(","):
                targs, bpf = CONFIGS[cname]
                tun = Tun(targs, bpf)
                try:
                    for wl in a.w.split(","):
                        res = run_one(tun, wl)
                        res.update(config=cname, workload=wl, rep=rep)
                        out.write(json.dumps(res) + "\n")
                        out.flush()
                        print(f"[{rep}] {cname:18s} {wl:7s} {res['mbps']:9.0f} Mbit/s  "
                              f"router {res['router_cpu_cores']:.2f} cores  "
                              f"tunbench {res['tunbench_cpu_cores']:.2f}  "
                              f"retx {res['tcp_retrans']}", flush=True)
                        time.sleep(1)
                finally:
                    tun.close()
    finally:
        mg.kill()
        sh("pkill -x iperf3")
        sh("pkill -x mixgen")


if __name__ == "__main__":
    main()
