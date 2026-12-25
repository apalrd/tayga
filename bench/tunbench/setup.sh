#!/bin/bash
# Build the test topology:
#
#   [ns cli] c0 ==veth== r0 [ns rtr: tun0 + translator] r1 ==veth== s0 [ns srv]
#   10.1.0.x/16           10.1.0.1          10.2.0.1           10.2.0.2/16
#
# The client talks to 10.99.0.2 (server's translated address); the server sees
# the client as 10.98.0.x. Both prefixes route into tun0 inside "rtr".
#
# "Physical NIC" emulation:
#   endpoint senders (c0, s0): TSO/GSO off  -> MTU-sized frames on the "wire"
#   router ingress   (r0, r1): GRO on (NAPI) -> like a real NIC driver
#   router egress    (r0, r1): TSO on        -> like hardware TSO
#   All veths: 4 queues (RSS-like), threaded NAPI. Router NAPI threads are
#   pinned to the router CPUs, endpoint NAPI threads to the endpoint CPUs.
#
# Usage: setup.sh [up|down]   ROUTER_CPUS=0-3 ENDPOINT_CPUS=4-7
set -e
ROUTER_CPUS=${ROUTER_CPUS:-0-3}
ENDPOINT_CPUS=${ENDPOINT_CPUS:-4-7}
NQ=${NQ:-4}
NUSERS=${NUSERS:-40}

down() {
	for n in cli rtr srv; do ip netns del $n 2>/dev/null || true; done
}

if [ "$1" = down ]; then down; exit 0; fi
down
for n in cli rtr srv; do ip netns add $n; ip -n $n link set lo up; done

ip link add c0 netns cli numtxqueues $NQ numrxqueues $NQ type veth \
	peer name r0 netns rtr numtxqueues $NQ numrxqueues $NQ
ip link add s0 netns srv numtxqueues $NQ numrxqueues $NQ type veth \
	peer name r1 netns rtr numtxqueues $NQ numrxqueues $NQ

ip -n cli addr add 10.1.0.2/16 dev c0
for i in $(seq 10 $((10 + NUSERS - 1))); do ip -n cli addr add 10.1.0.$i/16 dev c0; done
ip -n rtr addr add 10.1.0.1/16 dev r0
ip -n rtr addr add 10.2.0.1/16 dev r1
ip -n srv addr add 10.2.0.2/16 dev s0
for d in "cli c0" "rtr r0" "rtr r1" "srv s0"; do set -- $d; ip -n $1 link set $2 up; done
ip -n cli route add 10.99.0.0/16 via 10.1.0.1
ip -n srv route add 10.98.0.0/16 via 10.2.0.1
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
# rp_filter would drop nothing here, but make it explicit
for n in cli rtr srv; do ip netns exec $n sysctl -qw net.ipv4.conf.all.rp_filter=0; done

# offload emulation
ip netns exec cli ethtool -K c0 tso off gso off gro on >/dev/null
ip netns exec srv ethtool -K s0 tso off gso off gro on >/dev/null
ip netns exec rtr ethtool -K r0 tso on gso on gro on >/dev/null
ip netns exec rtr ethtool -K r1 tso on gso on gro on >/dev/null

# threaded NAPI + pinning
for d in "cli c0 $ENDPOINT_CPUS" "srv s0 $ENDPOINT_CPUS" "rtr r0 $ROUTER_CPUS" "rtr r1 $ROUTER_CPUS"; do
	set -- $d
	ip netns exec $1 sh -c "echo 1 > /sys/class/net/$2/threaded"
done
sleep 0.5
ps -eo pid=,comm= | grep ' napi/' | while read p name; do
	case "$name" in
	napi/r0-*|napi/r1-*) taskset -pc $ROUTER_CPUS $p >/dev/null ;;
	napi/c0-*|napi/s0-*) taskset -pc $ENDPOINT_CPUS $p >/dev/null ;;
	esac
done
# neighbour entries so the first packets are not lost to ARP
ip netns exec cli ping -c1 -W1 10.1.0.1 >/dev/null
ip netns exec srv ping -c1 -W1 10.2.0.1 >/dev/null
echo "topology up"
