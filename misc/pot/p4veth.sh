#!/bin/sh
# run the p4pcap shell (binTmp/p4emu.bin, the shared engine with libpcap i/o) under the
# freeRtr tester, which links its routers with udp: each dataplane port becomes a veth
# pair, one end bridged to the tester's udp link by pcapInt, the other opened by p4pcap
#
# usage, the arguments of p4udp.bin (see cfg/p4lang-pcap.ini):
#   p4pcap-veth.sh <addr> <port> <cpuport> <laddr> <raddr> <lport0> <rport0> [<lportN> <rportN>]...
#
# it needs CAP_NET_ADMIN and CAP_NET_RAW: run the whole tester in a user and network
# namespace (misc/pot/netns-tester.sh), so the veths live and die with the namespace and
# the host is not touched

set -e
dir=$(dirname "$0")/../../binTmp
[ $# -ge 9 ] || { echo "usage: $0 <addr> <port> <cpuport> <laddr> <raddr> <lport0> <rport0> <lport1> <rport1>..."; exit 1; }
addr=$1
port=$2
cpu=$3
laddr=$4
raddr=$5
shift 5
tag=$$
self=$$
pids=""
links=""
cleanup() {
  # a supervisor first, then its pcapInt: the supervisor dies when its child exits
  for p in $pids; do
    kill "$p" 2>/dev/null || true
    pkill -P "$p" 2>/dev/null || true
  done
  for l in $links; do ip link del "$l" 2>/dev/null || true; done
}
trap cleanup EXIT INT TERM
i=0
ports=""
while [ $# -ge 2 ]; do
  a="p4v${tag}a$i"
  b="p4v${tag}b$i"
  ip link add "$a" type veth peer name "$b"
  links="$links $a"
  ip link set "$a" up
  ip link set "$b" up
  # the tester side: frames between the veth and the udp link of the tester; pcapInt has a
  # console on stdin, which must not take the commands the tester sends to the dataplane;
  # it exits after 1024 failed receives, which a peer router that is not up yet causes
  # (connection refused on its udp port), so it is restarted while this shell lives
  (
    while kill -0 "$self" 2>/dev/null; do
      "$dir/pcapInt.bin" "$a" "$1" "$raddr" "$2" "$laddr" < /dev/null > /dev/null 2>&1 || true
      sleep 1
    done
  ) < /dev/null > /dev/null 2>&1 &
  pids="$pids $!"
  ports="$ports $b"
  i=$((i + 1))
  shift 2
done
# the tester stops the dataplane by signalling this shell only: run p4pcap in the background
# and wait, so the trap runs at once (a shell defers traps while a foreground child runs);
# a watchdog cleans up too if this shell is killed without a trap
# word splitting of the port list is intended
# shellcheck disable=SC2086
"$dir/p4emu.bin" "$addr" "$port" "$cpu" $ports <&0 &
dp=$!
pids="$dp $pids"
(
  trap '' TERM INT
  while kill -0 "$self" 2>/dev/null && kill -0 "$dp" 2>/dev/null; do sleep 1; done
  cleanup
) < /dev/null > /dev/null 2>&1 &
wait "$dp"
