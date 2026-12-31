#!/bin/sh
# p4xdp must not leave its program attached when its user process exits (#84, ADR-0006
# sections 10 and 12.3): the program and its maps hold the proof of transit state, which would
# keep encapsulating and verifying with no controller. p4xdp_user.bin attaches through a
# bpf_link it owns, which the kernel detaches when the process exits in any way; where it has
# to fall back to netlink, which outlives the process, it must not offer proof of transit.
#
# each case starts p4xdp_user.bin on two veths with a stand-in controller (it only reads), waits
# for the capabilities and the attachment, ends the process, then looks at the veths:
#   kill:    kill -9, no exit path of the process runs: the program must be gone
#   close:   the controller closes the connection, err() then _exit(): the program must be gone
#   netlink: p4xdpNETLINK forces the fallback: no proof of transit in the capabilities, and the
#            program stays after kill -9 (the gap the fallback refuses proof of transit for)
#
# usage: p4xdp-exit.sh [binTmp]; needs root (xdp), run it in a network namespace
# (misc/pot/netns-tester.sh) so the veths live and die with it; P4VETH_XDP=skb for generic mode

set -e
dir=${1:-$(dirname "$0")/../../binTmp}
mode=${P4VETH_XDP:-drv}
port=9089
tmp=$(mktemp -d)
pids=""
checks=0
failed=0
cleanup() {
  for p in $pids; do kill -9 "$p" 2>/dev/null || true; done
  for i in 0 1; do ip link del "xe${i}a" 2>/dev/null || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT
for i in 0 1; do
  ip link add "xe${i}a" type veth peer name "xe${i}b"
  ip link set "xe${i}a" up
  ip link set "xe${i}b" up
done

check() {
  checks=$((checks + 1))
  if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; failed=$((failed + 1)); fi
}
attached() {
  ip -o link show dev "$1" | grep -q 'prog/xdp'
}
both_detached() {
  ! attached xe0b && ! attached xe1b
}
# a child that exited stays a zombie until it is waited for, and kill -0 still finds it
alive() {
  [ -e "/proc/$1" ] && ! grep -qE '^[0-9]+ \([^)]*\) Z' "/proc/$1/stat" 2>/dev/null
}

run_case() {
  name=$1
  rm -f "$tmp/stop" "$tmp/ctl"
  # the stand-in controller: takes the connection, keeps what p4xdp sends, closes on $tmp/stop
  python3 -c '
import os, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(1)
c, _ = s.accept()
c.settimeout(0.2)
out = open(sys.argv[2], "wb")
while not os.path.exists(sys.argv[3]):
    try:
        d = c.recv(65536)
    except socket.timeout:
        continue
    if not d:
        break
    out.write(d)
    out.flush()
c.close()
' "$port" "$tmp/ctl" "$tmp/stop" < /dev/null &
  ctl=$!
  pids="$pids $ctl"
  sleep 1
  if [ "$name" = netlink ]; then
    env p4emuNOCONS=1 p4xdpNETLINK=1 stdbuf -oL "$dir/p4xdp_user.bin" 127.0.0.1 "$port" 0 "$mode" xe0b xe1b < /dev/null > "$tmp/$name.log" 2>&1 &
  else
    env p4emuNOCONS=1 stdbuf -oL "$dir/p4xdp_user.bin" 127.0.0.1 "$port" 0 "$mode" xe0b xe1b < /dev/null > "$tmp/$name.log" 2>&1 &
  fi
  dp=$!
  pids="$pids $dp"
  n=0
  while [ $n -lt 100 ] && ! { grep -q '^nomore' "$tmp/ctl" 2>/dev/null && attached xe0b && attached xe1b; }; do
    sleep 0.2
    n=$((n + 1))
  done
  up=1
  grep -q '^nomore' "$tmp/ctl" 2>/dev/null && attached xe0b && attached xe1b && up=0
  check $up "$name: p4xdp attached to both ports and sent its capabilities"
  caps=$(grep '^capabilities' "$tmp/ctl" 2>/dev/null | head -1 | tr -d '\r')
  if [ "$name" = netlink ]; then
    echo " $caps " | grep -q ' pot ' && r=1 || r=0
    check $r "$name: no proof of transit offered over a netlink attachment"
  else
    echo " $caps " | grep -q ' pot-crc4ever-crc32c ' && r=0 || r=1
    check $r "$name: proof of transit offered over a bpf_link"
  fi
  case "$name" in
  close) touch "$tmp/stop" ;;
  *) kill -9 "$dp" 2>/dev/null || true ;;
  esac
  # the process is gone first; the kernel then releases the link
  n=0
  while [ $n -lt 50 ] && alive "$dp"; do sleep 0.1; n=$((n + 1)); done
  alive "$dp" && r=1 || r=0
  check $r "$name: the user process exited"
  wait "$dp" 2>/dev/null || true
  n=0
  while [ $n -lt 50 ] && ! both_detached; do sleep 0.1; n=$((n + 1)); done
  if [ "$name" = netlink ]; then
    attached xe0b && attached xe1b && r=0 || r=1
    check $r "$name: the program outlives the process (why the fallback refuses proof of transit)"
    for i in 0 1; do ip link set dev "xe${i}b" xdp off 2>/dev/null || true; done
  else
    both_detached && r=0 || r=1
    check $r "$name: the program is detached from both ports"
  fi
  touch "$tmp/stop"
  kill "$ctl" 2>/dev/null || true
  wait "$ctl" 2>/dev/null || true
  sed 's/^/  | /' "$tmp/$name.log" | grep -E 'attach|bpf_link|netlink|proof of transit|libbpf|exited' || true
}

uname -r
run_case kill
run_case close
run_case netlink
echo "p4xdp exit: $checks checks, $failed failed"
[ "$failed" = 0 ]
