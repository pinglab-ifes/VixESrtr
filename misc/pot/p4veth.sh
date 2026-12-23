#!/bin/sh
# run a dataplane shell that needs real interfaces under the freeRtr tester, which links
# its routers with udp: each dataplane port becomes a veth pair, one end bridged to the
# tester's udp link by pcapInt, the other opened by the shell
#   pcap: binTmp/p4emu.bin, the shared engine with libpcap i/o
#   dpdk: binTmp/p4dpdk.bin, the shared engine with dpdk i/o, through the af_packet poll mode
#         driver on the veths (no pci device is used, the host's nics are not touched);
#         hugepages are used when some are free, otherwise --no-huge
#   xsk:  binTmp/p4xsk.bin, the shared engine with af_xdp sockets on the veths, in native
#         (driver) xdp mode, or generic with P4VETH_XDP=skb; it loads an xdp program, so it
#         needs real root: run the tester with sudo (see netns-tester.sh)
#   xdp:  binTmp/p4xdp_user.bin, the ebpf dataplane (p4xdp_kern.bin) on the veths, in native
#         xdp mode, or generic with P4VETH_XDP=skb; in native mode a frame redirected into a
#         veth is received only if its peer has an xdp program, so the tester side gets
#         p4xdp_pass.bin; needs real root, as xsk does
#   bmv2v: simple_switch_grpc and misc/p4bmv2/forwarder.py --polka --pot of this checkout
#         (router.json compiled), in the image vixesrtr/bmv2-polka-test
#         (misc/p4bmv2/test/polka/Dockerfile), a privileged container that enters this network
#         namespace (--pid=host, nsenter): port 0 (the cpu port) is BMv2 port 64, port N is N;
#         needs docker and real root (run the tester with sudo); thrift 9090 and p4runtime 9559
#         are bound in the namespace, so one bmv2 dataplane per tester run; with tof2v in the
#         same run, set P4VETH_BMV2_THRIFT=9091: bf_switchd binds 9090 and has no option for it
#   tof2v: tofino-model, bf_switchd and misc/p4bf/bf_forwarder.py of this checkout with the
#         Tofino 2 proof of transit profile (c-polka-pot-t2.sh: PolKA, MPLS, mPolKA, PoT),
#         compiled beforehand by tools/tofino-model-test/build_tofv.sh into binTmp/tofv, in
#         the image fihle/open-p4studio (or $TOFINO_IMAGE), a privileged container that enters
#         this network namespace as bmv2v does (tools/tofino-model-test/tofv_inside.sh): port 0
#         (the cpu port) is device port 2, port N is 7 + N (the model reserves 1, 2 and 6), so
#         the controller exports ports 8 and 9 (misc/pot/genhet.py); needs docker and 2M huge pages
#         (>= 196 free), not root: the daemon enters the namespace. The forwarder copy of
#         each start announces the proof of transit tokens of the candidate, which
#         rare/api/pot.py itself does not yet (POT_VALIDATED, ADR-0006 section 3): only in
#         this test shell; bfruntime 50052 is bound in the namespace, one tofino per run
#
# usage, the shell, then the arguments of p4udp.bin (see cfg/p4lang-pcap.ini, p4lang-dpdk.ini):
#   p4veth.sh <pcap|dpdk|xsk|xdp|bmv2v|tof2v> <addr> <port> <cpuport> <laddr> <raddr> <lport0> <rport0> [<lportN> <rportN>]...
#
# with P4VETH_PCAP=<dir> (an existing directory), every port is also captured with tcpdump to
# <dir>/<shell>-port<N>-tx.pcap and -rx.pcap, N the dataplane port (0 the cpu port, whose frames
# carry the 4 byte port number first, then the ports the controller exports); a test of
# docs/research/pot/tc-het-proposal.md has one dataplane of each shell, so the names are unique;
# <shell>:<label> names the files after the label instead (a dry run with one shell for all)
#
# with P4VETH_RESTART=<n>, a dataplane that exits is started again, up to n times (see the end)
#
# it needs CAP_NET_ADMIN and CAP_NET_RAW (xsk and xdp: root): run the whole tester in a network
# namespace (misc/pot/netns-tester.sh), so the veths live and die with the namespace and
# the host is not touched

set -e
dir=$(dirname "$0")/../../binTmp
[ $# -ge 10 ] || { echo "usage: $0 <pcap|dpdk|xsk|xdp|bmv2v|tof2v> <addr> <port> <cpuport> <laddr> <raddr> <lport0> <rport0> <lport1> <rport1>..."; exit 1; }
shell=${1%%:*}
label=${1#*:}
shift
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
  if [ "$shell" = bmv2v ]; then
    docker rm -f "p4v$tag" > /dev/null 2>&1 || true
    if [ -n "$P4VETH_PCAP" ]; then
      # appended: a tester retry starts a new shell, every attempt is kept
      for f in forwarder.log switch.log; do
        [ -e "$dir/bmv2-p4v$tag/$f" ] && { echo "== p4veth $tag $(date -u +%H:%M:%S)"; cat "$dir/bmv2-p4v$tag/$f"; } >> "$P4VETH_PCAP/$label-$f"
      done
    fi
    rm -rf "$dir/bmv2-p4v$tag"
  fi
  if [ "$shell" = tof2v ]; then
    docker rm -f "p4v$tag" > /dev/null 2>&1 || true
    if [ -n "$P4VETH_PCAP" ]; then
      for f in forwarder.log switchd.log model.log; do
        [ -e "$dir/tofv-p4v$tag/$f" ] && { echo "== p4veth $tag $(date -u +%H:%M:%S)"; cat "$dir/tofv-p4v$tag/$f"; } >> "$P4VETH_PCAP/$label-$f"
      done
    fi
    # the container wrote as root: without real root only a container removes it
    rm -rf "$dir/tofv-p4v$tag" 2>/dev/null || docker run --rm -v "$dir:/b" "${TOFINO_IMAGE:-fihle/open-p4studio}" \
      rm -rf "/b/tofv-p4v$tag" > /dev/null 2>&1 || true
  fi
}
# a signal ends the shell after the cleanup: with P4VETH_RESTART the restart loop would otherwise
# go on and start the dataplane again after the cleanup (a bmv2v container would then keep its
# ports in the namespace, a C engine fail on the deleted veths)
trap cleanup EXIT
trap 'cleanup; trap - EXIT; exit 143' INT TERM
i=0
ports=""
vdevs=""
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
  # evidence: with P4VETH_PCAP=<dir>, record every frame of this port on the tester side of
  # the veth, one file per direction: -tx what the dataplane sent (received by the tester
  # end), -rx what it was given; the tester end has no xdp program that consumes frames
  # (p4xdp_pass passes them), so both directions reach the capture
  if [ -n "$P4VETH_PCAP" ] && command -v tcpdump > /dev/null 2>&1; then
    for d in tx:in rx:out; do
      tcpdump -Z root -i "$a" -Q "${d#*:}" -U -s 0 -w "$P4VETH_PCAP/$label-port$i-${d%:*}.pcap" < /dev/null > /dev/null 2>&1 &
      pids="$pids $!"
    done
  fi
  ports="$ports $b"
  vdevs="$vdevs --vdev=net_af_packet$i,iface=$b,qpairs=1"
  i=$((i + 1))
  shift 2
done
# the tester stops the dataplane by signalling this shell only: run p4pcap in the background
# and wait, so the trap runs at once (a shell defers traps while a foreground child runs);
# a watchdog cleans up too if this shell is killed without a trap
# word splitting of the port and device lists is intended
# shellcheck disable=SC2086
mode=${P4VETH_XDP:-drv}
if [ "$shell" = xdp ] && [ "$mode" = drv ]; then
  for l in $links; do ip link set dev "$l" xdpdrv obj "$dir/p4xdp_pass.bin" sec p4xdp_pass; done
fi
start_dp() {
  case "$shell" in
  pcap)
    "$dir/p4emu.bin" "$addr" "$port" "$cpu" $ports <&0 &
    ;;
  dpdk)
    huge="--no-huge -m 512"
    if [ "$(awk '/^HugePages_Free/ {print $2}' /proc/meminfo)" -ge 256 ] 2>/dev/null; then huge="-m 512"; fi
    "$dir/p4dpdk.bin" -l 0 --no-pci --in-memory --no-telemetry --iova-mode=va $huge --file-prefix "p4v$tag" $vdevs -- "$addr" "$port" "$cpu" <&0 &
    ;;
  xsk)
    "$dir/p4xsk.bin" "$addr" "$port" "$cpu" "$mode" $ports <&0 &
    ;;
  xdp)
    "$dir/p4xdp_user.bin" "$addr" "$port" "$cpu" "$mode" $ports <&0 &
    ;;
  bmv2v)
    # the forwarder and program of this checkout, copied for each start (the forwarder writes
    # its p4runtime log in its directory; the logs are appended across restarts); the
    # container is gone when the forwarder exits
    w="$(cd "$dir" && pwd)/bmv2-p4v$tag"
    mkdir -p "$w/p4runtime_lib"
    src=$(cd "$(dirname "$0")/../p4bmv2" && pwd)
    cp "$src/forwarder.py" "$src/router.json" "$src/router.txtpb" "$w/"
    cp "$src/p4runtime_lib/"*.py "$w/p4runtime_lib/"
    ifs=""; j=0
    for b in $ports; do
      if [ $j = 0 ]; then ifs="$ifs -i 64@$b"; else ifs="$ifs -i $j@$b"; fi
      j=$((j + 1))
    done
    docker rm -f "p4v$tag" > /dev/null 2>&1 || true
    docker run --rm --name "p4v$tag" --privileged --pid=host -v "$w:/w" vixesrtr/bmv2-polka-test \
      nsenter --net=/proc/$self/ns/net sh -c "simple_switch_grpc $ifs --thrift-port ${P4VETH_BMV2_THRIFT:-9090} --no-p4 \
        -- --grpc-server-addr 127.0.0.1:9559 > /w/switch.log 2>&1 & sleep 3; cd /w; \
        exec env PYTHONDONTWRITEBYTECODE=1 /root/p4-python-venv/bin/python -u forwarder.py --polka --pot \
        --thrift_port ${P4VETH_BMV2_THRIFT:-9090} \
        --freerouter_address $addr --freerouter_port $port >> /w/forwarder.log 2>&1" < /dev/null &
    ;;
  tof2v)
    # the program built by build_tofv.sh, mounted read-only; bf_forwarder.py of this checkout,
    # copied for each start, with the tokens announced (this copy only, see the top)
    w="$(cd "$dir" && pwd)/tofv-p4v$tag"
    out="$(cd "$dir" && pwd)/tofv/out"
    [ -e "$out/tofino2/pipe/tofino2.bin" ] || { echo "no $out/tofino2: run tools/tofino-model-test/build_tofv.sh"; exit 1; }
    src=$(cd "$(dirname "$0")/../.." && pwd)
    rm -rf "$w/p4bf"
    mkdir -p "$w/out" "$w/stubs"
    cp -R "$src/misc/p4bf" "$w/p4bf"
    cp "$src/tools/tofino-model-test/stubs/"* "$w/stubs/"
    cp "$src/tools/tofino-model-test/tofv_inside.sh" "$w/"
    sed -i 's/^POT_VALIDATED = .*/POT_VALIDATED = "pot pot-v1 pot-verify pot-enforce pot-crc4ever-crc32c pot-crc4ever-crc32c-rb"/' \
      "$w/p4bf/rare/api/pot.py"
    docker rm -f "p4v$tag" > /dev/null 2>&1 || true
    docker run --rm --name "p4v$tag" --privileged --pid=host --memory 3g --ulimit memlock=-1 \
      -v /dev/hugepages:/dev/hugepages -v "$w:/w" -v "$out:/w/out:ro" "${TOFINO_IMAGE:-fihle/open-p4studio}" \
      nsenter --net=/proc/$self/ns/net bash /w/tofv_inside.sh "$addr" "$port" $ports < /dev/null &
    ;;
  *)
    echo "unknown shell $shell"
    exit 1
    ;;
  esac
  dp=$!
  pids="$dp $pids"
}
start_dp
if [ -z "$P4VETH_RESTART" ]; then
  (
    trap '' TERM INT
    while kill -0 "$self" 2>/dev/null && kill -0 "$dp" 2>/dev/null; do sleep 1; done
    cleanup
  ) < /dev/null > /dev/null 2>&1 &
  wait "$dp"
  exit $?
fi
# with P4VETH_RESTART=<n>, a dataplane that exits (the controller closed the connection, as
# clear p4lang does) is started again on the same veths, up to n times: a test of dataplane
# reconnection (ADR-0008); the watchdog then follows this shell only
(
  trap '' TERM INT
  while kill -0 "$self" 2>/dev/null; do sleep 1; done
  cleanup
) < /dev/null > /dev/null 2>&1 &
n=0
while :; do
  wait "$dp" || true
  n=$((n + 1))
  [ "$n" -le "$P4VETH_RESTART" ] || break
  sleep 1
  start_dp
done
