#!/bin/sh
# BMv2 dataplane node (r2 in the .tst): same port layout as misc/p4bmv2/r.sh
#   eth1 = management link to r1 (10.11.12.111, controller 10.10.10.227)
#   eth2 = CPU port 64 (r1 "interconnect"), eth3..eth6 = ports 1..4 (sdn1..sdn4)
# Supervises simple_switch_grpc and forwarder.py: either is started again when it exits.
#   /dp/fwd-args  extra forwarder options (--pot), read at every start
#   /dp/hold      while it exists, neither is started again (resilience.py: stale-state window)
#   /dp/events.log  one line per start and exit, with the time
#   /dp/ports     the number of interfaces the test gives this node (tst2clab.py; default 6):
#                 eth3..eth<ports> are ports 1..<ports - 2>
n=$(cat /dp/ports 2>/dev/null || echo 6)
ifcs=$(seq 1 "$n")
for i in $ifcs; do while [ ! -e /sys/class/net/eth$i ]; do sleep 1; done; done
ip link set eth1 up
ip addr add 10.11.12.111/24 dev eth1
ip route add 10.10.10.227/32 via 10.11.12.254 dev eth1
for i in $(seq 2 "$n"); do ip link set eth$i up promisc on; done
ports="-i 64@eth2"
for i in $(seq 3 "$n"); do ports="$ports -i $((i - 2))@eth$i"; done
ev() { echo "$(date +%s.%N) $*" >> /dp/events.log; }
start_switch() {
  simple_switch_grpc $ports --thrift-port 9090 --no-p4 \
    -- --grpc-server-addr 127.0.0.1:9559 >> /dp/switch.log 2>&1 &
  echo $! > /dp/switch.pid
  ev "switch started pid $!"
  sleep 3
}
hold() { while [ -e /dp/hold ]; do sleep 0.2; done; }
# no log may grow past 1 GiB (512-byte blocks): without --pot the forwarder of before B2 loops
# printing an empty line when the control connection closes, it never leaves
ulimit -f 2097152
start_switch
cd /dp
while true; do
  hold
  if ! kill -0 "$(cat /dp/switch.pid)" 2>/dev/null; then ev "switch gone"; start_switch; fi
  args=$(cat /dp/fwd-args 2>/dev/null)
  ev "forwarder started --polka $args"
  PYTHONDONTWRITEBYTECODE=1 /root/p4-python-venv/bin/python -u forwarder.py --polka $args \
    --freerouter_address 10.10.10.227 --freerouter_port 9080 >> /dp/forwarder.log 2>&1
  ev "forwarder exited rc=$?"
  sleep 2
done
