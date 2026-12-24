#!/bin/sh
# Run inside the dp node: dp-capture.sh start | stop
# start: one tcpdump per interface and direction (eth2 = CPU port, eth3..eth6 = ports 1..4),
#   /dp/cap/eth<N>-in.pcap what BMv2 was given, eth<N>-out.pcap what BMv2 sent; and the control
#   channel to the controller (eth1, tcp 9080: the ADR-0006 messages in plain text) in ctl.pcap
# stop: ends them and waits until every file is complete
# --immediate-mode: every packet is handed to tcpdump at once; with the default packet ring
# (TPACKET_V3) the last partly filled block is lost when tcpdump stops
case "$1" in
start)
  mkdir -p /dp/cap
  for i in $(seq 2 "$(cat /dp/ports 2>/dev/null || echo 6)"); do
    for d in in out; do
      tcpdump --immediate-mode -i eth$i -Q $d -s 256 -U -w /dp/cap/eth$i-$d.pcap > /dp/cap/eth$i-$d.log 2>&1 &
    done
  done
  tcpdump --immediate-mode -i eth1 -s 0 -U -w /dp/cap/ctl.pcap tcp port 9080 > /dp/cap/ctl.log 2>&1 &
  sleep 2
  ;;
stop)
  sleep 2
  pkill -INT tcpdump
  while pgrep tcpdump > /dev/null; do sleep 0.2; done
  ;;
esac
