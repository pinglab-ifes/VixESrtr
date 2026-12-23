#!/bin/sh
# Run inside the dp node before the lab is destroyed: shows that BMv2 itself
# handled PolKA and proof of transit (hit counters of tbl_polka, of the PolKA and PoT encap
# routes, the PoT port, profile and protected-route counters, the lease register) and
# how much traffic reached the CPU port (eth2) compared to the data ports.
cli() { printf '%s\n' "$@" | simple_switch_CLI --thrift-port 9090 2>/dev/null; }
dump_hits() {   # $1 table, $2 direct counter, $3 optional action filter
  # handles are printed in hex; counter_read wants a decimal index and prints "(B bytes, P packets)"
  cli "table_dump $1" | awk -v f="$3" '/Dumping entry/{h=$3} /Dumping default entry/{h=""} /Action entry/{ if (h!="" && (f=="" || index($0,f))) print h" "$0 }' |
  while read -r h rest; do
    c=$(cli "counter_read $2 $((h))" | grep -o '[0-9]* packets' | head -1)
    echo "$1 entry $h ${c:-? packets} | $rest"
  done
}
dump_counter() {   # $1 indirect counter, $2 number of cells: prints the cells that are not zero
  i=0; cmds=""
  while [ $i -lt "$2" ]; do cmds="$cmds
counter_read $1 $i"; i=$((i+1)); done
  printf '%s\n' "$cmds" | simple_switch_CLI --thrift-port 9090 2>/dev/null |
    grep -o '[a-z_.]*\[[0-9]*\]= *([^)]*)' | grep -v ' 0 packets'
}
echo "== tbl_polka (transit and egress decode)"
dump_hits ig_ctl.ig_ctl_polka.tbl_polka ig_ctl.ig_ctl_polka.stats
echo "== PolKA headend routes (IPv4 / IPv6 LPM)"
dump_hits ig_ctl.ig_ctl_ipv4.tbl_ipv4_fib_lpm ig_ctl.ig_ctl_ipv4.statsR polka
dump_hits ig_ctl.ig_ctl_ipv6.tbl_ipv6_fib_lpm ig_ctl.ig_ctl_ipv6.statsR polka
echo "== PoT headend routes (potroute: IPv4 / IPv6, host and LPM)"
dump_hits ig_ctl.ig_ctl_ipv4.tbl_ipv4_fib_host ig_ctl.ig_ctl_ipv4.statsH pot_encap
dump_hits ig_ctl.ig_ctl_ipv4.tbl_ipv4_fib_lpm ig_ctl.ig_ctl_ipv4.statsR pot_encap
dump_hits ig_ctl.ig_ctl_ipv6.tbl_ipv6_fib_host ig_ctl.ig_ctl_ipv6.statsH pot_encap
dump_hits ig_ctl.ig_ctl_ipv6.tbl_ipv6_fib_lpm ig_ctl.ig_ctl_ipv6.statsR pot_encap
echo "== PoT tables"
for t in tbl_pot_port tbl_pot_prof tbl_pot_prot; do
  cli "table_dump ig_ctl.ig_ctl_polka.$t" | grep -E 'Dumping entry|Match key|\* |Action entry' | sed "s/^/$t: /"
done
echo "== PoT counters (cells not zero; port slot*8 + 0 transit 1 ttl 2 malformed 3 unsupported 4 unknown-profile;"
echo "   profile slot*8 + 0 pass 1 fail 2 route-mismatch 3 stale-epoch 4 alg-mismatch; protected slot: missing)"
dump_counter ig_ctl.ig_ctl_polka.pot_port_stats 64
dump_counter ig_ctl.ig_ctl_polka.pot_prof_stats 64
dump_counter ig_ctl.ig_ctl_polka.pot_prot_stats 16
echo "== PoT lease (deadline, BMv2 microseconds) and switch time"
cli "register_read ig_ctl.ig_ctl_pot_lease.pot_lease 0" | grep pot_lease
echo "== interface packet counters (eth2 = CPU port 64, eth3..eth6 = ports 1..4)"
for i in 2 3 4 5 6; do
  printf 'eth%s rx=%s tx=%s\n' "$i" "$(cat /sys/class/net/eth$i/statistics/rx_packets)" "$(cat /sys/class/net/eth$i/statistics/tx_packets)"
done
