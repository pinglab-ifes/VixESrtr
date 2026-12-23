#!/bin/sh
T=/home/vixesrtr/pot-work/tofino/t1
P="-DHAVE_MPLS -DHAVE_POLKA -DHAVE_MPOLKA -DHAVE_NSH -DHAVE_LOCONN"
for t in tofino tofino2; do
  sh $T/compile.sh base-full-$t orig $t $P --verbose 2
  sh $T/compile.sh base-polka-$t orig $t -DHAVE_POLKA --verbose 2
  sh $T/compile.sh base-polka-mpls-$t orig $t -DHAVE_POLKA -DHAVE_MPLS --verbose 2
  sh $T/compile.sh base-polka-mpolka-$t orig $t -DHAVE_POLKA -DHAVE_MPOLKA --verbose 2
  sh $T/compile.sh base-polka-mpls-mpolka-$t orig $t -DHAVE_POLKA -DHAVE_MPLS -DHAVE_MPOLKA --verbose 2
  sh $T/compile.sh nopot-full-$t pot $t $P --verbose 2
  sh $T/compile.sh pot-mpls-$t pot $t -DHAVE_POLKA -DHAVE_MPLS -DHAVE_POLKA_POT --verbose 2
  sh $T/compile.sh pot-mpolka-$t pot $t -DHAVE_POLKA -DHAVE_MPOLKA -DHAVE_POLKA_POT --verbose 2
  sh $T/compile.sh pot-mpls-mpolka-$t pot $t -DHAVE_POLKA -DHAVE_MPLS -DHAVE_MPOLKA -DHAVE_POLKA_POT --verbose 2
done
echo round3 done >> $T/out/status.txt
