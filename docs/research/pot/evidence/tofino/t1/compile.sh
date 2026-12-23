#!/bin/sh
# usage: compile.sh <name> <orig|pot> <tofino|tofino2> <defines...>: bf-p4c in the open-p4studio image
T=/home/vixesrtr/pot-work/tofino/t1
n=$1; tree=$2; t=$3; shift 3
a=tna; [ "$t" = tofino2 ] && a=t2na
start=$(date +%s)
docker run --rm --network none --memory 3g -u $(id -u):$(id -g) -v $T:/w -w /w/$tree/misc/p4bf fihle/open-p4studio:latest \
  bash -c "\$SDE_INSTALL/bin/bf-p4c --version; \$SDE_INSTALL/bin/bf-p4c -b $t -a $a -I. -Iprofiles $* -Xp4c=--disable-parse-depth-limit -o /w/out/$n bf_router.p4" > $T/out/$n.log 2>&1
echo "$n exit $? $(( $(date +%s) - start )) s" >> $T/out/status.txt
