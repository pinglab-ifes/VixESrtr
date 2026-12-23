#!/bin/bash
# proof of transit profiles (issue #17): compiles bf_router.p4 inside the open-p4studio image
# usage: compile_pot.sh <tofino|tofino2> [flags]; default flags: the PoT profile of the target
# (c-polka-pot.sh for Tofino 1, c-polka-pot-t2.sh for Tofino 2)
target=${1:-tofino}
shift
case $target in
  tofino) arch=tna; flags=${*:-"-DHAVE_POLKA -DHAVE_POLKA_POT"} ;;
  tofino2) arch=t2na; flags=${*:-"-DHAVE_MPLS -DHAVE_POLKA -DHAVE_MPOLKA -DHAVE_POLKA_POT"} ;;
esac
cd /w/p4bf
rm -rf /w/out/$target
$SDE_INSTALL/bin/bf-p4c --version > /w/out/$target.version 2>&1
$SDE_INSTALL/bin/bf-p4c -b $target -a $arch -I. -Iprofiles $flags \
  -Xp4c=--disable-parse-depth-limit --verbose 2 -o /w/out/$target bf_router.p4 > /w/out/$target.log 2>&1 || { tail -n 20 /w/out/$target.log; exit 1; }
echo "$flags" > /w/out/$target.flags
echo "compiled $target with $flags"
