#!/bin/sh
# Issue #61, B3: freeRtr p4lang tests end to end on BMv2 in Containerlab, with evidence.
#
# usage: run_pot_e2e.sh OUT CASE...
#   CASE = <test>:<variant>:<mode>[:res|:obs]
#     test     p4lang-polkapot01 | 02 | 03, p4lang-rout180 | 181 (any cfg/<test>.tst)
#     variant  crc32c | rb, either with +t6 for polkapot02 (potvariant.py; "-" for the tests without
#              proof of transit);
#              with mode nopot only crc32c, which then takes the nopot expectations
#     mode     pot    forwarder.py --polka --pot
#              nopot  forwarder.py --polka (as before B2); tping rounds capped at 1 unless
#                     E2E_MAX_ROUNDS says otherwise; a test with nopot-baseline/<test>.txt must
#                     give exactly those outcomes (outcomes.py), the ones of before B2
#     res      then resilience.py in the same lab (polkapot01/02 with pot, rout180)
#     obs      the same, recorded but not counted (mode nopot: the forwarder of before B2 does not
#              leave on a closed control connection nor notice a switch restart; compared with
#              the control run, not judged)
#   env DP_TREE  another checkout whose misc/p4bmv2 forwarder.py, router.json, router.txtpb and
#                p4runtime_lib are used for the dataplane (control runs); default this checkout
#
# Needs router.json and router.txtpb compiled in misc/p4bmv2 (see ../README.md), src/rtr.jar
# built, docker and containerlab. Per case, OUT/<case>/ keeps: the derived test (test.tst), the
# lab (configurations, script.txt), script.log (every ping and command), the .pot counters and
# pot-expect.txt, resilience.log, the BMv2 captures (cap/) and pote2e.txt, dp evidence
# (evidence.txt: BMv2 counters and tables), forwarder.log, switch.log, events.log, the
# routers' logs and CLI transcripts, marks.txt; OUT/summary.txt one line per case, and
# OUT/SHA256SUMS. Exit 1 if any case fails.
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../.." && pwd)
dptree=${DP_TREE:-$repo}
out=$1; shift
mkdir -p "$out"
out=$(cd "$out" && pwd)
# images from this checkout (the dataplane image has no tree content: forwarder and program are bound)
build=$(mktemp -d)
mkdir -p "$build/iface" "$build/forward"
cp "$repo/src/rtr.jar" "$here/freertr-entry.sh" "$here/Dockerfile.freertr" "$build/"
cp "$repo/misc/iface/rawInt.c" "$build/iface/"
cp "$repo/misc/forward/utils.h" "$build/forward/"
chmod +x "$build/freertr-entry.sh"
docker build -q -t vixesrtr/freertr-test -f "$build/Dockerfile.freertr" "$build" > /dev/null || exit 1
rm -rf "$build"
docker build -q -t vixesrtr/bmv2-polka-test "$here/.." > /dev/null || exit 1
{
  echo "date $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "commit $(git -C "$repo" rev-parse HEAD)"
  echo "local changes: $(git -C "$repo" status --porcelain --untracked-files=no | wc -l)"
  echo "dataplane tree $(git -C "$dptree" rev-parse HEAD) ($dptree)"
  echo "router.json sha256 $(sha256sum "$dptree/misc/p4bmv2/router.json" | cut -d' ' -f1)"
  echo "forwarder.py sha256 $(sha256sum "$dptree/misc/p4bmv2/forwarder.py" | cut -d' ' -f1)"
  echo "rtr.jar sha256 $(sha256sum "$repo/src/rtr.jar" | cut -d' ' -f1)"
  echo "kernel $(uname -r)"
  echo "docker $(docker version --format '{{.Server.Version}}')"
  echo "containerlab $(containerlab version 2>/dev/null | grep -i '^ *version' | awk '{print $2}')"
  echo "image vixesrtr/bmv2-polka-test $(docker image inspect -f '{{.Id}}' vixesrtr/bmv2-polka-test)"
  echo "image vixesrtr/freertr-test $(docker image inspect -f '{{.Id}}' vixesrtr/freertr-test)"
  echo "base $(grep '^FROM' "$here/../Dockerfile")"
} > "$out/env.txt"
rc=0
for case in "$@"; do
  test=$(echo "$case" | cut -d: -f1)
  variant=$(echo "$case" | cut -d: -f2)
  mode=$(echo "$case" | cut -d: -f3)
  res=$(echo "$case" | cut -d: -f4)
  name="$test"
  [ "$variant" != "-" ] && name="$name-$(echo "$variant" | sed 's/+/-/')"
  name="$name-$mode"
  [ -n "$res" ] && name="$name-$res"
  d="$out/$name"
  if [ -e "$d" ]; then docker run --rm -u 0 -v "$out:/x" vixesrtr/bmv2-polka-test rm -rf "/x/$name"; fi
  mkdir -p "$d"
  echo "=== $name ($(date -u +%H:%M:%S))"
  tv=$variant
  # without --pot the dataplane announces no proof of transit: the nopot expectations (crc32c only)
  [ "$mode" = "nopot" ] && [ "$variant" = "crc32c" ] && tv=nopot
  # plan suffixes for resilience.py and pote2e.py: -t6 (IPv6 transit tunnel added), -rb
  sfx=""
  case "$variant" in *+t6) sfx="-t6";; esac
  case "$variant" in rb*) sfx="$sfx-rb";; esac
  if [ "$variant" = "-" ]; then cp "$repo/cfg/$test.tst" "$d/test.tst"
  else python3 "$here/potvariant.py" "$tv" "$repo/cfg/$test.tst" "$d/test.tst" || { echo "$name FAIL variant" >> "$out/summary.txt"; rc=1; continue; }
  fi
  lab="$d/lab"
  python3 "$here/tst2clab.py" "$d/test.tst" "$lab" > /dev/null
  mkdir -p "$lab/dp/p4runtime_lib"
  cp "$dptree/misc/p4bmv2/forwarder.py" "$dptree/misc/p4bmv2/router.json" "$dptree/misc/p4bmv2/router.txtpb" "$lab/dp/"
  cp "$dptree/misc/p4bmv2/p4runtime_lib/"*.py "$lab/dp/p4runtime_lib/"
  cp "$here/dp-entry.sh" "$here/dp-evidence.sh" "$here/dp-capture.sh" "$lab/dp/"
  if [ "$mode" = "pot" ]; then echo "--pot" > "$lab/dp/fwd-args"; else : > "$lab/dp/fwd-args"; fi
  # without --pot some tests fail by design (as before B2): cap the tping rounds, the same cap as
  # the baseline was taken with
  if [ "$mode" = "nopot" ]; then export E2E_MAX_ROUNDS=${E2E_MAX_ROUNDS:-1}; else unset E2E_MAX_ROUNDS; fi
  containerlab deploy -t "$lab/topo.clab.yml" --reconfigure > "$d/deploy.log" 2>&1 || { echo "$name FAIL deploy" >> "$out/summary.txt"; rc=1; continue; }
  docker exec clab-polka-e2e-dp sh /dp/dp-capture.sh start
  sleep 60
  crc=0
  python3 "$here/run_script.py" "$lab" > "$d/script.log" 2>&1 || crc=1
  grep -a "RESULT\|FAILED" "$d/script.log"
  rres=0
  if [ -n "$res" ]; then
    plan=$(echo "$test" | sed 's/^p4lang-//')$sfx
    ropt=""
    [ "$mode" = "nopot" ] && ropt="--nopot"
    python3 "$here/resilience.py" $ropt "$plan" "$lab" > "$d/resilience.log" 2>&1 || rres=1
    grep -a "RESULT\|FAILED" "$d/resilience.log"
    [ "$res" = "obs" ] && rres=0
  fi
  docker exec clab-polka-e2e-dp sh /dp/dp-capture.sh stop
  docker exec clab-polka-e2e-dp sh /dp/dp-evidence.sh > "$d/evidence.txt" 2>&1
  for n in $(docker ps --format '{{.Names}}' | grep '^clab-polka-e2e-r'); do
    docker logs "$n" > "$d/${n#clab-polka-e2e-}.log" 2>&1
  done
  containerlab destroy -t "$lab/topo.clab.yml" --cleanup > "$d/destroy.log" 2>&1
  # root-owned files of the containers: make them readable and owned by the user
  docker run --rm -u 0 -v "$d:/x" vixesrtr/bmv2-polka-test chown -R "$(id -u):$(id -g)" /x
  mv "$lab/dp/cap" "$d/cap" 2>/dev/null
  for f in forwarder.log switch.log events.log; do [ -e "$lab/dp/$f" ] && mv "$lab/dp/$f" "$d/"; done
  mv "$lab"/cli-*.log "$lab"/marks.txt "$d/" 2>/dev/null
  for f in "$lab"/*.pot; do [ -e "$f" ] && mv "$f" "$d/"; done
  for r in "$lab"/r*/; do for f in "$r"*.pcap; do [ -e "$f" ] && mv "$f" "$d/$(basename "$r")-$(basename "$f")"; done; done
  # checks
  pres=0
  if ls "$d"/*.pot > /dev/null 2>&1; then
    python3 "$repo/.github/scripts/pot-expect.py" --pot "$d"/*.pot > "$d/pot-expect.txt" 2>&1 || pres=1
    tail -1 "$d/pot-expect.txt"
  fi
  cres=0
  # polkapot04 (ADR-0009 phase 1) has a plan with --pot only
  case "$test:$mode" in
    p4lang-polkapot0[123]:*|p4lang-polkapot04:pot)
      plan=$(echo "$test" | sed 's/^p4lang-//')
      [ "$mode" = "nopot" ] && plan=$(echo "$plan" | sed 's/polkapot/nopot/')
      plan="$plan$sfx"
      python3 "$here/pote2e.py" --json "$d/pote2e.json" "$plan" "$d" > "$d/pote2e.txt" 2>&1 || cres=1
      grep "RESULT\|PROBLEM" "$d/pote2e.txt" | head -20
      ;;
  esac
  # without --pot and with a baseline: the outcomes must be those of the dataplane of before B2
  base="$here/nopot-baseline/$test.txt"
  if [ "$mode" = "nopot" ] && [ -e "$base" ]; then
    python3 "$here/outcomes.py" "$d" > "$d/outcomes.txt"
    grep -v '^#' "$base" > "$d/baseline.txt"
    if diff "$d/baseline.txt" "$d/outcomes.txt" > "$d/baseline-diff.txt" 2>&1; then
      echo "outcomes as before B2 ($(grep -c FAIL "$d/outcomes.txt") failures, every one in the baseline)"
      crc=0; pres=0
    else
      echo "outcomes differ from before B2:"; head -20 "$d/baseline-diff.txt"
      crc=1
    fi
  fi
  st=PASS
  [ $crc -ne 0 ] || [ $rres -ne 0 ] || [ $pres -ne 0 ] || [ $cres -ne 0 ] && { st=FAIL; rc=1; }
  echo "$name $st script=$crc resilience=$rres pot-expect=$pres captures=$cres" | tee -a "$out/summary.txt"
done
(cd "$out" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)
exit $rc
