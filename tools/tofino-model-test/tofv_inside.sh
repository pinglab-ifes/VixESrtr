#!/bin/bash
###############################################################################
# Copyright 2026-present VixESrtr contributors, Apache License 2.0 (see run.sh)
###############################################################################
# The Tofino dataplane of TC-HET (issue #17): runs inside the open-p4studio container that
# the tof2v shell of misc/pot/p4veth.sh starts in the tester's network namespace.
# tofino-model on the veths, bf_switchd with the program compiled by build_tofv.sh, then
# bf_forwarder.py of this checkout as the dataplane of the freeRtr controller.
#
# usage: tofv_inside.sh <controller addr> <controller port> <cpu veth> <port 1 veth> [<port N veth>]...
# /w is the work directory of this start: /w/out (the compiled program), /w/p4bf (a copy of
# misc/p4bf), /w/stubs; the logs are written there.
# The Tofino 2 profile (c-polka-pot-t2.sh). Tester port 0, the cpu port, is device port 2 (the
# cpu Ethernet port of the Tofino 2 model); tester port N is device port 7 + N, the number the
# controller exports (the model reserves 1, recirculation, 2, cpu, and 6, the packet generator).
set -e
# tofino-model reads the link state of its ports from /sys/class/net/<if>; the /sys of the
# container shows the namespace it was mounted in, not this one, so every port stayed down
# ("transmitting to port N which is down", "channel disabled in IPB"): mount one for this
# namespace (the container is privileged and has its own mount namespace)
mount -t sysfs sysfs /sys
[ -e "/sys/class/net/$3" ] || { echo "tofv: /sys does not show $3" >> /w/forwarder.log; exit 1; }
addr=$1
port=$2
shift 2
out=/w/out/tofino2
cat > /tmp/bf_router.conf <<X
{
  "chip_list": [ { "chip_family": "Tofino2", "instance": 0, "pcie_sysfs_prefix": "/sys/devices/pci0000:00/0000:00:03.0/0000:05:00.0", "pcie_int_mode": 1, "sds_fw_path": "share/tofino_sds_fw/avago/firmware" } ],
  "instance": 0,
  "p4_devices": [ { "device-id": 0, "agent0": "lib/libpltfm_mgr.so",
    "p4_programs": [ { "program-name": "bf_router", "bfrt-config": "$out/bfrt.json",
      "p4_pipelines": [ { "p4_pipeline_name": "pipe", "config": "$out/pipe/tofino2.bin", "context": "$out/pipe/context.json", "pipe_scope": [0, 1, 2, 3] } ] } ] } ]
}
X
json='{"PortToIf": ['
j=0
for i in "$@"; do
  if [ $j = 0 ]; then dev=2; else dev=$((7 + j)); fi
  json="$json{\"device_port\": $dev, \"if\": \"$i\"},"
  j=$((j + 1))
done
echo "${json%,}]}" > /tmp/ports.json
cd "$SDE"
echo "== tofv $(date -u +%H:%M:%S) ports $(cat /tmp/ports.json)" >> /w/model.log
./run_tofino_model.sh -p bf_router -c /tmp/bf_router.conf -f /tmp/ports.json --arch tf2 -q >> /w/model.log 2>&1 &
sleep 5
./run_switchd.sh -c /tmp/bf_router.conf --arch tf2 < /dev/null >> /w/switchd.log 2>&1 &
for i in $(seq 1 120); do
  python3 -c 'import socket; socket.create_connection(("127.0.0.1", 50052), 1)' 2> /dev/null && break
  sleep 3
done
python3 -c 'import socket; socket.create_connection(("127.0.0.1", 50052), 1)' 2> /dev/null || {
  echo "tofv: bf_switchd did not come up (bfruntime 50052), see switchd.log" >> /w/forwarder.log; exit 1; }
py=$(ls -d "$SDE_INSTALL"/lib/python3*/site-packages | head -1)
export PYTHONPATH=$py:$py/tofino:$py/tofino/bfrt_grpc:/w/stubs
export PYTHONDONTWRITEBYTECODE=1
cd /w/p4bf
exec python3 -u bf_forwarder.py --freerouter-address "$addr" --freerouter-port "$port" \
  --p4-program-name bf_router >> /w/forwarder.log 2>&1
