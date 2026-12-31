#!/bin/bash
# proof of transit on tofino-model (issue #17, T2): tofino-model and bf_switchd with the
# compiled program, then test_pot_tofino.py, which starts bf_forwarder.py itself
target=${1:-tofino}
out=/w/out/$target
case $target in
  tofino) arch=tf1; fam=Tofino; cpu=64; dev="1 2 3 4" ;;
  tofino2) arch=tf2; fam=Tofino2; cpu=2; dev="8 9 10 11" ;;
esac
cat > /tmp/bf_router.conf <<X
{
  "chip_list": [ { "chip_family": "$fam", "instance": 0, "pcie_sysfs_prefix": "/sys/devices/pci0000:00/0000:00:03.0/0000:05:00.0", "pcie_int_mode": 1, "sds_fw_path": "share/tofino_sds_fw/avago/firmware" } ],
  "instance": 0,
  "p4_devices": [ { "device-id": 0, "agent0": "lib/libpltfm_mgr.so",
    "p4_programs": [ { "program-name": "bf_router", "bfrt-config": "$out/bfrt.json",
      "p4_pipelines": [ { "p4_pipeline_name": "pipe", "config": "$out/pipe/$target.bin", "context": "$out/pipe/context.json", "pipe_scope": [0, 1, 2, 3] } ] } ] } ]
}
X
json='{"PortToIf": ['
for p in $dev $cpu; do
  ip link add m$p type veth peer name p$p
  for i in m$p p$p; do ip link set $i mtu 3000 up; echo 1 > /proc/sys/net/ipv6/conf/$i/disable_ipv6; done
  json="$json{\"device_port\": $p, \"if\": \"m$p\"},"
done
echo "${json%,}]}" > /tmp/ports.json
cd $SDE
mkdir -p /w/mlog
./run_tofino_model.sh -p bf_router -c /tmp/bf_router.conf -f /tmp/ports.json --arch $arch ${POT_MODEL_LOG:--q} > /w/log-model.txt 2>&1 &
sleep 5
./run_switchd.sh -c /tmp/bf_router.conf --arch $arch < /dev/null > /w/log-switchd.txt 2>&1 &
for i in $(seq 1 120); do
  python3 -c 'import socket; socket.create_connection(("127.0.0.1", 50052), 1)' 2> /dev/null && break
  sleep 3
done
py=$(ls -d $SDE_INSTALL/lib/python3*/site-packages | head -1)
export PYTHONPATH=$py:$py/tofino:$py/tofino/bfrt_grpc:/w/stubs
export PYTHONDONTWRITEBYTECODE=1
export POT_ARCH=$arch
export POT_FLAGS="$(cat /w/out/$target.flags)"
echo "profile flags: $POT_FLAGS"
set -- $dev
python3 -u /w/test_pot_tofino.py /w/pot_vectors_crc4ever.txt /w/potref $1 $2 $cpu
rc=$?
# the files written here belong to root: give them back to the owner of the work dir
chown -R "$(stat -c %u /w):$(stat -c %g /w)" /w
exit $rc
