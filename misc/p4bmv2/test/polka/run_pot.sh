#!/bin/sh
# Proof of transit (CRC4EVER) on BMv2 with the full router.p4 (issue #61, stage B2):
# builds the test image, runs test_pot.py in a privileged container with veth ports.
# Needs router.json and router.txtpb compiled in misc/p4bmv2 (see README.md).
set -e
cd "$(dirname "$0")"
docker build -q -t vixesrtr/bmv2-polka-test . >/dev/null
work=$(mktemp -d "$PWD/pot-b2-XXXXXX")
cp ../../forwarder.py ../../router.json ../../router.txtpb test_pot.py ../../../forward/pot_vectors_crc4ever.txt "$work/"
cp -r ../../p4runtime_lib "$work/"
rm -rf "$work/p4runtime_lib/__pycache__"
docker run --rm --privileged -v "$work:/w" -w /w vixesrtr/bmv2-polka-test \
  /root/p4-python-venv/bin/python -u test_pot.py pot_vectors_crc4ever.txt
