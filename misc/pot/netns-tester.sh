#!/bin/sh
# run a command (the freeRtr tester) in a new network namespace: inside it the command may
# create veths and open raw sockets, and every interface it creates disappears with the
# namespace; the host's own interfaces are never touched
#
# usage: netns-tester.sh <command> [args]...
# example, from src/:
#   ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-pcap.ini
#
# as a normal user it also makes a user namespace, which is enough for libpcap and dpdk
# (af_packet); the kernel must allow unprivileged user namespaces, which Ubuntu does not with
# kernel.apparmor_restrict_unprivileged_userns=1 (see docs/research/pot/dataplanes/libpcap.md)
#
# xdp needs real root: loading an ebpf program needs CAP_BPF in the host's user namespace,
# which a user namespace does not give. run it with sudo; then only a network namespace is
# made, and when the command ends the files it created as root in the repository are given
# back to the user who ran sudo

if [ "$(id -u)" != 0 ]; then
  exec unshare --user --map-root-user --net sh -c 'ip link set lo up && exec "$@"' netns-tester "$@"
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
stamp=$(mktemp)
unshare --net sh -c 'ip link set lo up && exec "$@"' netns-tester "$@"
rc=$?
if [ -n "$SUDO_UID" ] && [ -n "$SUDO_GID" ]; then
  find "$root" -xdev -user 0 -newer "$stamp" -exec chown -h "$SUDO_UID:$SUDO_GID" {} + 2>/dev/null
fi
rm -f "$stamp"
exit $rc
