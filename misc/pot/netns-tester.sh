#!/bin/sh
# run a command (the freeRtr tester) in a new user and network namespace: inside it the
# command may create veths and open raw sockets without privileges on the host, and every
# interface it creates disappears with the namespace
#
# usage: netns-tester.sh <command> [args]...
# example, from src/:
#   ../misc/pot/netns-tester.sh java -Xmx1024m -jar rtr.jar test tester p4lang-polkapot other p4lang-pcap.ini
#
# the kernel must allow unprivileged user namespaces; on Ubuntu with
# kernel.apparmor_restrict_unprivileged_userns=1 it does not (see docs/research/pot/dataplanes/libpcap.md)

exec unshare --user --map-root-user --net sh -c 'ip link set lo up && exec "$@"' netns-tester "$@"
