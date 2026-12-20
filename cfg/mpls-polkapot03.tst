description polka proof of transit: skipped, added and reordered nodes, policy monitor

! every tunnel from r1 to r4 has its own profile, so each scenario has its own counters
! tun1 correct: route r1-r2-r3-r4, profile corr expects r2 r3 r4
! tun2 skip:    route r1-r2-r4, profile skip expects r2 r3 r4 (r3 skipped)
! tun3 add:     route r1-r2-r3-r4, profile add expects r2 r4 (r3 added)
! tun4 reorder: route r1-r3-r2-r4, profile reorder expects r2 r3 r4
! the headend builds the routeid from its tunnel, the egress compares it with the one
! computed from its profile path: a mismatch counts route-mismatch
! expected with enforce: tun2-4 pings fail; with monitor: they succeed, counters are the same

addrouter r1
int eth1 eth 0000.0000.1111 $1a$ $1b$
int eth2 eth 0000.0000.1111 $5a$ $5b$
!
vrf def v1
 rd 1:1
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.1 255.255.255.255
 ipv6 addr 4321::1 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.1
 segrout 10 1
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.1
 segrout 10 1
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.12.1 255.255.255.0
 ipv6 addr 1234:12::1 ffff:ffff::
 mpls enable
 polka enable 1 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.13.1 255.255.255.0
 ipv6 addr 1234:13::1 ffff:ffff::
 mpls enable
 polka enable 1 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile corr
 id 101
 vrf v1
 exit
pot-profile skip
 id 102
 vrf v1
 exit
pot-profile add
 id 103
 vrf v1
 exit
pot-profile reorder
 id 104
 vrf v1
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2 2.2.2.3
 tunnel mode polka
 tunnel pot-profile corr
 vrf forwarding v1
 ipv4 address 3.3.1.1 255.255.255.252
 exit
interface tun2
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 tunnel pot-profile skip
 vrf forwarding v1
 ipv4 address 3.3.2.1 255.255.255.252
 exit
interface tun3
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2 2.2.2.3
 tunnel mode polka
 tunnel pot-profile add
 vrf forwarding v1
 ipv4 address 3.3.3.1 255.255.255.252
 exit
interface tun4
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.3 2.2.2.2
 tunnel mode polka
 tunnel pot-profile reorder
 vrf forwarding v1
 ipv4 address 3.3.4.1 255.255.255.252
 exit
!

addrouter r2
int eth1 eth 0000.0000.2222 $1b$ $1a$
int eth2 eth 0000.0000.2222 $2a$ $2b$
int eth3 eth 0000.0000.2222 $4a$ $4b$
!
vrf def v1
 rd 1:1
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.2 255.255.255.255
 ipv6 addr 4321::2 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.2
 segrout 10 2
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.2
 segrout 10 2
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.12.2 255.255.255.0
 ipv6 addr 1234:12::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.23.2 255.255.255.0
 ipv6 addr 1234:23::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth3
 vrf for v1
 ipv4 addr 1.1.24.2 255.255.255.0
 ipv6 addr 1234:24::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
!

addrouter r3
int eth1 eth 0000.0000.3333 $2b$ $2a$
int eth2 eth 0000.0000.3333 $3a$ $3b$
int eth3 eth 0000.0000.3333 $5b$ $5a$
!
vrf def v1
 rd 1:1
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.3 255.255.255.255
 ipv6 addr 4321::3 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.3
 segrout 10 3
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.3
 segrout 10 3
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.23.3 255.255.255.0
 ipv6 addr 1234:23::3 ffff:ffff::
 mpls enable
 polka enable 3 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.34.3 255.255.255.0
 ipv6 addr 1234:34::3 ffff:ffff::
 mpls enable
 polka enable 3 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth3
 vrf for v1
 ipv4 addr 1.1.13.3 255.255.255.0
 ipv6 addr 1234:13::3 ffff:ffff::
 mpls enable
 polka enable 3 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
!

addrouter r4
int eth1 eth 0000.0000.4444 $3b$ $3a$
int eth2 eth 0000.0000.4444 $4b$ $4a$
!
vrf def v1
 rd 1:1
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.4 255.255.255.255
 ipv6 addr 4321::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.4
 segrout 10 4
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.4
 segrout 10 4
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.34.4 255.255.255.0
 ipv6 addr 1234:34::4 ffff:ffff::
 mpls enable
 polka enable 4 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.24.4 255.255.255.0
 ipv6 addr 1234:24::4 ffff:ffff::
 mpls enable
 polka enable 4 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile corr
 id 101
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
 policy monitor
 exit
pot-profile skip
 id 102
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
 policy monitor
 exit
pot-profile add
 id 103
 vrf v1
 path 2.2.2.2 2.2.2.4
 policy monitor
 exit
pot-profile reorder
 id 104
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
 policy monitor
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.1
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.1.2 255.255.255.252
 exit
interface tun2
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.1
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.2.2 255.255.255.252
 exit
interface tun3
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.1
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.3.2 255.255.255.252
 exit
interface tun4
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.1
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.4.2 255.255.255.252
 exit
!

r1 tping 100 60 2.2.2.2 vrf v1 sou lo0
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0
r1 tping 100 60 2.2.2.4 vrf v1 sou lo0
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0
r4 tping 100 60 2.2.2.1 vrf v1 sou lo0
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0
r1 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0 ttl 1
sleep 7000
r1 tping 100 30 3.3.1.2 vrf v1
r2 send clear polka pot counters
r2 sync
r3 send clear polka pot counters
r3 sync
r4 send clear polka pot counters
r4 sync
r4 pcap eth1 ../binTmp/mpls-polkapot03-r4-eth1.pcap
r4 sync
r4 pcap eth2 ../binTmp/mpls-polkapot03-r4-eth2.pcap
r4 sync
r1 tping 100 10 3.3.1.2 vrf v1
r1 tping 100 10 3.3.2.2 vrf v1
r1 tping 100 10 3.3.3.2 vrf v1
r1 tping 100 10 3.3.4.2 vrf v1
r1 tping 100 10 3.3.1.2 vrf v1

r2 output show polka pot counters
r3 output show polka pot counters
r4 output show polka pot counters

output ../binTmp/mpls-polkapot03.pot
pot-test mpls-polkapot03
pot-expect r4 corr pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 skip pass=0 route-mismatch>0 fail=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 add pass=0 route-mismatch>0 fail=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 reorder pass=0 route-mismatch>0 fail=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r3 ethernet3 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-router r2
<!>show:0
pot-router r3
<!>show:1
pot-router r4
<!>show:2
!
