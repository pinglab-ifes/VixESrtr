description polka proof of transit: a non-participating node is invisible

! r1 - r2 - r5 - r3, where r5 only bridges ethernet frames between r2 and r3
! r5 has no polka: it forwards every frame unchanged and never updates the proof
! the egress profile expects r2 r3 and the proof checks out: crc4ever proves which
! polka nodes processed the packet, not which boxes or links carried it
! expected: ping succeeds, r3 profile passes, no failure is counted

addrouter r1
int eth1 eth 0000.0000.1111 $1a$ $1b$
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
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.1
 segrout 10 1
 justadvert lo0
 justadvert eth1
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
pot-profile corr
 id 101
 vrf v1
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.3
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 tunnel pot-profile corr
 vrf forwarding v1
 ipv4 address 3.3.1.1 255.255.255.252
 exit
!

addrouter r2
int eth1 eth 0000.0000.2222 $1b$ $1a$
int eth2 eth 0000.0000.2222 $2a$ $2b$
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
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.2
 segrout 10 2
 justadvert lo0
 justadvert eth1
 justadvert eth2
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
!

addrouter r5
int eth1 eth 0000.0000.5555 $2b$ $2a$
int eth2 eth 0000.0000.5555 $6a$ $6b$
!
bridge 1
 exit
int eth1
 bridge-gr 1
 exit
int eth2
 bridge-gr 1
 exit
!

addrouter r3
int eth1 eth 0000.0000.3333 $6b$ $6a$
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
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.3
 segrout 10 3
 justadvert lo0
 justadvert eth1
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
pot-profile corr
 id 101
 vrf v1
 path 2.2.2.2 2.2.2.3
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
!

r1 tping 100 60 2.2.2.2 vrf v1 sou lo0
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0
r1 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
sleep 7000
r1 tping 100 30 3.3.1.2 vrf v1
r2 send clear polka pot counters
r2 sync
r3 send clear polka pot counters
r3 sync
r3 pcap eth1 ../binTmp/mpls-polkapot09-r3-eth1.pcap
r3 sync
r1 tping 100 10 3.3.1.2 vrf v1
r3 tping 100 10 3.3.1.1 vrf v1

r2 output show polka pot counters
r3 output show polka pot counters

output ../binTmp/mpls-polkapot09.pot
pot-test mpls-polkapot09
pot-expect r3 corr pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2 ethernet1 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r3 ethernet1 transit=0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-router r2
<!>show:0
pot-router r3
<!>show:1
!
