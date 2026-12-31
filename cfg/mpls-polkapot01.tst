description polka proof of transit: correct paths, both directions, ipv4 ipv6 mpls inner, ipv6 underlay

! crc4ever-crc32c over r1-r2-r3-r4 and back over r4-r2-r1, policy enforce
! tun1: ipv4 underlay, ipv4 and ipv6 inner, mpls enabled for the pseudowire
! tun2: ipv6 underlay, ipv4 and ipv6 inner
! tun3: pseudowire (mpls inner) carried by tun1
! expected: every ping succeeds, egress profiles pass, nothing else counted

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
pot-profile fwd4
 id 101
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
 exit
pot-profile fwd6
 id 102
 vrf v1
 path 4321::2 4321::3 4321::4
 exit
pot-profile rev4
 id 201
 vrf v1
 path 2.2.2.2 2.2.2.1
 exit
pot-profile rev6
 id 202
 vrf v1
 path 4321::2 4321::1
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2 2.2.2.3
 tunnel mode polka
 tunnel pot-profile fwd4
 vrf forwarding v1
 ipv4 address 3.3.1.1 255.255.255.252
 ipv6 address 3301::1 ffff::
 mpls enable
 exit
interface tun2
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 4321::4
 tunnel domain-name 4321::2 4321::3
 tunnel mode polka
 tunnel pot-profile fwd6
 vrf forwarding v1
 ipv4 address 3.3.2.1 255.255.255.252
 ipv6 address 3302::1 ffff::
 exit
int tun3
 tun sou tun1
 tun dest 3.3.1.2
 tun vrf v1
 tun key 4321
 tun mod pweompls
 vrf for v1
 ipv4 addr 3.3.3.1 255.255.255.252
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
pot-profile fwd4
 id 101
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
 exit
pot-profile fwd6
 id 102
 vrf v1
 path 4321::2 4321::3 4321::4
 exit
pot-profile rev4
 id 201
 vrf v1
 path 2.2.2.2 2.2.2.1
 exit
pot-profile rev6
 id 202
 vrf v1
 path 4321::2 4321::1
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.1
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 tunnel pot-profile rev4
 vrf forwarding v1
 ipv4 address 3.3.1.2 255.255.255.252
 ipv6 address 3301::2 ffff::
 mpls enable
 exit
interface tun2
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 4321::1
 tunnel domain-name 4321::2
 tunnel mode polka
 tunnel pot-profile rev6
 vrf forwarding v1
 ipv4 address 3.3.2.2 255.255.255.252
 ipv6 address 3302::2 ffff::
 exit
int tun3
 tun sou tun1
 tun dest 3.3.1.1
 tun vrf v1
 tun key 4321
 tun mod pweompls
 vrf for v1
 ipv4 addr 3.3.3.2 255.255.255.252
 exit
!

r1 tping 100 60 2.2.2.2 vrf v1 sou lo0
r1 tping 100 60 4321::2 vrf v1 sou lo0
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0
r1 tping 100 60 4321::3 vrf v1 sou lo0
r1 tping 100 60 2.2.2.4 vrf v1 sou lo0
r1 tping 100 60 4321::4 vrf v1 sou lo0
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0
r2 tping 100 60 4321::1 vrf v1 sou lo0
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0
r2 tping 100 60 4321::3 vrf v1 sou lo0
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0
r2 tping 100 60 4321::4 vrf v1 sou lo0
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0
r3 tping 100 60 4321::1 vrf v1 sou lo0
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0
r3 tping 100 60 4321::2 vrf v1 sou lo0
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0
r3 tping 100 60 4321::4 vrf v1 sou lo0
r4 tping 100 60 2.2.2.1 vrf v1 sou lo0
r4 tping 100 60 4321::1 vrf v1 sou lo0
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0
r4 tping 100 60 4321::2 vrf v1 sou lo0
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0
r4 tping 100 60 4321::3 vrf v1 sou lo0
r1 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r1 tping 100 60 4321::2 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0 ttl 1
r2 tping 100 60 4321::1 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r2 tping 100 60 4321::3 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r3 tping 100 60 4321::2 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r3 tping 100 60 4321::4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r4 tping 100 60 4321::3 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r2 tping 100 60 4321::4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r4 tping 100 60 4321::2 vrf v1 sou lo0 ttl 1
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r1 tping 100 60 4321::3 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0 ttl 1
r3 tping 100 60 4321::1 vrf v1 sou lo0 ttl 1
sleep 7000
r1 tping 100 30 3.3.1.2 vrf v1
r4 tping 100 30 3.3.1.1 vrf v1
r1 tping 100 30 3301::2 vrf v1
r4 tping 100 30 3301::1 vrf v1
r1 tping 100 30 3.3.2.2 vrf v1
r4 tping 100 30 3.3.2.1 vrf v1
r1 tping 100 30 3302::2 vrf v1
r4 tping 100 30 3302::1 vrf v1
r1 tping 100 30 3.3.3.2 vrf v1
r4 tping 100 30 3.3.3.1 vrf v1
r1 send clear polka pot counters
r1 sync
r2 send clear polka pot counters
r2 sync
r3 send clear polka pot counters
r3 sync
r4 send clear polka pot counters
r4 sync
r4 pcap eth1 ../binTmp/mpls-polkapot01-r4-eth1.pcap
r4 sync
r4 pcap eth2 ../binTmp/mpls-polkapot01-r4-eth2.pcap
r4 sync
r1 tping 100 10 3.3.1.2 vrf v1
r4 tping 100 10 3.3.1.1 vrf v1
r1 tping 100 10 3301::2 vrf v1
r4 tping 100 10 3301::1 vrf v1
r1 tping 100 10 3.3.2.2 vrf v1
r4 tping 100 10 3.3.2.1 vrf v1
r1 tping 100 10 3302::2 vrf v1
r4 tping 100 10 3302::1 vrf v1
r1 tping 100 10 3.3.3.2 vrf v1
r4 tping 100 10 3.3.3.1 vrf v1

r1 output show polka pot counters
r2 output show polka pot counters
r3 output show polka pot counters
r4 output show polka pot counters

output ../binTmp/mpls-polkapot01.pot
pot-test mpls-polkapot01
pot-expect r4 fwd4 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 fwd6 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r1 rev4 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r1 rev6 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2 ethernet1 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r2 ethernet3 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r3 ethernet1 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r3 ethernet3 transit=0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r4 ethernet1 transit=0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r1 ethernet1 transit=0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-router r1
<!>show:0
pot-router r2
<!>show:1
pot-router r3
<!>show:2
pot-router r4
<!>show:3
!
