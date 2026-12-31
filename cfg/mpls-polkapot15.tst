description polka proof of transit: label steering with two vrfs, no leak between them (ADR-0008)

! ADR-0008 requirements 5 and 6: several vrfs, and no traffic leaks from one to another
! the chain of mpls-polkapot11 in v1; v2 on vlan sub-interfaces of the same links, its own
! lsrp4 with segment routing base 18000, its own pot tunnel tun2 r2 - r3 - r4 and profile
! corr2; r4 owns 9.9.9.4 in both vrfs and 7.7.7.4 in v2; r2 protects 9.9.9.4 in v1 only
! and 7.7.7.4 in v2 only
! steered at r2: 16004 in v1 (9.9.9.4) and 18004 in v2 (7.7.7.4), each for its own vrf;
! measured, counters snapshotted after each:
!  1 v1: labelled ping to 9.9.9.4: corr passes, corr2 nothing
!  2 v2: labelled ping to 7.7.7.4: corr2 passes, corr nothing
!  3 v2: labelled ping to 9.9.9.4 (not protected in v2): 18004 is popped and looked up in
!    v2, delivered to v2's 9.9.9.4 as mpls; neither profile counts it, so it never
!    entered v1's tunnel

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
 segrout 10 1 base 16000
 justadvert lo0
 justadvert eth1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.1
 segrout 10 1 base 17000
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
ipv4 route v1 8.8.8.4 255.255.255.255 1.1.12.2
vrf def v2
 rd 1:2
 exit
int lo20
 vrf for v2
 ipv4 addr 2.2.20.1 255.255.255.255
 exit
int ethernet1.22
 exit
router lsrp4 2
 vrf v2
 router 4.4.20.1
 segrout 10 1 base 18000
 justadvert lo20
 justadvert ethernet1.22
 exit
int ethernet1.22
 vrf for v2
 ipv4 addr 1.2.12.1 255.255.255.0
 mpls enable
 polka enable 1 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 2 ena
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
 segrout 10 2 base 16000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.2
 segrout 10 2 base 17000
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
 router lsrp4 1 segrout 7
 router lsrp6 1 segrout 7
 exit
pot-profile corr
 id 101
 vrf v1
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.3
 tunnel mode polka
 tunnel pot-profile corr
 vrf forwarding v1
 ipv4 address 3.3.1.1 255.255.255.252
 ipv6 address 3301::1 ffff::
 exit
ipv4 route v1 9.9.9.4 255.255.255.255 3.3.1.2
ipv4 route v1 8.8.8.4 255.255.255.255 3.3.1.2
ipv6 route v1 9999::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 3301::2
vrf def v2
 rd 1:2
 exit
int lo20
 vrf for v2
 ipv4 addr 2.2.20.2 255.255.255.255
 exit
int ethernet1.22
 exit
int ethernet2.22
 exit
router lsrp4 2
 vrf v2
 router 4.4.20.2
 segrout 10 2 base 18000
 justadvert lo20
 justadvert ethernet1.22
 justadvert ethernet2.22
 exit
int ethernet1.22
 vrf for v2
 ipv4 addr 1.2.12.2 255.255.255.0
 mpls enable
 polka enable 2 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 2 ena
 exit
int ethernet2.22
 vrf for v2
 ipv4 addr 1.2.23.2 255.255.255.0
 mpls enable
 polka enable 2 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 2 ena
 exit
pot-profile corr2
 id 102
 vrf v2
 exit
interface tun2
 tunnel vrf v2
 tunnel source loopback20
 tunnel destination 2.2.20.4
 tunnel domain-name 2.2.20.3
 tunnel mode polka
 tunnel pot-profile corr2
 vrf forwarding v2
 ipv4 address 3.3.2.1 255.255.255.252
 exit
ipv4 route v2 7.7.7.4 255.255.255.255 3.3.2.2
!

addrouter r3
int eth1 eth 0000.0000.3333 $2b$ $2a$
int eth2 eth 0000.0000.3333 $3a$ $3b$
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
 segrout 10 3 base 16000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.3
 segrout 10 3 base 17000
 justadvert lo0
 justadvert eth1
 justadvert eth2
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
vrf def v2
 rd 1:2
 exit
int lo20
 vrf for v2
 ipv4 addr 2.2.20.3 255.255.255.255
 exit
int ethernet1.22
 exit
int ethernet2.22
 exit
router lsrp4 2
 vrf v2
 router 4.4.20.3
 segrout 10 3 base 18000
 justadvert lo20
 justadvert ethernet1.22
 justadvert ethernet2.22
 exit
int ethernet1.22
 vrf for v2
 ipv4 addr 1.2.23.3 255.255.255.0
 mpls enable
 polka enable 3 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 2 ena
 exit
int ethernet2.22
 vrf for v2
 ipv4 addr 1.2.34.3 255.255.255.0
 mpls enable
 polka enable 3 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 2 ena
 exit
!

addrouter r4
int eth1 eth 0000.0000.4444 $3b$ $3a$
!
vrf def v1
 rd 1:1
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.4 255.255.255.255
 ipv6 addr 4321::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
int lo1
 vrf for v1
 ipv4 addr 9.9.9.4 255.255.255.255
 ipv6 addr 9999::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
int lo2
 vrf for v1
 ipv4 addr 8.8.8.4 255.255.255.255
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.4
 segrout 10 4 base 16000
 justadvert lo0
 justadvert eth1
 justadvert lo1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.4
 segrout 10 4 base 17000
 justadvert lo0
 justadvert eth1
 justadvert lo1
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
pot-profile corr
 id 101
 vrf v1
 path 2.2.2.3 2.2.2.4
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.2
 tunnel domain-name 2.2.2.3
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.1.2 255.255.255.252
 ipv6 address 3301::2 ffff::
 exit
vrf def v2
 rd 1:2
 exit
int lo20
 vrf for v2
 ipv4 addr 2.2.20.4 255.255.255.255
 exit
int lo21
 vrf for v2
 ipv4 addr 9.9.9.4 255.255.255.255
 exit
int lo22
 vrf for v2
 ipv4 addr 7.7.7.4 255.255.255.255
 exit
int ethernet1.22
 exit
router lsrp4 2
 vrf v2
 router 4.4.20.4
 segrout 10 4 base 18000
 justadvert lo20
 justadvert lo21
 justadvert lo22
 justadvert ethernet1.22
 exit
int ethernet1.22
 vrf for v2
 ipv4 addr 1.2.34.4 255.255.255.0
 mpls enable
 polka enable 4 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 2 ena
 exit
pot-profile corr2
 id 102
 vrf v2
 path 2.2.20.3 2.2.20.4
 exit
interface tun2
 tunnel vrf v2
 tunnel source loopback20
 tunnel destination 2.2.20.2
 tunnel domain-name 2.2.20.3
 tunnel mode polka
 vrf forwarding v2
 ipv4 address 3.3.2.2 255.255.255.252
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
sleep 7000
r1 tping 100 30 9.9.9.4 vrf v1 sou lo0
r1 tping 100 30 9999::4 vrf v1 sou lo0
r2 tping 100 30 3.3.1.2 vrf v1
r2 tping 100 30 3301::2 vrf v1
r1 tping 100 30 8.8.8.4 vrf v1 sou lo0
r1 tping 100 30 2.2.2.4 vrf v1 sou lo0
r1 tping 100 60 2.2.20.2 vrf v2 sou lo20
r3 tping 100 60 2.2.20.2 vrf v2 sou lo20
r4 tping 100 60 2.2.20.2 vrf v2 sou lo20
r2 tping 100 30 3.3.2.2 vrf v2
r1 tping 100 30 9.9.9.4 vrf v2 sou lo20
r1 tping 100 30 7.7.7.4 vrf v2 sou lo20
r2 send clear polka pot counters
r2 sync
r3 send clear polka pot counters
r3 sync
r4 send clear polka pot counters
r4 sync
r2 output show polka pot install | include .
r4 output show polka pot counters | include .
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude v1
r1 tping 100 10 7.7.7.4 vrf v2 sou lo20
sleep 1000
r4 output show polka pot counters | exclude v2
r1 tping 100 10 9.9.9.4 vrf v2 sou lo20
sleep 1000

r4 output show polka pot counters

output ../binTmp/mpls-polkapot15.pot
pot-test mpls-polkapot15
pot-expect r2@install 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=16004 dataplanes=java
pot-expect r2@install 18004 vrf=v2 afi=4 prefixes=7.7.7.4/32 previous=swap next-hop=1.2.23.3 out-label=18004 dataplanes=java
pot-expect r4@start corr pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@start corr2 pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@v1 corr pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@v1 corr2 pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@v2 corr d@v1:pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@v2 corr2 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 corr d@v2:pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 corr2 d@v2:pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-router r2@install
<!>show:0
pot-router r4@start
<!>show:1
pot-router r4@v1
<!>show:2
pot-router r4@v2
<!>show:3
pot-router r4
<!>show:4
!
