description polka proof of transit: label steering through a topology reconvergence (ADR-0008)

! ADR-0008 requirement 6: steering while the igp reconverges
! the chain of mpls-polkapot11 plus r5: r2 - r5 - r4 is the igp's shortest path to r4 (the
! r2 - r3 link costs 20), tun1 still goes r2 - r3 - r4 (domain-name); so r4's node sid is a
! swap to r5 at r2, and steered
!  1 steady: 16004 steered, previous action swap to r5; labelled pings to 9.9.9.4 and
!    9999::4 are pot, a labelled ping to 2.2.2.4 (not protected) is delivered
!  2 r2 shuts its link to r5: the igp reconverges through r3; 16004 stays steered, its
!    previous action follows (swap to r3); the pings are pot again, 2.2.2.4 delivered
!  3 r2 brings the link back: swap to r5 again, steered, pot
! no protected labelled frame leaves r2 towards r3 or r5 (mplscheck), each unprotected echo
! crosses once (no forwarding loop)
! mplscheck ../binTmp/mpls-polkapot14-r3-eth1.pcap labels=16004 dst=9.9.9.4 min=0 max=0
! mplscheck ../binTmp/mpls-polkapot14-r3-eth1.pcap labels=17004 dst=9999::4 min=0 max=0
! mplscheck ../binTmp/mpls-polkapot14-r5-eth1.pcap labels=16004 dst=9.9.9.4 min=0 max=0
! mplscheck ../binTmp/mpls-polkapot14-r5-eth1.pcap labels=17004 dst=9999::4 min=0 max=0
! mplscheck ../binTmp/mpls-polkapot14-r5-eth1.pcap labels=16004 dst=2.2.2.4 min=10 max=10
! mplscheck ../binTmp/mpls-polkapot14-r3-eth1.pcap labels=16004 dst=2.2.2.4 min=5 max=5
! mplscheck ../binTmp/mpls-polkapot14-r3-eth1.pcap type=88b5 min=30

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
 segrout 10 2 base 16000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.2
 segrout 10 2 base 17000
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
 router lsrp4 1 metric 20
 router lsrp6 1 metric 20
 router lsrp4 1 segrout 7
 router lsrp6 1 segrout 7
 exit
int eth3
 vrf for v1
 ipv4 addr 1.1.25.2 255.255.255.0
 ipv6 addr 1234:25::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 10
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
 router lsrp4 1 metric 20
 router lsrp6 1 metric 20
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
!

addrouter r4
int eth1 eth 0000.0000.4444 $3b$ $3a$
int eth2 eth 0000.0000.4444 $5b$ $5a$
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
 justadvert eth2
 justadvert lo1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.4
 segrout 10 4 base 17000
 justadvert lo0
 justadvert eth1
 justadvert eth2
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
int eth2
 vrf for v1
 ipv4 addr 1.1.45.4 255.255.255.0
 ipv6 addr 1234:45::4 ffff:ffff::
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
!

addrouter r5
int eth1 eth 0000.0000.5555 $4b$ $4a$
int eth2 eth 0000.0000.5555 $5a$ $5b$
!
vrf def v1
 rd 1:1
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.5 255.255.255.255
 ipv6 addr 4321::5 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.5
 segrout 10 5 base 16000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.5
 segrout 10 5 base 17000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.25.5 255.255.255.0
 ipv6 addr 1234:25::5 ffff:ffff::
 mpls enable
 polka enable 5 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.45.5 255.255.255.0
 ipv6 addr 1234:45::5 ffff:ffff::
 mpls enable
 polka enable 5 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
!

r1 tping 100 60 2.2.2.2 vrf v1 sou lo0
r1 tping 100 60 4321::2 vrf v1 sou lo0
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0
r1 tping 100 60 4321::3 vrf v1 sou lo0
r1 tping 100 60 2.2.2.4 vrf v1 sou lo0
r1 tping 100 60 4321::4 vrf v1 sou lo0
r1 tping 100 60 2.2.2.5 vrf v1 sou lo0
r1 tping 100 60 4321::5 vrf v1 sou lo0
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0
r2 tping 100 60 4321::1 vrf v1 sou lo0
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0
r2 tping 100 60 4321::3 vrf v1 sou lo0
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0
r2 tping 100 60 4321::4 vrf v1 sou lo0
r2 tping 100 60 2.2.2.5 vrf v1 sou lo0
r2 tping 100 60 4321::5 vrf v1 sou lo0
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0
r3 tping 100 60 4321::1 vrf v1 sou lo0
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0
r3 tping 100 60 4321::2 vrf v1 sou lo0
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0
r3 tping 100 60 4321::4 vrf v1 sou lo0
r3 tping 100 60 2.2.2.5 vrf v1 sou lo0
r3 tping 100 60 4321::5 vrf v1 sou lo0
r4 tping 100 60 2.2.2.1 vrf v1 sou lo0
r4 tping 100 60 4321::1 vrf v1 sou lo0
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0
r4 tping 100 60 4321::2 vrf v1 sou lo0
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0
r4 tping 100 60 4321::3 vrf v1 sou lo0
r4 tping 100 60 2.2.2.5 vrf v1 sou lo0
r4 tping 100 60 4321::5 vrf v1 sou lo0
r5 tping 100 60 2.2.2.1 vrf v1 sou lo0
r5 tping 100 60 4321::1 vrf v1 sou lo0
r5 tping 100 60 2.2.2.2 vrf v1 sou lo0
r5 tping 100 60 4321::2 vrf v1 sou lo0
r5 tping 100 60 2.2.2.3 vrf v1 sou lo0
r5 tping 100 60 4321::3 vrf v1 sou lo0
r5 tping 100 60 2.2.2.4 vrf v1 sou lo0
r5 tping 100 60 4321::4 vrf v1 sou lo0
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
r2 tping 100 60 2.2.2.5 vrf v1 sou lo0 ttl 1
r2 tping 100 60 4321::5 vrf v1 sou lo0 ttl 1
r5 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r5 tping 100 60 4321::2 vrf v1 sou lo0 ttl 1
r5 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r5 tping 100 60 4321::4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.5 vrf v1 sou lo0 ttl 1
r4 tping 100 60 4321::5 vrf v1 sou lo0 ttl 1
sleep 7000
r1 tping 100 30 9.9.9.4 vrf v1 sou lo0
r1 tping 100 30 9999::4 vrf v1 sou lo0
r2 tping 100 30 3.3.1.2 vrf v1
r2 tping 100 30 3301::2 vrf v1
r1 tping 100 30 8.8.8.4 vrf v1 sou lo0
r1 tping 100 30 2.2.2.4 vrf v1 sou lo0
r2 send clear polka pot counters
r2 sync
r3 send clear polka pot counters
r3 sync
r4 send clear polka pot counters
r4 sync
r3 pcap eth1 ../binTmp/mpls-polkapot14-r3-eth1.pcap
r3 sync
r5 pcap eth1 ../binTmp/mpls-polkapot14-r5-eth1.pcap
r5 sync
r2 output show polka pot install | include .
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
r1 tping 100 10 9999::4 vrf v1 sou lo0
r1 tping 100 10 2.2.2.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude steady
r2 output show mpls forwarding | exclude steady
r2 output show ipv6 route v1 | exclude steady
r2 send conf t
r2 send interface ethernet3
r2 send shutdown
r2 send exit
r2 send end
sleep 10000
r2 output show polka pot install | exclude linkdown
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
r1 tping 100 10 9999::4 vrf v1 sou lo0
r1 tping 100 10 2.2.2.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude linkdown
r2 output show mpls forwarding | exclude linkdown
r2 output show ipv6 route v1 | exclude linkdown
r2 send conf t
r2 send interface ethernet3
r2 send no shutdown
r2 send exit
r2 send end
sleep 10000
r2 output show polka pot install | exclude linkup
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
r1 tping 100 10 9999::4 vrf v1 sou lo0
r1 tping 100 10 2.2.2.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude linkup
r2 output show mpls forwarding | exclude linkup
r2 output show ipv6 route v1 | exclude linkup

r4 output show polka pot counters

output ../binTmp/mpls-polkapot14.pot
pot-test mpls-polkapot14
pot-expect r2@steady 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.25.5 out-label=16004 dataplanes=java
pot-expect r2@steady 17004 vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:25::5 out-label=17004 dataplanes=java
pot-expect r2@linkdown 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=16004 dataplanes=java
pot-expect r2@linkdown 17004 vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:23::3 out-label=17004 dataplanes=java
pot-expect r2@linkup 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.25.5 out-label=16004 dataplanes=java
pot-expect r2@linkup 17004 vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:25::5 out-label=17004 dataplanes=java
pot-expect r4@steady corr pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@linkdown corr d@steady:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@linkup corr d@linkdown:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 corr d@linkup:pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-router r2@steady
<!>show:0
pot-router r4@steady
<!>show:1
pot-router r2@mpls-steady
<!>show:2
pot-router r2@rib6-steady
<!>show:3
pot-router r2@linkdown
<!>show:4
pot-router r4@linkdown
<!>show:5
pot-router r2@mpls-linkdown
<!>show:6
pot-router r2@rib6-linkdown
<!>show:7
pot-router r2@linkup
<!>show:8
pot-router r4@linkup
<!>show:9
pot-router r2@mpls-linkup
<!>show:10
pot-router r2@rib6-linkup
<!>show:11
pot-router r4
<!>show:12
!
