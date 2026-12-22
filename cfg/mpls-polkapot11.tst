description polka proof of transit: labelled traffic steered into a java pot headend (ADR-0008)

! ADR-0008: r2 steers the labels that cover a protected prefix into its pot route
! phase 1 asserted the bypass here; phase 2 inverts it (its evidence stays in
! docs/research/pot/evidence/adr-0008-phase1/)
! r1 - r2 - r3 - r4; r2 is a java pot headend: tun1 to r4 through r3, profile corr, both
! families inside; r2 routes 9.9.9.4, 9999::4 and 8.8.8.4 (loopbacks of r4) into tun1
! segment routing labels are fixed: ipv4 base 16000, ipv6 base 17000, plus the node index;
! the r2-r3 link has adjacency sid index 7
! 9.9.9.4 and 9999::4 are advertised by the igp: r1 reaches them with r4's node sid, which
! r2 now terminates (pop, ip lookup in v1), so they enter tun1
! 8.8.8.4 is not advertised: r1 has a static route to r2, so r2 routes it by ip into tun1
! measured, in this order, counters cleared first:
!  1 r1 pings 9.9.9.4 and 9999::4 with r4's node sid: pot, r4 passes, r3 counts transit
!  2 r1 injects towards r2 two icmp echoes to 9.9.9.4 with a label stack:
!    [node sid r3, node sid r4]: r3's sid is not steered, it crosses as mpls (a remaining
!    bypass, security model); [adjacency sid r2-r3, node sid r4]: r2 pops its adjacency
!    sid, steers r4's node sid below it, pot: r4 passes exactly one more
!  3 r1 pings 2.2.2.4 (r4's loopback, not protected) with r4's node sid: r2 pops it, the
!    igp route pushes it again, it stays mpls and is delivered, r4 verifies nothing more;
!    each echo crosses r3 and reaches r4 exactly once (no forwarding loop)
!  4 control: r1 pings 8.8.8.4: pot, r4 passes
! show polka pot install of r2: 16004 and 17004 steered, the adjacency sid and r3's sid not
! the captures are checked by misc/pot/mplscheck.py, one line per expectation:
! mplscheck ../binTmp/mpls-polkapot11-r3-eth1.pcap labels=16004 dst=9.9.9.4 min=0 max=0
! mplscheck ../binTmp/mpls-polkapot11-r3-eth1.pcap labels=17004 dst=9999::4 min=0 max=0
! mplscheck ../binTmp/mpls-polkapot11-r3-eth1.pcap labels=16003,16004 dst=9.9.9.4 icmp=echo:0x1111 min=1 max=1
! mplscheck ../binTmp/mpls-polkapot11-r3-eth1.pcap labels=16004 dst=2.2.2.4 min=5 max=5
! mplscheck ../binTmp/mpls-polkapot11-r3-eth1.pcap type=88b5 min=16
! mplscheck ../binTmp/mpls-polkapot11-r4-eth1.pcap labels=16004 dst=9.9.9.4 icmp=echo:0x1111 min=1 max=1
! mplscheck ../binTmp/mpls-polkapot11-r4-eth1.pcap src=9.9.9.4 dst=2.2.2.1 icmp=reply:0x1111 min=2 max=2
! mplscheck ../binTmp/mpls-polkapot11-r4-eth1.pcap labels=16004 dst=2.2.2.4 min=5 max=5
! mplscheck ../binTmp/mpls-polkapot11-r4-eth1.pcap type=88b5 min=16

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
r2 send clear polka pot counters
r2 sync
r3 send clear polka pot counters
r3 sync
r4 send clear polka pot counters
r4 sync
r3 pcap eth1 ../binTmp/mpls-polkapot11-r3-eth1.pcap
r3 sync
r4 pcap eth1 ../binTmp/mpls-polkapot11-r4-eth1.pcap
r4 sync
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
r1 tping 100 10 9999::4 vrf v1 sou lo0
sleep 1000
r3 output show polka pot counters | include .
r4 output show polka pot counters | include .
r1 send packet inject ethernet1 00 00 00 00 22 22 00 00 00 00 11 11 88 47 03 e8 30 40 03 e8 41 40 45 00 00 2c 11 11 00 00 40 01 53 b1 02 02 02 01 09 09 09 04 08 00 96 8b 11 11 00 01 61 64 72 2d 30 30 30 38 20 70 68 61 73 65 20 31
r1 sync
r1 send packet inject ethernet1 00 00 00 00 22 22 00 00 00 00 11 11 88 47 03 e8 70 40 03 e8 41 40 45 00 00 2c 11 11 00 00 40 01 53 b1 02 02 02 01 09 09 09 04 08 00 96 8b 11 11 00 01 61 64 72 2d 30 30 30 38 20 70 68 61 73 65 20 31
r1 sync
sleep 2000
r4 output show polka pot counters | include r
r1 tping 100 10 2.2.2.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | include c
r1 tping 100 10 8.8.8.4 vrf v1 sou lo0
r2 output show polka pot install | include .

r3 output show polka pot counters
r4 output show polka pot counters

output ../binTmp/mpls-polkapot11.pot
pot-test mpls-polkapot11
pot-expect r4@labelled corr pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r3@labelled ethernet1 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r4@stack corr d@labelled:pass=1 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4@unprotected corr d@stack:pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r4 corr d@unprotected:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r3 ethernet1 transit>0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-expect r2@install 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=16004 dataplanes=java
pot-expect r2@install 17004 vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:23::3 out-label=17004 dataplanes=java
pot-expect r2@install !16003
pot-expect r2@install !16007
pot-expect r2@install !17003
pot-expect r2@install !17007
pot-expect r2@install !16001
pot-expect r2@install !17001
pot-router r3@labelled
<!>show:0
pot-router r4@labelled
<!>show:1
pot-router r4@stack
<!>show:2
pot-router r4@unprotected
<!>show:3
pot-router r2@install
<!>show:4
pot-router r3
<!>show:5
pot-router r4
<!>show:6
!
