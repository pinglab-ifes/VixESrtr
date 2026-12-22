description polka proof of transit: label steering follows route and profile changes (ADR-0008)

! ADR-0008 requirement 6: steering during route changes and pot profile removal and install
! the chain of mpls-polkapot11; r1 pings 9.9.9.4 with r4's node sid at each step, and the
! steer section of show polka pot install on r2 is recorded after each change:
!  1 steady: 16004 and 17004 steered, the ping is pot (r4 passes)
!  2 r2 removes its route of 9.9.9.4 into tun1: 9.9.9.4 is no longer protected, 16004 goes
!    back to its swap and the ping crosses as mpls (r4 verifies nothing); 17004 stays
!  3 r2 adds the route again: 16004 steered again, the ping is pot
!  4 r2 removes the pot profile from tun1: no pot route left, nothing steered
!  5 r2 sets the profile again: both steered again, the ping is pot
!  6 the owner changes: r4 shuts lo1 and r3 brings up its own lo1 with 9.9.9.4 and 9999::4;
!    r3's node sids 16003 and 17003 are steered instead of r4's, the ping (now labelled with
!    r3's sid) is pot to r4, which hands it to r3
!  7 back to r4: r4's sids steered again, r3's not
! a step's packets are counted as the growth of r4's pass since the previous snapshot;
! show mpls forwarding of r2 after each step: the steered labels carry pot-steer, and
! without the route or the profile they are back to their original action (swap to r3)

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
int lo1
 vrf for v1
 ipv4 addr 9.9.9.4 255.255.255.255
 ipv6 addr 9999::4 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 shutdown
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.3
 segrout 10 3 base 16000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert lo1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.3
 segrout 10 3 base 17000
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert lo1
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
r2 output show polka pot install | exclude steady
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude steady
r2 output show mpls forwarding | exclude steady
r2 send conf t
r2 send no ipv4 route v1 9.9.9.4 255.255.255.255 3.3.1.2
r2 send end
sleep 3000
r2 output show polka pot install | exclude routedel
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude routedel
r2 output show mpls forwarding | exclude routedel
r2 send conf t
r2 send ipv4 route v1 9.9.9.4 255.255.255.255 3.3.1.2
r2 send end
sleep 3000
r2 output show polka pot install | exclude routeadd
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude routeadd
r2 output show mpls forwarding | exclude routeadd
r2 send conf t
r2 send interface tun1
r2 send no tunnel pot-profile corr
r2 send exit
r2 send end
sleep 3000
r2 output show polka pot install | exclude profdel
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude profdel
r2 output show mpls forwarding | exclude profdel
r2 send conf t
r2 send interface tun1
r2 send tunnel pot-profile corr
r2 send exit
r2 send end
sleep 3000
r2 output show polka pot install | exclude profadd
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude profadd
r2 output show mpls forwarding | exclude profadd
r4 send conf t
r4 send interface loopback1
r4 send shutdown
r4 send exit
r4 send end
r3 send conf t
r3 send interface loopback1
r3 send no shutdown
r3 send exit
r3 send end
sleep 10000
r2 output show polka pot install | exclude ownermove
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude ownermove
r2 output show mpls forwarding | exclude ownermove
r3 send conf t
r3 send interface loopback1
r3 send shutdown
r3 send exit
r3 send end
r4 send conf t
r4 send interface loopback1
r4 send no shutdown
r4 send exit
r4 send end
sleep 10000
r2 output show polka pot install | exclude ownerback
r1 tping 100 10 9.9.9.4 vrf v1 sou lo0
sleep 1000
r4 output show polka pot counters | exclude ownerback
r2 output show mpls forwarding | exclude ownerback


output ../binTmp/mpls-polkapot13.pot
pot-test mpls-polkapot13
pot-expect r4@steady corr pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2@steady 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java
pot-expect r2@steady 17004 vrf=v1 afi=6 prefixes=9999::4/128 dataplanes=java
pot-expect r4@routedel corr d@steady:pass=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2@routedel !16004
pot-expect r2@routedel 17004 vrf=v1 afi=6 prefixes=9999::4/128
pot-expect r4@routeadd corr d@routedel:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2@routeadd 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java
pot-expect r2@profdel !16004
pot-expect r2@profdel !17004
pot-expect r4@profadd corr d@profdel:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2@profadd 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java
pot-expect r2@profadd 17004 vrf=v1 afi=6 prefixes=9999::4/128 dataplanes=java
pot-expect r4@ownermove corr d@profadd:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2@ownermove 16003 vrf=v1 afi=4 prefixes=9.9.9.4/32 previous=swap next-hop=1.1.23.3 out-label=16003 dataplanes=java
pot-expect r2@ownermove 17003 vrf=v1 afi=6 prefixes=9999::4/128 previous=swap next-hop=1234:23::3 out-label=17003 dataplanes=java
pot-expect r2@ownermove !16004
pot-expect r2@ownermove !17004
pot-expect r4@ownerback corr d@ownermove:pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r2@ownerback 16004 vrf=v1 afi=4 prefixes=9.9.9.4/32 dataplanes=java
pot-expect r2@ownerback 17004 vrf=v1 afi=6 prefixes=9999::4/128 dataplanes=java
pot-expect r2@ownerback !16003
pot-expect r2@ownerback !17003
pot-expect r2@mpls-steady 16004 vrf=v1:4 iface=ethernet2 hop=1.1.23.3 label=16004 targets=pot-steer
pot-expect r2@mpls-steady 17004 vrf=v1:6 iface=ethernet2 hop=1234:23::3 label=17004 targets=pot-steer
pot-expect r2@mpls-routedel 16004 vrf=v1:4 iface=ethernet2 hop=1.1.23.3 label=16004 targets=
pot-expect r2@mpls-routedel 17004 vrf=v1:6 iface=ethernet2 hop=1234:23::3 label=17004 targets=pot-steer
pot-expect r2@mpls-routeadd 16004 vrf=v1:4 iface=ethernet2 hop=1.1.23.3 label=16004 targets=pot-steer
pot-expect r2@mpls-routeadd 17004 vrf=v1:6 iface=ethernet2 hop=1234:23::3 label=17004 targets=pot-steer
pot-expect r2@mpls-profdel 16004 vrf=v1:4 iface=ethernet2 hop=1.1.23.3 label=16004 targets=
pot-expect r2@mpls-profdel 17004 vrf=v1:6 iface=ethernet2 hop=1234:23::3 label=17004 targets=
pot-expect r2@mpls-profadd 16004 vrf=v1:4 iface=ethernet2 hop=1.1.23.3 label=16004 targets=pot-steer
pot-expect r2@mpls-profadd 17004 vrf=v1:6 iface=ethernet2 hop=1234:23::3 label=17004 targets=pot-steer
pot-router r2@steady
<!>show:0
pot-router r4@steady
<!>show:1
pot-router r2@mpls-steady
<!>show:2
pot-router r2@routedel
<!>show:3
pot-router r4@routedel
<!>show:4
pot-router r2@mpls-routedel
<!>show:5
pot-router r2@routeadd
<!>show:6
pot-router r4@routeadd
<!>show:7
pot-router r2@mpls-routeadd
<!>show:8
pot-router r2@profdel
<!>show:9
pot-router r4@profdel
<!>show:10
pot-router r2@mpls-profdel
<!>show:11
pot-router r2@profadd
<!>show:12
pot-router r4@profadd
<!>show:13
pot-router r2@mpls-profadd
<!>show:14
pot-router r2@ownermove
<!>show:15
pot-router r4@ownermove
<!>show:16
pot-router r2@mpls-ownermove
<!>show:17
pot-router r2@ownerback
<!>show:18
pot-router r4@ownerback
<!>show:19
pot-router r2@mpls-ownerback
<!>show:20
!
