description polka proof of transit: corrupted metadata and modified routeid

! r3 injects crafted frames towards r4 on the r3-r4 link, built from the values the
! freeRtr code computes for route r2 r3 r4 (routeid 000000000000000000004003fff0401c,
! crc4ever-crc32c proof 9944875d, profile 101, epoch 0), ipv4 icmp echo 2.2.2.1 -> 2.2.2.4 inside
! f0 genuine                                  -> pass
! f1 proof with one bit flipped               -> fail
! f2 routeid xor the r4 polynomial 0x10009    -> still ends at r4, route-mismatch
! f3 epoch 1                                  -> stale-epoch
! f4 profile 999                              -> unknown-profile
! f5 algorithm crc4ever-crc32c-rb             -> alg-mismatch
! f6 algorithm 0x7f                           -> unsupported
! f7 algorithm shamir-m31, not enabled on r4  -> unsupported
! f8 body length 8 for crc4ever-crc32c        -> malformed
! f9 pot version 2                            -> malformed
! f10 pot flags not zero                      -> malformed
! f11 profile 0                               -> malformed
! f12 polka version not zero                  -> malformed
! every frame is injected once, so the counters are exact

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
 polka pot crc4ever-crc32c crc4ever-crc32c-rb
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.24.4 255.255.255.0
 ipv6 addr 1234:24::4 ffff:ffff::
 mpls enable
 polka enable 4 65536 10
 polka pot crc4ever-crc32c crc4ever-crc32c-rb
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile corr
 id 101
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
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
r4 send clear polka pot counters
r4 sync
r4 pcap eth1 ../binTmp/mpls-polkapot05-r4-eth1.pcap
r4 sync
! f0
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f1
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 04 00 00 00 00 65 99 44 87 5c 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f2
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f1 40 15 10 01 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f3
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 04 01 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f4
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 04 00 00 00 03 e7 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f5
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 02 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f6
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 7f 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f7
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 10 08 00 00 00 00 65 00 00 00 00 00 00 00 00 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f8
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 08 00 00 00 00 65 00 00 00 00 00 00 00 00 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f9
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 20 01 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f10
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 11 01 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f11
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 00 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 04 00 00 00 00 00 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
! f12
r3 send packet inject ethernet2 00 00 00 00 44 44 00 00 00 00 33 33 88 b5 01 3e 08 00 00 00 00 00 00 00 00 00 00 00 40 03 ff f0 40 1c 10 01 04 00 00 00 00 65 99 44 87 5d 45 00 00 24 12 34 00 00 40 01 60 9d 02 02 02 01 02 02 02 04 08 00 ed fa 50 4f 00 01 70 6f 74 70 72 6f 62 65
r3 sync
r4 tping 100 10 2.2.2.1 vrf v1 sou lo0

r4 output show polka pot counters

output ../binTmp/mpls-polkapot05.pot
pot-test mpls-polkapot05
pot-expect r4 corr pass=1 fail=1 route-mismatch=1 stale-epoch=1 alg-mismatch=1 unresolved=0 disabled=0 missing=0
pot-expect r4 ethernet1 transit=0 ttl-expired=0 malformed=5 unsupported=2 unknown-profile=1
pot-expect r4 ethernet2 transit=0 ttl-expired=0 malformed=0 unsupported=0 unknown-profile=0
pot-router r4
<!>show:0
!
