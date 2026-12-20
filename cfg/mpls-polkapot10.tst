description polka proof of transit: two different paths with the same routeid fail closed

! a polka domain of 512 polynomials, so that two real paths share a routeid:
! nodes 2 14 1 and nodes 158 2 14 1 both give routeid 000000000000000000009337266ab55d
! (found with misc/pot/potref.py, confirmed by the java encoder)
! routers and polka indexes: r1=5 (headend), r2=2, r3=14, r4=1 (egress), r5=158
! r4 has profile pa (path r2 r3 r4) and profile pb (path r5 r2 r3 r4), both enforce;
! both are routeid-conflict: neither verifies, both still protect the routeid
! tun1: legacy on that route        -> dropped as missing, counted by pa and pb
! tun2: pot with profile pa         -> dropped as unresolved, never forwarded plain
! tun3: legacy r1-r2-r4, unrelated  -> delivered
! expected before the fix: tun1 delivered, because a conflicting profile did not protect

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
 segrout 512 5
 justadvert lo0
 justadvert eth1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.1
 segrout 512 5
 justadvert lo0
 justadvert eth1
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.12.1 255.255.255.0
 ipv6 addr 1234:12::1 ffff:ffff::
 mpls enable
 polka enable 5 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile pa
 id 101
 vrf v1
 exit
interface tun1
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2 2.2.2.3
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.1.1 255.255.255.252
 exit
interface tun2
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2 2.2.2.3
 tunnel mode polka
 tunnel pot-profile pa
 vrf forwarding v1
 ipv4 address 3.3.2.1 255.255.255.252
 exit
interface tun3
 tunnel vrf v1
 tunnel source loopback0
 tunnel destination 2.2.2.4
 tunnel domain-name 2.2.2.2
 tunnel mode polka
 vrf forwarding v1
 ipv4 address 3.3.3.1 255.255.255.252
 exit
!

addrouter r2
int eth1 eth 0000.0000.2222 $1b$ $1a$
int eth2 eth 0000.0000.2222 $2a$ $2b$
int eth3 eth 0000.0000.2222 $4a$ $4b$
int eth4 eth 0000.0000.2222 $5a$ $5b$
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
 segrout 512 2
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 justadvert eth4
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.2
 segrout 512 2
 justadvert lo0
 justadvert eth1
 justadvert eth2
 justadvert eth3
 justadvert eth4
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.12.2 255.255.255.0
 ipv6 addr 1234:12::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.23.2 255.255.255.0
 ipv6 addr 1234:23::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth3
 vrf for v1
 ipv4 addr 1.1.25.2 255.255.255.0
 ipv6 addr 1234:25::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth4
 vrf for v1
 ipv4 addr 1.1.24.2 255.255.255.0
 ipv6 addr 1234:24::2 ffff:ffff::
 mpls enable
 polka enable 2 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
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
 segrout 512 14
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.3
 segrout 512 14
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.23.3 255.255.255.0
 ipv6 addr 1234:23::3 ffff:ffff::
 mpls enable
 polka enable 14 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.34.3 255.255.255.0
 ipv6 addr 1234:34::3 ffff:ffff::
 mpls enable
 polka enable 14 65536 512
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
router lsrp4 1
 vrf v1
 router 4.4.4.4
 segrout 512 1
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.4
 segrout 512 1
 justadvert lo0
 justadvert eth1
 justadvert eth2
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.34.4 255.255.255.0
 ipv6 addr 1234:34::4 ffff:ffff::
 mpls enable
 polka enable 1 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int eth2
 vrf for v1
 ipv4 addr 1.1.24.4 255.255.255.0
 ipv6 addr 1234:24::4 ffff:ffff::
 mpls enable
 polka enable 1 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile pa
 id 101
 vrf v1
 path 2.2.2.2 2.2.2.3 2.2.2.4
 exit
pot-profile pb
 id 102
 vrf v1
 path 2.2.2.5 2.2.2.2 2.2.2.3 2.2.2.4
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
!

addrouter r5
int eth1 eth 0000.0000.5555 $4b$ $4a$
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
 segrout 512 158
 justadvert lo0
 justadvert eth1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.5
 segrout 512 158
 justadvert lo0
 justadvert eth1
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.25.5 255.255.255.0
 ipv6 addr 1234:25::5 ffff:ffff::
 mpls enable
 polka enable 158 65536 512
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
!

r1 tping 100 60 2.2.2.2 vrf v1 sou lo0
r1 tping 100 60 2.2.2.3 vrf v1 sou lo0
r1 tping 100 60 2.2.2.4 vrf v1 sou lo0
r1 tping 100 60 2.2.2.5 vrf v1 sou lo0
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0
r2 tping 100 60 2.2.2.5 vrf v1 sou lo0
r3 tping 100 60 2.2.2.1 vrf v1 sou lo0
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0
r3 tping 100 60 2.2.2.5 vrf v1 sou lo0
r4 tping 100 60 2.2.2.1 vrf v1 sou lo0
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0
r4 tping 100 60 2.2.2.5 vrf v1 sou lo0
r5 tping 100 60 2.2.2.1 vrf v1 sou lo0
r5 tping 100 60 2.2.2.2 vrf v1 sou lo0
r5 tping 100 60 2.2.2.3 vrf v1 sou lo0
r5 tping 100 60 2.2.2.4 vrf v1 sou lo0
r1 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.1 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r3 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.3 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.5 vrf v1 sou lo0 ttl 1
r5 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
r2 tping 100 60 2.2.2.4 vrf v1 sou lo0 ttl 1
r4 tping 100 60 2.2.2.2 vrf v1 sou lo0 ttl 1
sleep 7000
r1 tping 100 30 3.3.3.2 vrf v1
r4 send clear polka pot counters
r4 sync
r4 pcap eth1 ../binTmp/mpls-polkapot10-r4-eth1.pcap
r4 sync
r1 tping 100 10 3.3.3.2 vrf v1
r1 tping 0 10 3.3.1.2 vrf v1
r1 tping 0 10 3.3.2.2 vrf v1
r1 tping 100 10 3.3.3.2 vrf v1
r4 send show polka pot profiles
r4 sync

r4 output show polka pot counters

output ../binTmp/mpls-polkapot10.pot
pot-test mpls-polkapot10
pot-expect r4 pa pass=0 missing>0 unresolved>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 disabled=0
pot-expect r4 pb pass=0 missing>0 unresolved=0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 disabled=0
pot-router r4
<!>show:0
!
