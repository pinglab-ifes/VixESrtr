description p4lang: a protected prefix is punted to its guard while its pot tunnel is down, never left to a covering route (ADR-0009)

! ADR-0009 regression test 1; phase 1 reproduced the gap with this test
! (docs/research/pot/evidence/adr-0009-phase1/), phase 2 inverts the assertions of the down window
! the headend of p4lang-polkapot01, reduced to r3 (pot egress) and r4 (source): r1 controls the
! dataplane r2, which encapsulates r4's traffic to 2.2.2.203 and 4321::203 into the pot tunnels
! tun11 and tun12 (potroute); after the gate, r1 gets covering routes, 2.2.2.0/24 and 4321::/16,
! by plain ip to r3 over sdn1
! the covering routes are configured only once the tunnels are up: configured from the start,
! a tunnel whose destination is not learned yet resolves through them, and its exported first
! hop is not refreshed when the igp learns the destination (polroute of tun21 sent with the next
! hop of r3, seen on p4udp); that is a separate problem, recorded in the ADR-0009 phase 1 evidence
! r3 answers by plain ip over sdn1, so only the direction r4 to r3 depends on the tunnels
! steady: the potroutes are installed and r3 verifies (pass)
! down: the tunnels are shut on r1; the guard routes take the protected prefixes in java's table
! and r1 replaces each potroute by a punt on the same key (myaddr_mod, never a delete): the
! dataplane punts r4's pings to java, which drops and counts them (guard-drop); none reaches r3
! as plain ip, r3 verifies nothing more and counts nothing missing
! up: the tunnels come back, the potroutes are installed again and r3 verifies again

! frames on r3's link (misc/pot/mplscheck.py): r4's echoes to the protected prefixes arrive
! as proof of transit (0x88b5) in steady and up, and never as plain ip
! mplscheck ../binTmp/p4lang-polkapot04-r3-eth1.pcap type=0800 src=2.2.2.204 dst=2.2.2.203 min=0 max=0
! mplscheck ../binTmp/p4lang-polkapot04-r3-eth1.pcap type=86dd src=4321::204 dst=4321::203 min=0 max=0
! mplscheck ../binTmp/p4lang-polkapot04-r3-eth1.pcap type=88b5 src=2.2.2.204 dst=2.2.2.203 min=10
! mplscheck ../binTmp/p4lang-polkapot04-r3-eth1.pcap type=88b5 src=4321::204 dst=4321::203 min=10
addrouter r1
int eth1 eth 0000.0000.1111 $1a$ $1b$
int eth2 eth 0000.0000.1111 $2b$ $2a$
!
vrf def v1
 rd 1:1
 label-mode per-prefix
 exit
vrf def v9
 rd 1:1
 exit
int lo9
 vrf for v9
 ipv4 addr 10.10.10.227 255.255.255.255
 exit
int eth1
 vrf for v9
 ipv4 addr 10.11.12.254 255.255.255.0
 exit
int eth2
 exit
server dhcp4 eth1
 pool 10.11.12.1 10.11.12.99
 gateway 10.11.12.254
 netmask 255.255.255.0
 dns-server 10.10.10.227
 domain-name p4l
 static 0000.0000.2222 10.11.12.111
 interface eth1
 vrf v9
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.101 255.255.255.255
 ipv6 addr 4321::101 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
int lo1
 vrf for v1
 ipv4 addr 2.2.2.201 255.255.255.255
 ipv6 addr 4321::201 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.1
 segrout 10 1 pop
 justadvert lo0
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.1
 segrout 10 1 pop
 justadvert lo0
 exit
int sdn1
 vrf for v1
 ipv4 addr 1.1.1.1 255.255.255.0
 ipv6 addr 1234:1::1 ffff:ffff::
 ipv6 ena
 mpls enable
 polka enable 1 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int sdn2
 vrf for v1
 ipv4 addr 1.1.2.1 255.255.255.0
 ipv6 addr 1234:2::1 ffff:ffff::
 ipv6 ena
 mpls enable
 polka enable 1 65536 10
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile p4
 id 101
 exit
pot-profile p6
 id 102
 exit
int tun11
 tun sou lo0
 tun dest 2.2.2.103
 tun vrf v1
 tun mod polka
 tun pot-profile p4
 vrf for v1
 ipv4 addr 1.1.11.1 255.255.255.0
 exit
int tun12
 tun sou lo0
 tun dest 4321::103
 tun vrf v1
 tun mod polka
 tun pot-profile p6
 vrf for v1
 ipv6 addr 1234:11::1 ffff:ffff::
 exit
int tun21
 tun sou lo0
 tun dest 2.2.2.104
 tun vrf v1
 tun mod polka
 vrf for v1
 ipv4 addr 1.1.12.1 255.255.255.0
 exit
int tun22
 tun sou lo0
 tun dest 4321::104
 tun vrf v1
 tun mod polka
 vrf for v1
 ipv6 addr 1234:12::1 ffff:ffff::
 exit
server p4lang p4
 interconnect eth2
 export-vrf v1
 export-port sdn1 1 10
 export-port sdn2 2 10
 export-port tun11 dynamic
 export-port tun12 dynamic
 export-port tun21 dynamic
 export-port tun22 dynamic
 vrf v9
 exit
ipv4 route v1 2.2.2.203 255.255.255.255 1.1.11.2
ipv4 route v1 2.2.2.204 255.255.255.255 1.1.12.2
ipv6 route v1 4321::203 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:11::2
ipv6 route v1 4321::204 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::2
!

addother r2 controller r1 v9 9080 - feature polka
int eth1 eth 0000.0000.2222 $1b$ $1a$
int eth2 eth 0000.0000.2222 $2a$ $2b$
int eth3 eth 0000.0000.2222 $3a$ $3b$
int eth4 eth 0000.0000.2222 $4a$ $4b$
!
!

addrouter r3
int eth1 eth 0000.0000.3333 $3b$ $3a$
!
vrf def v1
 rd 1:1
 label-mode per-prefix
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.103 255.255.255.255
 ipv6 addr 4321::103 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
int lo1
 vrf for v1
 ipv4 addr 2.2.2.203 255.255.255.255
 ipv6 addr 4321::203 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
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
 ipv4 addr 1.1.1.2 255.255.255.0
 ipv6 addr 1234:1::2 ffff:ffff::
 mpls enable
 polka enable 3 65536 10
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile p4
 id 101
 vrf v1
 path 2.2.2.103
 exit
pot-profile p6
 id 102
 vrf v1
 path 4321::103
 exit
int tun11
 tun sou lo0
 tun dest 2.2.2.101
 tun vrf v1
 tun mod polka
 vrf for v1
 ipv4 addr 1.1.11.2 255.255.255.0
 exit
int tun12
 tun sou lo0
 tun dest 4321::101
 tun vrf v1
 tun mod polka
 vrf for v1
 ipv6 addr 1234:11::2 ffff:ffff::
 exit
ipv4 route v1 2.2.2.201 255.255.255.255 1.1.1.1
ipv4 route v1 2.2.2.204 255.255.255.255 1.1.1.1
ipv6 route v1 4321::201 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:1::1
ipv6 route v1 4321::204 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:1::1
!

addrouter r4
int eth1 eth 0000.0000.4444 $4b$ $4a$
!
vrf def v1
 rd 1:1
 label-mode per-prefix
 exit
int lo0
 vrf for v1
 ipv4 addr 2.2.2.104 255.255.255.255
 ipv6 addr 4321::104 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
int lo1
 vrf for v1
 ipv4 addr 2.2.2.204 255.255.255.255
 ipv6 addr 4321::204 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
 exit
router lsrp4 1
 vrf v1
 router 4.4.4.4
 segrout 10 4
 justadvert lo0
 justadvert eth1
 exit
router lsrp6 1
 vrf v1
 router 6.6.6.4
 segrout 10 4
 justadvert lo0
 justadvert eth1
 exit
int eth1
 vrf for v1
 ipv4 addr 1.1.2.2 255.255.255.0
 ipv6 addr 1234:2::2 ffff:ffff::
 mpls enable
 polka enable 4 65536 10
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int tun11
 tun sou lo0
 tun dest 2.2.2.101
 tun vrf v1
 tun mod polka
 vrf for v1
 ipv4 addr 1.1.12.2 255.255.255.0
 exit
int tun12
 tun sou lo0
 tun dest 4321::101
 tun vrf v1
 tun mod polka
 vrf for v1
 ipv6 addr 1234:12::2 ffff:ffff::
 exit
ipv4 route v1 2.2.2.201 255.255.255.255 1.1.12.1
ipv4 route v1 2.2.2.203 255.255.255.255 1.1.12.1
ipv6 route v1 4321::201 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::1
ipv6 route v1 4321::203 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 1234:12::1
!

r3 pcap eth1 ../binTmp/p4lang-polkapot04-r3-eth1.pcap
r1 tping 100 10 1.1.1.2 vrf v1
r1 tping 100 10 1234:1::2 vrf v1
r1 tping 100 10 1.1.2.2 vrf v1
r1 tping 100 10 1234:2::2 vrf v1
r1 tping 100 10 2.2.2.103 vrf v1 sou lo0
r1 tping 100 10 4321::103 vrf v1 sou lo0
r1 tping 100 10 2.2.2.104 vrf v1 sou lo0
r1 tping 100 10 4321::104 vrf v1 sou lo0
r3 tping 100 10 2.2.2.101 vrf v1 sou lo0
r3 tping 100 10 4321::101 vrf v1 sou lo0
r4 tping 100 10 2.2.2.101 vrf v1 sou lo0
r4 tping 100 10 4321::101 vrf v1 sou lo0
r4 tping 100 10 2.2.2.203 vrf v1 sou lo1
r4 tping 100 10 4321::203 vrf v1 sou lo1
r3 tping 100 10 2.2.2.204 vrf v1 sou lo1
r3 tping 100 10 4321::204 vrf v1 sou lo1

r1 send conf t
r1 send ipv4 route v1 2.2.2.0 255.255.255.0 1.1.1.2
r1 send ipv6 route v1 4321:: ffff:: 1234:1::2
r1 send end
sleep 3000
r4 tping 100 10 2.2.2.203 vrf v1 sou lo1
r4 tping 100 10 4321::203 vrf v1 sou lo1
r3 tping 100 10 2.2.2.204 vrf v1 sou lo1
r3 tping 100 10 4321::204 vrf v1 sou lo1

r3 send clear polka pot counters
r3 sync
r4 tping 100 10 2.2.2.203 vrf v1 sou lo1
r4 tping 100 10 4321::203 vrf v1 sou lo1
sleep 1000
r1 output show polka pot install | exclude steady
r1 output show polka pot protect | exclude steady
r3 output show polka pot counters | exclude steady

r1 send conf t
r1 send interface tun11
r1 send shutdown
r1 send exit
r1 send interface tun12
r1 send shutdown
r1 send exit
r1 send end
sleep 5000
r4 tping 0 10 2.2.2.203 vrf v1 sou lo1
r4 tping 0 10 4321::203 vrf v1 sou lo1
sleep 1000
r1 output show polka pot install | exclude down
r1 output show polka pot protect | exclude down
r3 output show polka pot counters | exclude down

r1 send conf t
r1 send interface tun11
r1 send no shutdown
r1 send exit
r1 send interface tun12
r1 send no shutdown
r1 send exit
r1 send end
r4 tping 100 30 2.2.2.203 vrf v1 sou lo1
r4 tping 100 30 4321::203 vrf v1 sou lo1
sleep 3000
r4 tping 100 10 2.2.2.203 vrf v1 sou lo1
r4 tping 100 10 4321::203 vrf v1 sou lo1
sleep 1000
r1 output show polka pot install | exclude up
r1 output show polka pot protect | exclude up
r3 output show polka pot counters | exclude up

output ../binTmp/p4lang-polkapot04.pot
pot-test p4lang-polkapot04
pot-expect r3@steady p4 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r3@steady p6 pass>0 fail=0 route-mismatch=0 stale-epoch=0 alg-mismatch=0 unresolved=0 disabled=0 missing=0
pot-expect r1@steady potroute4:1:101:01:0:2.2.2.203/32 state=installed
pot-expect r1@steady potroute6:1:102:01:0:4321::203/128 state=installed
pot-expect r1@steady v1:4:2.2.2.203/32 tunnel=tunnel11 profile=p4 java=pot
pot-expect r1@steady v1:6:4321::203/128 tunnel=tunnel12 profile=p6 java=pot
pot-expect r1@steady p4:4:1:2.2.2.203/32 kind=pot reason=installed
pot-expect r1@steady p4:6:1:4321::203/128 kind=pot reason=installed
pot-expect r1@down !potroute4:1:101:01:0:2.2.2.203/32
pot-expect r1@down !potroute6:1:102:01:0:4321::203/128
pot-expect r1@down v1:4:2.2.2.203/32 java=guard d@steady:guard-drop>0
pot-expect r1@down v1:6:4321::203/128 java=guard d@steady:guard-drop>0
pot-expect r1@down p4:4:1:2.2.2.203/32 kind=punt reason=withdrawn
pot-expect r1@down p4:6:1:4321::203/128 kind=punt reason=withdrawn
pot-expect r3@down p4 d@steady:pass=0 d@steady:missing=0 fail=0
pot-expect r3@down p6 d@steady:pass=0 d@steady:missing=0 fail=0
pot-expect r1@up potroute4:1:101:01:0:2.2.2.203/32 state=installed
pot-expect r1@up potroute6:1:102:01:0:4321::203/128 state=installed
pot-expect r1@up p4 fail=0 no-ack=0 stale=0 unknown=0 mismatch=0 invalid=0
pot-expect r1@up v1:4:2.2.2.203/32 java=pot
pot-expect r1@up v1:6:4321::203/128 java=pot
pot-expect r1@up p4:4:1:2.2.2.203/32 kind=pot reason=installed
pot-expect r1@up p4:6:1:4321::203/128 kind=pot reason=installed
pot-expect r3@up p4 d@down:pass>0 fail=0 missing=0
pot-expect r3@up p6 d@down:pass>0 fail=0 missing=0
pot-router r1@steady
<!>show:0
<!>show:1
pot-router r3@steady
<!>show:2
pot-router r1@down
<!>show:3
<!>show:4
pot-router r3@down
<!>show:5
pot-router r1@up
<!>show:6
<!>show:7
pot-router r3@up
<!>show:8
!
