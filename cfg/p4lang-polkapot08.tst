description p4lang: a route into a pot tunnel is exported again when the tunnel's first hop changes (issue #72)

! issue #72 for potroute: p4lang-polkapot07 with the tunnels to r4 (tun21, tun22) made pot tunnels,
! profiles q4 and q6, verified by r4; r1's covering routes, 2.2.2.0/24 and 4321::/16 by plain
! ip to r3, configured from the start: until lsrp converges, tun21 and tun22 resolve through them,
! with r3 as first hop and r3's route id; once r1 learns r4, their potroutes must be sent again
! with r4 as first hop and the proof of r4's route id
! they carry r3's traffic to r4's lo1, and r3's replies to r4's pings through tun11 and tun12

! frames: r3's packets to r4's lo1 reach r4 with their proof, and none comes back to r3
! mplscheck ../binTmp/p4lang-polkapot08-r4-eth1.pcap type=88b5 src=2.2.2.203 dst=2.2.2.204 min=10
! mplscheck ../binTmp/p4lang-polkapot08-r4-eth1.pcap type=88b5 src=4321::203 dst=4321::204 min=10
! mplscheck ../binTmp/p4lang-polkapot08-r3-eth1.pcap type=88b5 dst=2.2.2.204 min=0 max=0
! mplscheck ../binTmp/p4lang-polkapot08-r3-eth1.pcap type=88b5 dst=4321::204 min=0 max=0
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
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile p4
 id 101
 exit
pot-profile p6
 id 102
 exit
pot-profile q4
 id 103
 exit
pot-profile q6
 id 104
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
 tun pot-profile q4
 vrf for v1
 ipv4 addr 1.1.12.1 255.255.255.0
 exit
int tun22
 tun sou lo0
 tun dest 4321::104
 tun vrf v1
 tun mod polka
 tun pot-profile q6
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
ipv4 route v1 2.2.2.0 255.255.255.0 1.1.1.2
ipv6 route v1 4321:: ffff:: 1234:1::2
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
 polka pot crc4ever-crc32c
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile q4
 id 103
 vrf v1
 path 2.2.2.104
 exit
pot-profile q6
 id 104
 vrf v1
 path 4321::104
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

r3 pcap eth1 ../binTmp/p4lang-polkapot08-r3-eth1.pcap
r4 pcap eth1 ../binTmp/p4lang-polkapot08-r4-eth1.pcap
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
sleep 7000
r4 tping 100 10 2.2.2.203 vrf v1 sou lo1
r4 tping 100 10 4321::203 vrf v1 sou lo1
r3 tping 100 10 2.2.2.204 vrf v1 sou lo1
r3 tping 100 10 4321::204 vrf v1 sou lo1

r3 send clear polka pot counters
r3 sync
r4 send clear polka pot counters
r4 sync
r4 tping 100 10 2.2.2.203 vrf v1 sou lo1
r4 tping 100 10 4321::203 vrf v1 sou lo1
r3 tping 100 10 2.2.2.204 vrf v1 sou lo1
r3 tping 100 10 4321::204 vrf v1 sou lo1
sleep 1000
r1 output show polka pot install | exclude steady
r3 output show polka pot counters | exclude steady
r4 output show polka pot counters | exclude steady

output ../binTmp/p4lang-polkapot08.pot
pot-test p4lang-polkapot08
pot-expect r1@steady potroute4:1:101:01:0:2.2.2.203/32 state=installed
pot-expect r1@steady potroute6:1:102:01:0:4321::203/128 state=installed
pot-expect r1@steady potroute4:1:103:01:0:2.2.2.204/32 state=installed
pot-expect r1@steady potroute6:1:104:01:0:4321::204/128 state=installed
pot-expect r3@steady p4 pass>0 fail=0 route-mismatch=0 missing=0
pot-expect r3@steady p6 pass>0 fail=0 route-mismatch=0 missing=0
pot-expect r4@steady q4 pass>0 fail=0 route-mismatch=0 missing=0
pot-expect r4@steady q6 pass>0 fail=0 route-mismatch=0 missing=0
pot-router r1@steady
<!>show:0
pot-router r3@steady
<!>show:1
pot-router r4@steady
<!>show:2
!
