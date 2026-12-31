description p4lang: dataplane reconnection and capability withdrawal

! r1 controls r2, misc/pot/potmockdp.py: profile 666 is acknowledged, then the dataplane
! closes the connection, reconnects, and no longer announces pot-verify
! expected: after the reconnection nothing of the old connection is installed; no potprof
! is sent (verify withdrawn), so every profile is unenforceable (not-ready); the port is
! installed again on the new connection, with a later operation number (no restart from 1)
! run with: test tester p4lang-potmock02 other p4lang-potmock.ini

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
int sdn3
 vrf for v1
 ipv4 addr 1.1.3.1 255.255.255.0
 ipv6 addr 1234:3::1 ffff:ffff::
 ipv6 ena
 mpls enable
 polka enable 1 65536 10
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
int sdn4
 vrf for v1
 ipv4 addr 1.1.4.1 255.255.255.0
 ipv6 addr 1234:4::1 ffff:ffff::
 ipv6 ena
 mpls enable
 polka enable 1 65536 10
 router lsrp4 1 ena
 router lsrp6 1 ena
 exit
pot-profile ok
 id 101
 vrf v1
 path 2.2.2.101
 policy enforce
 exit
pot-profile trigger
 id 666
 vrf v1
 path 2.2.2.101
 policy enforce
 exit
server p4lang p4
 interconnect eth2
 export-vrf v1
 export-port sdn1 1 10
 export-port sdn2 2 10
 export-port sdn3 3 10
 export-port sdn4 4 10
 vrf v9
 exit
!

addother r2 controller r1 v9 9080 - feature polka
int eth1 eth 0000.0000.2222 $1b$ $1a$
int eth2 eth 0000.0000.2222 $2a$ $2b$
int eth3 eth 0000.0000.2222 $3a$ $3b$
int eth4 eth 0000.0000.2222 $4a$ $4b$
int eth5 eth 0000.0000.2222 $5a$ $5b$
int eth6 eth 0000.0000.2222 $6a$ $6b$
!
!

sleep 30000
r1 output show polka pot install
r1 output show polka pot enforceability

output ../binTmp/p4lang-potmock02.pot
pot-test p4lang-potmock02
pot-expect r1 ok state=unenforceable dataplanes=p4=not-ready
pot-expect r1 trigger state=unenforceable dataplanes=p4=not-ready
pot-expect r1 potport:1:-:-:- state=installed operation>=4
pot-expect r1 p4 invalid=0
pot-router r1
<!>show:0
pot-router r1
<!>show:1
!
