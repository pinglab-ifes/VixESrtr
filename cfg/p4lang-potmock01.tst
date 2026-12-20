description p4lang: pot entries and their acknowledgements from a test dataplane

! r1 controls r2, misc/pot/potmockdp.py, which announces pot-v1 and answers by profile id:
! ok 101 (enforce) and 102 (monitor); fail 901; no answer 801; ok answered twice 701;
! an answer echoing another epoch 601; port sdn1 has polka pot
! expected: 101, 102 and 701 installed (the duplicate answer counted stale, ignored); 901 failed
! with its reason; 801 and 601 no-ack, not resent before 30 s (the mismatched answer ignored)
! run with: test tester p4lang-potmock01 other p4lang-potmock.ini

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
pot-profile mon
 id 102
 vrf v1
 path 2.2.2.101
 policy monitor
 exit
pot-profile fail
 id 901
 vrf v1
 path 2.2.2.101
 policy enforce
 exit
pot-profile silent
 id 801
 vrf v1
 path 2.2.2.101
 policy enforce
 exit
pot-profile stale
 id 701
 vrf v1
 path 2.2.2.101
 policy enforce
 exit
pot-profile mismatch
 id 601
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

sleep 25000
r1 output show polka pot install
r1 output show polka pot enforceability

output ../binTmp/p4lang-potmock01.pot
pot-test p4lang-potmock01
pot-expect r1 potprof:1:101:01:0 state=installed
pot-expect r1 potprof:1:102:01:0 state=installed
pot-expect r1 potprof:1:901:01:0 state=failed reason=table-full
pot-expect r1 potprof:1:801:01:0 state=no-ack
pot-expect r1 potprof:1:701:01:0 state=installed
pot-expect r1 potprof:1:601:01:0 state=no-ack
pot-expect r1 p4 ok=4 fail=1 no-ack=2 stale=1 mismatch=1 unknown=0 invalid=0
pot-expect r1 ok state=enforceable
pot-expect r1 mon state=enforceable
pot-expect r1 fail state=unenforceable
pot-expect r1 silent state=unenforceable
pot-router r1
<!>show:0
pot-router r1
<!>show:1
!
