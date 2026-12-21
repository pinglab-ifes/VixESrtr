# Evidence: CRC4EVER on the p4pcap shell (#14)

Collected on the remote Linux test VM (Ubuntu, kernel 7.0, libpcap 1.10.6, JDK 25) on 2026-12-20, branch `feature/pot-p4pcap-validation` on top of `integration/pot` d5338db7fc (which has the engine of #45). The shell is `binTmp/p4emu.bin`, the libpcap I/O linked with the shared p4full engine; it announces CRC4EVER because `pcap` is in `potValidated`.

How it runs: `misc/pot/netns-tester.sh` runs the tester in a user and network namespace; `cfg/p4lang-pcap.ini` starts `misc/pot/p4pcap-veth.sh`, which gives each dataplane port a veth pair, one end bridged to the tester's UDP link by `pcapInt.bin`, the other opened by p4pcap. Nothing outside the namespace is touched. The VM needed `kernel.apparmor_restrict_unprivileged_userns=0`.

Files:

- `run1.txt`, `run2.txt`: tester summaries of two full runs;
- `<test>.pot`: counters and expectations from run 1;
- `p4lang-polkapot02-r3-eth1.pcap`, `p4lang-polkapot02-r4-eth1.pcap` and their decoding `potdump.txt`, from run 1.

## Results

| Suite | Run 1 | Run 2 |
| --- | --- | --- |
| `p4lang-rout180`..`185` (legacy PolKA and mPolKA) | 6 cases, 0 failed, 0 retries | 6 cases, 0 failed, 0 retries |
| `p4lang-polkapot01`..`03` | 3 cases, 0 failed, 0 retries | 3 cases, 0 failed, 0 retries |
| counter checks | 29, 47, 34, 0 failed | 29, 47, 34, 0 failed |

As over p4udp: both potroutes `installed` and verified by r3 (polkapot01); transit 10 on the r3 port, profile 111 pass 2555 at the engine egress, route-mismatch 10 on profile 113 and missing 10 on profile 111 (polkapot02); the not-offloaded prefixes punted, `fallback` `not-offloaded` (polkapot03). In the captures, r4 receives profile 201 with proof `9fa5b45b`, its expected value for path (r1, r4), after the p4pcap transit.

The engine is the one checked by the conformance runner (`p4potvec`, 62 vectors and the fallback checks, see `../engine-crc4ever/`); this run checks the libpcap I/O around it.

## Found while setting it up

The first runs lost one or two links per test at random, in the legacy PolKA tests as well. Not a dataplane problem; three faults of the harness, fixed in `p4pcap-veth.sh`:

- `pcapInt` reads a console on stdin; started in the background it shared the tester's stdin with p4pcap and could take, and act on, what the tester sent;
- `pcapInt` exits after 1024 failed receives; before a peer router binds its UDP port, every frame sent to it comes back as connection refused (its log ended in `udp thread exited`). The launcher now restarts it while the dataplane runs;
- the tester stops the dataplane by signalling the launcher shell, which deferred its trap while p4pcap ran in the foreground, so old bridges kept the UDP ports of the next test. p4pcap now runs in the background with `wait`, and a watchdog cleans up if the shell is killed outright.
