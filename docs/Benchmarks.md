# Benchmarks

Throughput measurements kept to compare ezvpn with itself: one version
against another, on the same machines. They show proportions, not what your
hardware will do. How the data path is built, and why, is in
[Architecture](Architecture.md), "Throughput Design".

## v0.0.81 against v0.0.76

Mbit/s, down / up, between the Linux pair, 2026-12-05. The rows of a column
were measured in turn, round after round, and each ezvpn row ran that version
at both ends. The numbers are medians: of ten rounds with the UDP offload on,
of three at default NIC settings.

| | Default NIC, one flow | Default NIC, four flows | UDP offload on, one flow | UDP offload on, four flows |
|---|---:|---:|---:|---:|
| No tunnel | 21816 / 21886 | 22561 / 22381 | 21733 / 21806 | 22625 / 22607 |
| Tailscale | 1965 / 1332 | 2166 / 1436 | 3509 / 3508 | 4005 / 3942 |
| ezvpn v0.0.76 | 2428 / 2401 | 2579 / 2584 | 4070 / 4122 | 4162 / 4236 |
| **ezvpn v0.0.81** | **2458 / 2415** | **2626 / 2558** | **4115 / 4034** | **4354 / 4120** |

None of the five releases from v0.0.77 to v0.0.81 set out to change how a
packet is carried, so this is a check that nothing was lost. What they
change under a running tunnel is the stack beneath ezvpn: iroh and noq moved from 1.5.0 to
1.6.0 and netwatch from 0.20.2 to 0.20.3, with ezvpn's patches carried over,
and TLS moved from ring to aws-lc-rs, which also encrypts each packet. The
handshake changed too in v0.0.79, to an ML-KEM-1024 key exchange and
ML-DSA-87 keys that both ends prove, but a tunnel pays for that once per
connection, not per packet.

With the offload on and four flows, v0.0.81 is 5% faster down, ahead in all
ten rounds, and 3% slower up, behind in nine of ten. With one flow its
downloads read the same (1% apart, ahead in six rounds of ten) and its
uploads 2% lower, behind in eight. At default NIC settings every median is
within 2% of the other version's, on three rounds. Which of the changes
moved the four-flow numbers was not measured
([Opportunities left](#opportunities-left)). Neither the macOS nor the
Windows client shows a difference that three rounds can tell from none
([below](#macos-and-windows-clients)).

The offload column has ten rounds because three misled. It was taken first
with three, like the others, and with one flow those read v0.0.81 16% ahead
down and 11% behind up; the ten rounds taken after them bear out neither.
With the offload on, a one-flow run of either version reads 4.0–4.2 Gbit/s
most times and 3.4–3.7 in one to three runs of ten, and three rounds had
drawn those unevenly. The three rounds are not in the tables. The other
columns have three rounds each, so a difference of a few percent in them
would pass unseen.

The four-flow rows are there because a limit that every version has passes a
one-flow table unseen: a tunnel that gains little from more flows where
another gains more has a ceiling of its own. With the offload on, v0.0.81
gains 6% down and 2% up from four flows and v0.0.76 2–3%, while Tailscale,
which spreads its work over threads, gains 14% and 12%
([Opportunities left](#opportunities-left)).

No row transfers a file. A download or an upload of a file measures the
disk, the page cache and the copying tool along with the tunnel, and its row
would move with them.

> **Tailscale is in these tables as a control, not as a competitor.** It is a
> mature VPN that runs on the same machines, so when an ezvpn number comes
> out unexpectedly low, a Tailscale run on the same pair tells the two causes
> apart: if Tailscale is low too, the host or the network is having a bad
> day; if Tailscale is where it was, ezvpn regressed. On the four-flow rows
> it is also a comparison of shape: what a tunnel that uses several threads
> gains from several flows on these machines.
>
> The numbers are not meant to show which of the two is the faster VPN, and
> they cannot. They come from one pair of virtual machines on one host, over
> a virtual network with no real distance, loss or NAT, with one or four TCP
> flows per test, and with each product at whatever version and defaults it
> had that day. The two also do different jobs on the way (ezvpn carries IP
> in QUIC datagrams over iroh; Tailscale runs WireGuard with its own
> userspace stack), and a change of kernel, NIC, CPU, or a single offload
> flag reorders the table, as the two halves of it show. Measure on your own
> hardware and path before drawing conclusions.

## Setup (2026-12-05)

| | |
|---|---|
| Machines | `test1` (server, `10.22.40.61`) and `test2` (client, `10.22.40.62`): two KVM guests on the same physical host, joined by a virtual bridge; both up for eighteen hours since their last boot |
| Host CPU | Intel Core i5-8400T (6 cores, no SMT); each guest has 6 vCPUs, so the two guests together overcommit the host 2:1 |
| Guest | Debian 13, kernel 6.12.118, 2 GB RAM |
| NIC | `virtio_net`, 6 queues (multi-queue), XPS at its default of one transmit queue per CPU, `tx-udp-segmentation` off by default |
| Kernel UDP buffer limit | `net.core.rmem_max` and `wmem_max` at their default of 212992 bytes; ezvpn runs as root and sets its 7 MiB buffers past the limit |
| ezvpn | v0.0.76 and v0.0.81, the release binaries, the same version at both ends; direct path, Cubic, inner MTU 1280 |
| Tailscale | 1.104.7; `tailscale0` MTU 1280 |
| Tool | iperf3 3.18, one TCP flow or four (`-P 4`), 6 s per run after a 1 s warm-up; "up" is client to server, "down" is server to client (`-R`) |

One test ran at a time, and the rows of a table were taken in turn, one
round after another: no tunnel, Tailscale, then the two ezvpn versions, in an
order that alternated by round. A row is four runs: one flow down and up,
then four flows down and up. Server and client were both restarted for every
ezvpn run. The path was read off `ezvpn client status` before each run, five
seconds after the tunnel first answered a ping, and again after it: a run
that starts before a direct path has been selected measures the rate-limited
public relay. All 104 ezvpn runs of the Linux pair, 24 at default NIC
settings and 80 with the offload on, were on a direct path to the server's
own address, before and after; none had to be taken again.

The two versions do not share a key format. v0.0.76 authenticates its
clients with ed25519 keys; from v0.0.79 both ends hold ML-DSA-87 keys and the
client pins the server's. Each version ran with keys of its own, and both
with the same server identity.

The clients kept the Tailscale address ranges off their direct paths
(`--exclude-direct-path`), since `test1` has a Tailscale address that they
could otherwise reach it by. Otherwise the path was as iroh chose: IPv4 for
97 of the 104 runs and IPv6 on the same bridge for 7.

Anything else running on the physical host moves every row. The container
that runs the host's quarter-hourly jobs was shut down for every column,
the clients' included, and no run was started that would overlap one of the
host's scheduled backups. One such job fell inside the session, a weekly
verify on the host's backup server; that server had been stopped before it
was due, and the last round of the offload column ran in its time.

## Results

Mbit/s, medians of ten rounds with the offload on and of three at default
NIC settings. "Retr" is the median of the inner TCP senders' retransmits per
run, all flows together. "CPU" is the ezvpn process's CPU time over a run
divided by the run's length, in cores, on the client and on the server. No
receive was refused for want of socket buffer (`UdpRcvbufErrors`) on either
machine in any run. The server's per-client queues dropped nothing
(`dropped_full`) except in the six runs named below.

### Linux pair, default NIC settings

Three rounds. One flow:

| | Down | Up | Retr (down / up) | CPU down (client / server) | CPU up (client / server) |
|---|---:|---:|---:|---:|---:|
| No tunnel (TCP with TSO over the bridge) | 21816 | 21886 | 0 / 0 | | |
| Tailscale 1.104.7 | 1965 | 1332 | 2240 / 835 | | |
| ezvpn v0.0.76 | 2428 | 2401 | 0 / 0 | 1.22 / 1.18 | 1.14 / 1.23 |
| ezvpn v0.0.81 | 2458 | 2415 | 0 / 0 | 1.21 / 1.22 | 1.14 / 1.22 |

Four flows:

| | Down | Up | Retr (down / up) | CPU down (client / server) | CPU up (client / server) |
|---|---:|---:|---:|---:|---:|
| No tunnel | 22561 | 22381 | 15874 / 14108 | | |
| Tailscale 1.104.7 | 2166 | 1436 | 8066 / 6494 | | |
| ezvpn v0.0.76 | 2579 | 2584 | 0 / 153 | 1.31 / 1.20 | 1.21 / 1.33 |
| ezvpn v0.0.81 | 2626 | 2558 | 0 / 0 | 1.34 / 1.21 | 1.14 / 1.34 |

Three rounds do not separate the versions. With one flow, downloads ranged
from 2327 to 2577 for v0.0.76 and from 2322 to 2636 for v0.0.81, uploads
from 2367 to 2570 and from 2387 to 2418; v0.0.81 was ahead in two rounds of
three on downloads and one on uploads. With four flows, downloads ranged
from 2573 to 2615 and from 2611 to 2645, uploads from 2513 to 2622 and from
2409 to 2590, and v0.0.81 was again ahead in two rounds of three on
downloads and one on uploads.

One run with one flow retransmitted, a v0.0.76 upload (30 segments). With
four flows two of v0.0.76's uploads did (153 and 12239 segments), and one
download and one upload of v0.0.81 (17 and 327). The server's queues dropped
nothing in those runs and neither kernel refused a receive; where the
segments were lost was not traced. Tailscale ranged from 1922 to 2075 down
and from 1324 to 1919 up with one flow, and from 2070 to 2251 and from 1418
to 2154 with four; its uploads read 1.9–2.2 Gbit/s in the first round and
1.3–1.4 in the other two.

Four flows carry 6–8% more than one through either version here, and CPU is
within a tenth of a core between the two.

### Linux pair, `tx-udp-segmentation` on

Ten rounds. One flow:

| | Down | Up | Retr (down / up) | CPU down (client / server) | CPU up (client / server) |
|---|---:|---:|---:|---:|---:|
| No tunnel | 21733 | 21806 | 0 / 22 | | |
| Tailscale 1.104.7 | 3509 | 3508 | 1482 / 1600 | | |
| ezvpn v0.0.76 | 4070 | 4122 | 0 / 0 | 1.44 / 1.59 | 1.53 / 1.47 |
| ezvpn v0.0.81 | 4115 | 4034 | 0 / 0 | 1.45 / 1.57 | 1.49 / 1.45 |

Four flows:

| | Down | Up | Retr (down / up) | CPU down (client / server) | CPU up (client / server) |
|---|---:|---:|---:|---:|---:|
| No tunnel | 22625 | 22607 | 12846 / 16748 | | |
| Tailscale 1.104.7 | 4005 | 3942 | 3992 / 4726 | | |
| ezvpn v0.0.76 | 4162 | 4236 | 0 / 1938 | 1.49 / 1.63 | 1.65 / 1.52 |
| ezvpn v0.0.81 | 4354 | 4120 | 22 / 2960 | 1.51 / 1.66 | 1.59 / 1.52 |

`virtio_net` supports UDP segmentation offload but leaves it off by default
(`ethtool -K eth0 tx-udp-segmentation on`). With it on, a UDP GSO batch
crosses to the host as one buffer instead of being segmented in the guest.
It is a setting of the underlay NIC, outside either VPN's control.

With one flow, downloads ranged from 3600 to 4167 for v0.0.76 and from 3649
to 4180 for v0.0.81, and v0.0.81 was ahead in six rounds of ten: no
difference. Uploads ranged from 3663 to 4219 and from 3394 to 4147, and
v0.0.81 was behind in eight rounds of ten. Eight of ten is what two equal
versions give about one time in nine, so the ten rounds lean towards a small
loss without settling it. No ezvpn run with one flow retransmitted.
Tailscale ranged from 3216 to 3606 down and from 3281 to 3922 up.

A one-flow run of either version sometimes reads low: 3600 to 3718 in two
downloads and three uploads of v0.0.76, 3394 to 3649 in one download and two
uploads of v0.0.81, where every other run read 4000 or more. What makes a
run low was not traced. It is what misled the three rounds taken first.

With four flows, downloads ranged from 4014 to 4259 for v0.0.76 and from
4255 to 4399 for v0.0.81: v0.0.81 was ahead in every round, and its slowest
run read what v0.0.76's fastest did. Uploads ranged from 4008 to 4336 and
from 4058 to 4186, and v0.0.81 was behind in nine rounds of ten, which two
equal versions give about one time in fifty. Tailscale ranged from 3864 to
4163 down and from 3908 to 4267 up.

CPU is within six hundredths of a core between the versions at either end
of every cell, and within 4% per bit carried.

Only runs with four flows retransmitted, for either version:

- **Downloads.** Four of v0.0.76's ten runs retransmitted (47, 102, 252 and
  359 segments), and in each the server's queue for the client had dropped
  exactly that many packets. Five of v0.0.81's did (44, 46, 439, 872 and
  925 segments); the queue had dropped packets in two of them (44 in the run
  that retransmitted 44, 16 in the one that retransmitted 439). That queue
  is where a server puts what it reads from its TUN device faster than the
  tunnel takes it, so a drop there is the tunnel telling the inner TCP flows
  to slow down. Where the other three runs lost their segments was not
  traced.
- **Uploads.** Six of v0.0.76's ten runs retransmitted (1903 to 5520
  segments) and nine of v0.0.81's (1287 to 6271). No counter read in these
  runs shows where; when the sending task was developed, the receiving end's
  QUIC datagram buffer was seen to overflow under four flows, with nothing
  lost by QUIC itself ([Architecture](Architecture.md), "Encryption and send
  in a task of their own").

## macOS and Windows clients

Mbit/s, down / up, 2026-12-05: one client at a time against the ezvpn server
on `test1`, both ends at default NIC settings and on the same version.
Medians of three rounds, taken in turn as the Linux pair's are. Unlike the
Linux pair these cross a real network, and the "no tunnel" row is what that
path carries, so read each tunnel number against its own baseline.

| Client | | One flow | Four flows |
|---|---|---:|---:|
| macOS 26.7 VM (Apple M2 Max host, 8 vCPUs, arm64), behind its host's NAT | No tunnel | 1946 / 2353 | 1946 / 2349 |
| | Tailscale 1.104.2 | 398 / 208 | 381 / 209 |
| | ezvpn v0.0.76 | 1819 / 886 | 1827 / 888 |
| | ezvpn v0.0.81 | 1811 / 892 | 1827 / 849 |
| Windows VM (build 26100, Hyper-V, 4 vCPUs, 2 GB, 2.5 Gbit/s link, another host) | No tunnel | 2051 / 2342 | 2194 / 2338 |
| | ezvpn v0.0.76 | 1143 / 1550 | 986 / 1556 |
| | ezvpn v0.0.81 | 1223 / 1624 | 1044 / 1517 |

| Client | | Flows | Retr (down / up) | CPU down (client / server) | CPU up (client / server) |
|---|---|---|---:|---:|---:|
| macOS | ezvpn v0.0.76 | one | 711 / 0 | 1.67 / 1.25 | 1.54 / 1.78 |
| | ezvpn v0.0.81 | one | 0 / 0 | 1.68 / 1.23 | 1.54 / 1.87 |
| | ezvpn v0.0.76 | four | 4703 / 16 | 1.71 / 1.25 | 1.57 / 1.88 |
| | ezvpn v0.0.81 | four | 74 / 449 | 1.68 / 1.29 | 1.54 / 1.89 |
| Windows | ezvpn v0.0.76 | one | 0 / – | 1.43 / 0.96 | 1.13 / 1.18 |
| | ezvpn v0.0.81 | one | 135 / – | 1.41 / 1.01 | 1.16 / 1.21 |
| | ezvpn v0.0.76 | four | 0 / – | 1.37 / 0.91 | 1.15 / 1.19 |
| | ezvpn v0.0.81 | four | 330 / – | 1.38 / 0.94 | 1.12 / 1.19 |

iperf3 ran on the client (3.21 on macOS, 3.22.1 on Windows, where it does
not report an upload's retransmits). Both clients kept IPv6 and the router's
public address off their direct paths as well as the Tailscale ranges: ezvpn
picks its direct path per connection, and on the macOS VM an IPv6 path has
carried uploads more slowly than an IPv4 one
([Opportunities left](#opportunities-left)). All 48 ezvpn runs, 24 for each
client, were over IPv4 to the server's own address, before and after, and
none had to be taken again. The server's kernel refused no receive and its
per-client queues dropped nothing in any of them. Tailscale is not installed
on the Windows VM; on the macOS VM it is normally stopped and was started
for that client's rounds. The macOS VM was not idle: an iOS simulator's
background processes were using half a core or more of it shortly before
its rounds.

### macOS

**Three rounds show no difference.** The no-tunnel download read 1937 to
1946 in every run, a cap on the way to the server rather than in the VM's
NAT, since the VM's host reads the same with neither in the way
([below](#macos-on-the-vms-host-optional)), and both versions read just
under it: downloads ranged from 1766 to 1820 for v0.0.76 and from 1789 to
1834 for v0.0.81 with one flow, and from 1797 to 1832 and from 1819 to 1828
with four. So the downloads say only that both reach the cap, at the same
CPU on the server (1.23–1.29 cores).

Uploads are where the macOS client has room. A macOS client sends one
datagram per UDP send and does not use the sending task. With one flow,
uploads ranged from 690 to 964 for v0.0.76 and from 778 to 907 for v0.0.81,
and v0.0.81 was ahead in two rounds of three. With four flows they ranged
from 779 to 900 and from 816 to 892, and v0.0.81 was ahead in one round of
three; its median is 4% lower, inside the spread of either version's three
runs. The server is the busier end of a macOS upload for either version, at
1.8–1.9 cores of its two runtime workers.

Four flows carry no more than one in either direction, for ezvpn or for
Tailscale: the download is at the path's cap, and the upload's limit is in
the tunnel, not in TCP.

With four flows most runs retransmitted, and so did the path itself: the
no-tunnel four-flow downloads retransmitted in every run (163 to 661
segments). Two of v0.0.76's three four-flow downloads did (4703 and 6303
segments) and all three of v0.0.81's (9, 74 and 2243); all three four-flow
uploads did for either version (13 to 82 segments for v0.0.76, 129 to 488
for v0.0.81). Since the server's queues dropped nothing, the segments were
lost elsewhere; where was not traced. With one flow, 5 of the 12 ezvpn runs
retransmitted at all.

Tailscale ranged from 372 to 403 down and from 202 to 210 up with one flow,
and from 359 to 382 and from 201 to 212 with four.

### Windows

**Three rounds do not separate the versions.** With one flow, downloads
ranged from 982 to 1193 for v0.0.76 and from 1115 to 1257 for v0.0.81,
uploads from 1517 to 1605 and from 1594 to 1664; v0.0.81 was ahead in two
rounds of three on both. With four flows, downloads ranged from 978 to 1020
and from 977 to 1120, uploads from 1504 to 1623 and from 1482 to 1530;
v0.0.81 was ahead in two rounds of three on downloads and one on uploads.
Its medians are 5–7% higher in three cells and 2.5% lower in the fourth, and
the two versions' runs overlap in all four. CPU is within five hundredths of
a core between them at both ends.

v0.0.81's downloads retransmitted more often: in two runs of three with one
flow (135 and 420 segments) and two of three with four (330 and 517), where
v0.0.76's did in one of three each (131 segments and 1). The path's own
downloads retransmitted as well (297 to 1125 segments with one flow), and
three rounds do not say whether the versions differ in this.

**Both versions read lower than eight days before.** v0.0.76 read 1143 /
1550 with one flow and 986 / 1556 with four, where the same release binary
read 1383 / 1701 and 1258 / 1674 on 2026-11-27: downloads 17–22% lower and
uploads 7–9%, on a path whose own numbers are where they were (2051 / 2342
against 2080 / 2372 with one flow). What moved was not traced. It is why the
versions are compared only within a session.

**Four flows carry less down than one.** Downloads read 14–15% lower with
four flows than with one for either version, on a path whose own download
gains 7% from them (2194 against 2051), and uploads read the same with four
as with one. The limit is in the tunnel in both directions, and the download
is the slower one, at 1.4 cores on the client.

### macOS on the VM's host (optional)

Not part of the version comparison: the Mac that hosts the macOS VM, as a
client of the same server on `test1`, measured on 2026-11-28 with v0.0.75
and v0.0.76 to see what the VM costs; v0.0.81 was not measured on it. Three
rounds, taken in turn as the other columns' are, with the same flags, and no
Tailscale row, since Tailscale is not installed there. The client is an
Apple M2 Max (12 cores, 32 GB, macOS 27.2.1, iperf3 3.21) on 2.5 Gbit/s
Ethernet in the server's own LAN, with no NAT in between; it is a desktop in
use, and its apps stayed open during the rounds.

Mbit/s, down / up, medians of three rounds, beside the VM's medians of ten
rounds with the same two versions the day before:

| | One flow | Four flows | VM, one flow | VM, four flows |
|---|---:|---:|---:|---:|
| No tunnel | 1946 / 2345 | 1946 / 2354 | 1946 / 2354 | 1946 / 2353 |
| ezvpn v0.0.75 | 1835 / 1131 | 1834 / 1230 | 1832 / 878 | 1831 / 857 |
| ezvpn v0.0.76 | 1828 / 1157 | 1834 / 1254 | 1832 / 892 | 1831 / 909 |

| | Flows | Retr (down / up) | CPU down (client / server) | CPU up (client / server) |
|---|---|---:|---:|---:|
| ezvpn v0.0.75 | one | 0 / 52 | 1.10 / 1.27 | 1.48 / 1.90 |
| ezvpn v0.0.76 | one | 526 / 0 | 1.31 / 1.35 | 1.39 / 1.89 |
| ezvpn v0.0.75 | four | 1876 / 589 | 1.09 / 1.35 | 1.43 / 1.91 |
| ezvpn v0.0.76 | four | 2084 / 299 | 1.35 / 1.42 | 1.49 / 1.92 |

All 24 ezvpn runs were over IPv4 to the server's own address, before and
after, and none had to be taken again; the server's kernel refused no
receive and its queues dropped nothing.

**Downloads read as they do on the VM.** The no-tunnel download reads 1946
here too, without the VM or its NAT, so that cap is on the way to the
server, and both versions read just under it, as on the VM.

**Uploads read 29–44% higher.** With one flow they ranged from 1131 to 1174
for v0.0.75 and from 829 to 1237 for v0.0.76 (829 in the first round, 1237
and 1157 after it); with four, from 1118 to 1267 and from 1210 to 1356. The
client used 1.4–1.5 cores where the VM's used 1.6, and four flows carry
about 8% more than one, where on the VM they carry none. The server used
1.89–1.92 cores, as it does for the VM's uploads, so with this client the
server's two runtime workers are the likely limit; it was not profiled.
Three rounds do not separate the versions: v0.0.76 was ahead in one round
of three with one flow and in two with four.

On a download v0.0.76's server used more CPU than v0.0.75's, as it had with
the VM the day before, and here its client did too (1.31 cores against 1.10
with one flow), which on the VM it did not; three rounds are too few to say
more. Four-flow
downloads retransmitted in every run for either version (1203 to 6394
segments), and 5 of the 12 one-flow runs retransmitted at all.

## Opportunities left

What is known to be left on the table, with what is known about each. None
of it is scheduled work. Where a figure from the tables above is given it
was measured in those runs; the rest was not measured again, and its
mechanisms are described in [Architecture](Architecture.md), "Throughput
Design".

**macOS and iOS**

- **v0.0.74's upload.** A macOS upload read about 5% lower on v0.0.74
  than on v0.0.70 when the two were compared on 2026-11-26 (906 against 956,
  medians of 27 rounds with one flow). v0.0.75 and v0.0.76 read 878 and 892
  the day after, and v0.0.76 and v0.0.81 read 886 and 892
  [above](#macos-and-windows-clients). The release binaries of v0.0.71 to
  v0.0.73, taken in turn the same way, would say which release moved it.
  The server is at 1.9 cores of its two workers during one, so a change to
  what the server does per packet is as likely a place as the client.
- **The upload gains nothing from more flows.** Four flows carry what one
  does, about 0.9 Gbit/s on a path that carries 2.35, so the limit is in the
  tunnel. On the VM it is most likely the client's: the VM's host, as a
  client of the same server, carries 1.13–1.25 Gbit/s up at 1.4–1.5 cores,
  gains from four flows, and leaves the server at the same 1.9 cores
  ([above](#macos-on-the-vms-host-optional)). The server is then the likely
  next limit for a fast macOS client; that was not profiled.
- **Two syscalls per packet.** What is left of a macOS upload's client time
  is the utun `read` and the UDP `sendmsg`, one of each per packet, on two
  threads. Batching the syscalls (`recvmsg_x`, `sendmsg_x`) was not tried:
  entering the kernel is a small part of what each costs.
- **Segmentation offload on the utun.** The utun Tailscale's network
  extension gets from the system lists `TSO4`, `TSO6` and `CHANNEL_IO` among
  its options; the one ezvpn opens through the kernel-control socket hands
  over one MTU-sized packet per read. Whether a root process can get the
  channel mode, and what it would take, was not investigated; it is the only
  route seen so far to fewer, larger reads.
- **IPv6 bias in path selection.** The path selector follows iroh's default:
  it counts an IPv6 direct path as 3 ms faster than it measures, and switches
  between direct paths only for a 5 ms improvement after that bias. With no
  path selected yet it therefore takes IPv6 when that is within 3 ms of IPv4,
  and at equal round trip time it stays on whichever it has, so a client
  restart can land on either. On this VM an IPv6 path carries uploads more
  slowly: the macOS rows here keep IPv6 off the direct path for that reason
  and so did not measure it, and flextunnel, on the same forks and the same
  VM, read a macOS upload 15–18% lower over IPv6 than over IPv4 on
  2026-11-27 (its
  [benchmarks](https://github.com/flexaccessdev/flextunnel/blob/main/docs/benchmarks.md)).
  It may be this VM's NAT rather than macOS; it was not measured on a Mac
  with native IPv6.
- **Reader polling may no longer be needed.** With the utun backlog, polling
  the utun between batches (`TUN_DRAIN_SPIN`) changed neither throughput nor
  CPU on the VM when it was tried. It was kept because iOS shares the code
  and was not measured.
- **utun socket buffers.** The 4 MiB receive buffer was sized on the
  assumption that packets queue there; with the limit of 32 pending packets
  it never holds more than about 40 KiB. Whether the larger size still
  matters, for the receive or the send buffer, was not re-tested.
- **iOS is unmeasured.** The utun backlog applies to the iOS tunnel too,
  through the same code, but nothing here ran on a device.

**Linux**

- **Uploads since v0.0.76.** With the offload on, v0.0.81's uploads read 3%
  lower than v0.0.76's with four flows, in nine rounds of ten, and 2% lower
  with one, while its four-flow downloads read 5% higher
  ([Results](#linux-pair-tx-udp-segmentation-on)). Between the two versions
  lie iroh and noq 1.6.0, netwatch 0.20.3 and the move from ring to
  aws-lc-rs, which encrypts each packet; which of them moved either number
  was not measured. The release binaries of v0.0.77 to v0.0.80, taken in
  turn the same way, would say which release did.
- **Sends filled to the UDP payload.** ezvpn sends up to 32 datagrams per
  UDP send; about 45 fit one UDP payload, and measured a few percent faster
  when the cap was chosen. The fork's byte bound already keeps such a batch
  inside a UDP payload; what raising the cap still needs is a bound that
  also respects the relay frame limit, a few bytes lower, which 32 datagrams
  stay under by themselves.
- **A ceiling near 4 Gbit/s.** With the offload on, v0.0.81 reads 4.0–4.4
  Gbit/s in all four cells (4354 / 4120 with four flows against 4115 / 4034
  with one): it gains 6% down and 2% up from the extra flows, where
  Tailscale gains 14% and 12%, so the limit is in the tunnel, not in TCP.
  Each end uses 1.45–1.66 cores of its two runtime workers at that rate.
  Where the time goes now was not profiled; when the sending task was
  developed the receiving side had become the slower one.
- **Retransmits with several flows.** With four flows and the offload on,
  nine of ten v0.0.81 uploads and five of ten downloads retransmitted, and
  six and four of v0.0.76's
  ([Results](#linux-pair-tx-udp-segmentation-on)). On downloads the server's
  queue for the client filling accounts for all four of v0.0.76's runs and
  two of v0.0.81's five; on uploads it was put down to the receiving end's
  QUIC datagram buffer when the sending task was developed, and that was not
  measured again in these runs. One flow does not show it.
- **Little gained at default NIC settings.** The sending task that v0.0.76
  added gains little without the offload: when v0.0.76 was compared with
  v0.0.75 on 2026-11-27 it read 3–6% ahead there and 13–31% ahead with the
  offload on, at the same CPU. What bounds the tunnel there was not
  profiled; the send, which then segments each batch in the guest, is the
  likely place.
- **Worker count off these VMs.** Two runtime workers was chosen on guests
  that overcommit their host two to one. A dedicated machine, or a server
  with many clients, may want a different number; `TOKIO_WORKER_THREADS` is
  the knob.

**Windows**

- **Not profiled.** The Windows client moves about 1.2 Gbit/s down and 1.6
  up on a path that carries 2.05 and 2.34, at 1.4 and 1.15 cores. The
  download is the slower direction, and it reads 14–15% lower with four
  flows than with one, which points at the receive side (the driver, the
  datagram reader and one Wintun write per packet), but nothing is known yet
  about where its time goes.
- **Downloads that move between days.** The same v0.0.76 binary read 17–22%
  lower down on 2026-12-05 than on 2026-11-27, on a path that read the same
  both days ([above](#windows)). Whether it is the client's host, the VM or
  the tunnel was not traced.

## Reproducing

The scripts that took the tables above, rounds and checks included, are in
[`scripts/bench`](../scripts/bench/README.md). By hand, one run is this.

Start a server on one machine with `iperf3 -s` beside it, and a client on
the other ([Set up a server](https://flexaccess.dev/ezvpn/server#start) has
both). Wait for
`ezvpn client status` to show a `Direct … (selected)` path in its
`Connection:` line, then from the client:

```bash
iperf3 -t 6 -O 1 -c <server VPN address>        # up
iperf3 -t 6 -O 1 -c <server VPN address> -R     # down
iperf3 -t 6 -O 1 -P 4 -c <server VPN address>   # four flows; -R for down
```

A run that begins on a relay measures the relay. If the machines share
another network (these are also on a tailnet), iroh may take that as its
direct path; keep it off with the client's `--exclude-direct-path`, and
check the address in the `Connection:` line after a run as well as before
it. The macOS and Windows rows used the same flag to stay on IPv4:

```bash
ezvpn client start -n <server id> --server-fingerprint <fingerprint> --auth-key-file client.key \
  --exclude-direct-path 100.64.0.0/10 --exclude-direct-path fd7a:115c:a1e0::/48   # Tailscale's ranges
  # macOS and Windows rows: --exclude-direct-path ::/0 --exclude-direct-path <router's public address>/32
```

The offload column is a setting of each guest's NIC, and does not survive a
reboot:

```bash
sudo ethtool -K eth0 tx-udp-segmentation on
```

`nstat -az UdpRcvbufErrors Udp6RcvbufErrors` before and after a run gives
the receives the kernel refused, `ezvpn server status` the server's
`dropped_full` count, and the process's CPU time is the sum of the 14th and
15th fields of `/proc/<pid>/stat`, in clock ticks.
`scripts/live-routed-test.sh` covers traffic routed through the server to a
LAN host, which takes a different kernel path.
