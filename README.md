# cppdecnet

A DECnet Phase IV node in C++, ported from Paul Koning's
[PyDECnet](https://github.com/pkoning2/pydecnet). It reads PyDECnet
configuration files and runs PyDECnet external applications unchanged.

cppdecnet can run as an endnode or router, on its own Ethernet segment
or joined to other DECnet nodes over Multinet, and can act as a gateway
between a local Ethernet segment and a wider network.

## Contents

- [Status](#status)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Joining a network](#joining-a-network)
- [Monitoring](#monitoring)
  - [Web configuration](#web-configuration)
- [Objects](#objects)
- [API](#api)
- [File access](#file-access)
- [SET HOST (CHOST)](#set-host-chost)
- [Running as a service](#running-as-a-service)
- [Development](#development)
- [Licence](#licence)

## Status

Implemented:

- Data links: Multinet (TCP and UDP, and a server mode that takes any
  number of neighbours on one port), Ethernet (UDP, TAP, pcap), DDCMP
  (UDP, TCP, telnet, serial)
- Routing: endnode, level 1 router, level 2 router
- NSP: logical links, segmentation, retransmission, flow control,
  interrupt messages, and congestion control after DEC-TR-353: a window
  that opens as segments are acknowledged and shuts down on a loss,
  go-back-N on a timeout, and an immediate resend on a NAK. VMS, which
  asks for no flow control and drops what it can't take, needs it for
  uploads of any size
- Session control: object database, built-in MIRROR and TIMESTAMP,
  external programs
- MOP: system id, counters, loopback, on 60-02 as VMS and RSX expect
- Event logging: filters, console/file/monitor sinks, remote sinks
- Network management: NICE listener (object 19), read only
- Monitoring pages, including a view of file sharing, over HTTPS behind a
  sign-in (a self-signed certificate is made for you, or bring your own)
- Web configuration over HTTPS: system, zone admin and user accounts,
  allocated areas and address ranges as DECnet addresses are,
  and changes to node names, circuits (Multinet, Ethernet, DDCMP) and
  file-share users that apply to the running node at once and are saved
  into the configuration file
- DECDHCP (built in only with `make DECDHCP=yes`): new cppdecnet nodes
  ask for their address, with a token made on the web configuration pages
- MOP AUTOCONFIG (built in only with `make MOPAUTO=yes`): a station on the
  Ethernet asks for the file `CONFIG_xxxx` by MOP load and is sent a free
  Phase IV address, leased to its MAC address
- PyDECnet's JSON API over a Unix socket: the session API, for programs
  that open or accept logical links, and the mop API, for system ids,
  counters and loop tests from a program
- File access: `dnfal`, a FAL (object 17) serving a directory, with
  directory, read and, if allowed, create, delete and rename
- SET HOST: a CTERM host (object 42), and an RSX remote terminal host
  (object 23), running local programs on a pseudo terminal, from `chost`
  lines

Tested against PyDECnet, and against a PDP-11 running RSX on a real
Ethernet segment.

Not implemented yet: Phase II and Phase III neighbours, NICE SET and
ZERO, the MOP console carrier, access control checking, the API's
node, nsp and routing requests, and the bridge. See [TASKS.md](TASKS.md),
[NOTDONE.md](NOTDONE.md) and [BUGS.md](BUGS.md).

## Quick start

Ready-built packages for 64-bit PC (amd64) and ARM (arm64) Linux are on
the GitHub releases page, as a `.deb` and a `.tar.gz`. They are built with
pcap, OpenSSL and MOP AUTOCONFIG (`MOPAUTO=yes`), and without DECDHCP.

On Debian 13, Ubuntu 24.04 or later, and systems based on them:

```sh
sudo apt install ./cppdecnet-VERSION-linux-amd64.deb
```

It asks nothing. It writes `/etc/decnet/decnetd.conf` with only the web
pages in it, starts the `decnetd` service, and prints where the pages are:
`https://ADDRESS:8443/`, for each of this computer's addresses. There is no
default password, so open the page at once: the first visit, from your own
network, makes the system account with the name and password you choose.
Whoever gets there first has the node, which is why the installer warns
about it.

Then the **setup wizard** asks what the node is to be:

- **Local server for simulators (TAP).** A level 1 router on a TAP device
  of its own, `decnet0`, which decnetd makes. SIMH VAXes and PDP-11s on the
  same computer attach to it (`attach xq decnet0`; SIMH needs the rights to
  capture packets). Optionally, a range of addresses to give them by MOP
  AUTOCONFIG, and the line from a hub's web page to link out to it.
- **Endnode on this LAN.** One computer on the DECnet already on its wired
  Ethernet.

![The setup wizard](doc/images/web-setup-wizard.png)

Each asks for the node's address and name. The answers go in
`/var/lib/decnet/setup.conf`, and decnetd restarts on them. That file is
read only while the main file has no `routing` line; delete it and
restart decnetd to run the wizard again, or write the main file yourself
(see `/usr/share/doc/cppdecnet/samples`).

An upgrade leaves the configuration alone, and removing the package leaves it and `/var/lib/decnet` in place. If
decnetd was already set up by hand or by `install-decnetd.sh`, its
service in `/etc/systemd/system` is left as it is, running the program it
names.

`tools/make-packages.sh` makes both packages for the machine it runs on.

To build from source instead:

Requires a C++20 compiler (GCC 13+ or Clang 16+), GNU Make and libcrypt
(`libcrypt-dev`, for dnfal's password hashes). Two libraries are
optional:

- libpcap (`libpcap-dev`), needed only for pcap circuits;
- OpenSSL (`libssl-dev`), needed only for HTTPS and the web
  configuration.

The build looks for them every time but doesn't rebuild what's already
built, so after installing one run `make clean` and then `make`. `make
features` shows what was found.

```sh
make
./build/release/bin/decnetd --log-level debug samples/endnode.conf
```

Build targets:

```sh
make                   # release build, including tests
make check             # build and run the tests
make BUILD=debug       # debug build with ASan and UBSan
make features          # show optional features detected
make DECDHCP=yes       # build in DECDHCP (left out by default)
make MOPAUTO=yes       # build in MOP AUTOCONFIG (left out by default)
make todo              # list PORT: markers in the source
make help              # all targets
```

Output goes to `build/<flavour>/`: `bin/decnetd` (the daemon),
`bin/dnfal` (the file access listener, see [File access](#file-access)),
`bin/dnping` (loop test tool) and `lib/libdecnet.a`.

Daemon options:

```
  -L, --log-level LEVEL   trace, debug, info, warning, error
  -e, --log-file FILE     log to FILE instead of stderr
  -V, --version           print the version and exit
  -h, --help              print this message
```

## Configuration

The syntax is PyDECnet's. A minimal endnode:

```
routing 1.2 --type endnode
node 1.2 CPPND
node 1.1 PYNODE
circuit mul-0 Multinet 127.0.0.1:17700:connect --t3 15
```

Commands for features that are not implemented are parsed and ignored,
so existing PyDECnet files load. More examples are in `samples/`.

### Circuits

```
circuit <name> <Multinet|Ethernet|DDCMP> <device> [options]
```

| Device | Type | Privilege |
|---|---|---|
| `Multinet <host>:<port>:connect` | point to point over TCP, outbound | none |
| `Multinet <host>:<port>:listen` | point to point over TCP, inbound | none |
| `Multinet [<host>]:<port>:server` | TCP, inbound, a circuit per caller | none |
| `Multinet <host>:<port>:connect --tls` | TLS to another cppdecnet's server | none |
| `Multinet [<host>]:server --tls` | TLS, inbound on the HTTPS port, a circuit per caller | none |
| `Multinet <host>:<port>[:<lport>]` | point to point over UDP | none |
| `Ethernet udp:<lport>:<host>:<rport>` | Ethernet frames in UDP | none |
| `Ethernet tap:<dev>` | Linux TAP device | root, or a tap owned by the user |
| `Ethernet pcap:<iface>` | real Ethernet | `CAP_NET_RAW`, `CAP_NET_ADMIN` |
| `Ethernet vxlan:<port>[:<vni>[:<address>]]` | VXLAN server, any number of peers on one LAN | none |
| `Ethernet vxlan:<host>:<port>[:<vni>]` | VXLAN client: joins a VXLAN server's LAN | none |
| `DDCMP udp:<lport>:<host>:<rport>` | DDCMP over UDP | none |
| `DDCMP tcp:<lport>:<host>:<rport>` | DDCMP over TCP (SIMH compatible) | none |
| `DDCMP telnet:<lport>:<host>:<rport>` | DDCMP over a telnet connection | none |
| `DDCMP serial:<dev>[:<speed>]` | serial line | access to the device |

Common options: `--cost`, `--t1`, `--t3` (hello timer), `--mop`.
Ethernet circuits also take `--priority`, `--nr` and `--random-address`.

**Multinet.** One end connects and the other listens; the port defaults
to 700. UDP mode works but logs a warning, since UDP does not guarantee
ordered delivery.

**Multinet server.** One port for any number of Multinet neighbours, on
a router (`l1router` or `l2router`):

```
circuit mul Multinet :7100:server --cost 3 --max 8 --allow 192.0.2.10,192.0.2.11
```

Each caller dials it with `<this host>:7100:connect`, as it would a
`:listen` end. Each connection gets a circuit of its own, which goes away
when the connection ends.

- **Names.** Circuits are named from the server line: `MUL-0`, `MUL-1`
  and so on, skipping names already in use. With `mul-0` and `mul-1`
  configured, the first caller gets `MUL-2`.
- **Options.** `--cost`, `--t3` and `--verify` apply to every circuit
  made.
- **`--max`.** Limits how many connections are open at once. The default
  is 16 and there is no upper bound. When the server is full it stops
  accepting until a circuit goes, so a caller waits in the kernel's queue
  and retries at its own pace rather than being dropped and redialling at
  once.
- **`--allow`.** Limits who may connect: a comma separated list, which
  may be repeated. Without it anyone may connect. A refused host is held
  open for ten seconds before it is closed, and is logged at most once a
  minute.
- **Binding.** A host before the port binds to that address only.

For more connections, either raise `--max` or add server lines on more
ports. Each line has its own `--max`, and lines with the same name share
the `MUL-n` numbering:

```
circuit mul Multinet :7200:server --cost 3
circuit mul Multinet :7201:server --cost 3
```

A Multinet connection says nothing about who is calling. The routing init
that comes next carries the caller's node address, so that is where the
check is made. A caller is refused if its address is:

- this node's own,
- already a neighbour on any circuit (Ethernet, Multinet or another
  server circuit), or
- held by another circuit that is still verifying.

So if 59.120 is up on `MUL-3`, a second login claiming 59.120 is refused
on every other circuit, while `MUL-3` carries on undisturbed.

What happens when a caller is refused:

- **It never sees us as up.** A server circuit sends its own routing init
  only after it has accepted the caller's.
- **It is logged:** `MUL-4: rejecting neighbour 59.120 from
  192.0.2.7:51234: it is already a neighbour on MUL-3`.
- **It raises event 4.16** *Adjacency rejected*, and counts as an
  initialization failure.
- **It is closed ten seconds later,** so a caller that redials at once is
  held to one attempt every ten seconds.

Configured point to point circuits make the same check. A LAN circuit
has no routing init to check, so a node that is already on a Multinet
circuit and also turns up on Ethernet is not refused; the replacement is
logged as a warning.

**Multinet over TLS.** Between two cppdecnet nodes, Multinet can run
inside TLS, on port 443 if you like, which gets through firewalls that
stop port 700. PyDECnet does not speak it, so it is only used when both
lines say `--tls`. The answering end is always a server line, and each
caller gets a circuit of its own (`MUL-0`, `MUL-1`, ...), as above:

```
# the hub: HTTPS and Multinet share port 443
http --http-port 80 --https-port 443 --state /var/lib/decnet
circuit mul Multinet :server --tls --cost 3

# a node calling it (one line in the file)
circuit hub Multinet hub.example.org:443:connect --tls --tls-peer SHA256:26fc...9546 --token 3f9a...
```

`samples/tls-client.conf` is a complete calling node. When a token is
made, the hub's page shows that whole line, token included, once: copy it
into the calling node's **Settings**, **Connections** page (**Connect to
another cppdecnet node**) or its configuration file. Make one on the
hub's **Settings**, **Connections** page:
**Incoming connection** asks whose node is calling (your own, or an account
you look after), and turns the server line on if there is none. A new
account comes with one, too.

- **The hub proves who it is** with its key. `--tls-peer` is the SHA-256
  of the hub's public key: the hub logs it at start (`tls: this node's
  key fingerprint is ...`), shows it on its Connections page, and
  `decnetd --tls-fingerprint <config>` prints it. The key is the one the
  HTTPS pages use, so a certificate renewed with the same key keeps the
  same fingerprint. A caller that finds a different key logs both and
  sends nothing.
- **The caller proves who it is** with a token, from one of the hub's web
  accounts (see Accounts below). Once the token is accepted, the node
  that calls must be one the account covers: a user's ranges, a zone
  admin's areas, or anything for a system account. A user with
  `1.100-1.200` can bring up 1.150, but a caller claiming 1.300 with that
  token is refused at its routing init, logged as `MUL-0: rejecting
  neighbour 1.300 from ...: outside the allocation of BOB, whose token it
  gave`. A token that matches no account is refused before any circuit
  is made.
- **One port for both.** A `--tls` server line is always on the HTTPS
  port: leave its port out (`:server --tls`) or give the same one; any
  other is a configuration error. It does not listen itself. Callers that
  ask for it by ALPN (`decnet-multinet`) are handed to it, and browsers
  get the pages as before.
- **Requirements.** The server needs web accounts, so an `http` line with
  HTTPS. Both ends need a decnetd built with OpenSSL. On a connect line
  with `--tls` the port defaults to 443. `--max` and `--allow` work as for any server
  line.

**Through a Cloudflare tunnel.** A tunnel passes HTTP and WebSockets
but not other TLS, so with `--websocket` a calling node carries Multinet
inside a WebSocket instead. It is an addition: plain `--tls` callers work
as before.

```
# the hub: cloudflared on the same machine, its tunnel pointing at the
# plain HTTP port (service: http://localhost:8102)
http --http-port 8102 --https-port 8443 --state /var/lib/decnet
circuit tls Multinet :server --tls

# a node calling it through the tunnel's public name
circuit hub Multinet decnet.example.org:443:connect --tls --websocket --token 3f9a...
```

- **The hub needs no new line.** Its `--tls` server line takes WebSocket
  callers at `/multinet` as well: by `wss://` on the HTTPS port from
  anywhere, or by plain HTTP from this host only, which is where
  cloudflared connects from. A WebSocket by plain HTTP from another host
  is refused (403), since its token would cross the network unencrypted.
- **The caller checks the certificate as a browser would.** Through
  Cloudflare the certificate is Cloudflare's, for the public name, so
  `--tls-peer` is left out and the name is checked against the system's
  trusted authorities (the `ca-certificates` package). With `--tls-peer`
  as well, the key is pinned instead, for `wss://` straight to the hub's
  HTTPS port.
- **The token** goes in a `DECnet-Token` header; the answer, `OK` or
  `NO why`, is the same as over plain TLS, and so are the checks.
- **The line to paste.** Open the hub's Connections page by the tunnel's name
  and **Create connection line** makes the `--websocket` line for that
  name. By its own address it makes the direct `--tls-peer` line.
- **Cloudflare's 100 MB limit** is on one request's body. Each Multinet
  frame goes in a WebSocket message of its own, 64 KiB at most, so a
  connection never comes near it, however long it runs. If Cloudflare
  drops the connection (it does, when it restarts its own servers), the
  caller dials again as it would after any break.
- Both ends need this version or later: an older hub does not answer
  `101`, and the caller logs what it did answer (`did not take the
  WebSocket: HTTP/1.1 303 See Other`).

**DDCMP.** Over TCP both ends listen and connect and the first connection
wins, as SIMH does. Serial lines run raw 8N1 with no flow control. The
synchronous framer is not implemented.

**Ethernet over UDP.** One Ethernet frame per datagram, for LAN testing
without privileges. `bridge:` is accepted as a synonym for `udp:`.

**VXLAN server.** The circuit listens on the UDP port in the
configuration and speaks VXLAN (RFC 7348). Every host that sends to it
with the right VNI joins one LAN with this node, and frames are switched
between the hosts as well as to the node.

```
circuit eth-0 Ethernet vxlan:4789:100 --allow 192.0.2.10,192.0.2.11
```

The VNI defaults to 1, and the address to listen on to any IPv4 address.
A Linux host joins with:

```sh
sudo ip link add vxlan0 type vxlan id 100 remote <server> \
    dstport 4789 srcport 4789 4790
sudo ip link set vxlan0 up
```

A DECnet node or simulator on that host then uses `vxlan0` as its
Ethernet.

- A peer is an address and source port, and is answered there. Several
  can share one address, and peers behind NAT work.
- A peer must receive on the port it sends from, and always use the same
  one. By default Linux does not: it varies the source port and receives
  only on `dstport`. `srcport 4789 4790` above fixes it to 4789.
- A peer has to send something before the server can send to it. One that
  is silent for five minutes is forgotten.
- A cppdecnet VXLAN client (below) sends a bare header when it starts
  and whenever it has been quiet for 20 seconds, so it joins at once and
  stays joined.
- `--max` limits the peers (default 16).
- VXLAN has no authentication or encryption. Use `--allow`, a firewall or
  a VPN on any network you do not trust.

**VXLAN client.** A host first, where a server has its port: the node's
Ethernet is the LAN of a VXLAN server, such as another cppdecnet's.

```
circuit eth-0 Ethernet vxlan:hub.example.org:4789:100 --mop
```

The VNI defaults to 1; an IPv6 server goes in brackets,
`vxlan:[2001:db8::1]:4789`. No privileges, no TAP device and no
promiscuous mode are needed, so it works on Wi-Fi and from behind NAT:
everything goes through one UDP socket on a port of the system's
choosing, and the server answers there. The circuit's hardware address
is always made up (locally administered). A name that cannot be looked
up yet, at boot before the network is up, is tried again each minute.

With `routing mop` (below, built with `MOPAUTO=yes`) a node needs
nothing more than this circuit to join a network: it gets its address
from the server's MOP AUTOCONFIG, and it is then an ordinary node on
that LAN, with no Multinet link.

**TAP.** With CAP_NET_ADMIN (the package's service has it), decnetd makes
a device that is not there yet, keeps it (persistent, so a simulator
attached to it survives a restart of decnetd) and brings it up. Without,
make it first:

```sh
sudo ip tuntap add dev tap0 mode tap user $USER
sudo ip link set tap0 up
```

decnetd holds the device, so a simulator on the same computer attaches to
it by name, by pcap: in SIMH, `attach xq tap0`, not `tap:tap0`. The circuit
sends from a made-up hardware address, since the device's own is the
host's side of it.

**pcap.** Grant the capabilities to the (release) binary rather than
running as root:

```sh
sudo setcap cap_net_raw,cap_net_admin+eip build/release/bin/decnetd
```

Frames are sent from the Phase IV address derived from the node number
(1.20 is `aa-00-04-00-14-04`) with the interface in promiscuous mode, so
wireless interfaces do not work. `tools/pcap-survey.sh <iface> <seconds>`
lists the stations already on a segment. Two endnodes do not form an
adjacency with each other; if the segment has no router, configure the
node as one. See `samples/pcap.conf` and `samples/pcap-router.conf`.

## Joining a network

To join an existing DECnet, get a node address from whoever runs it, and
a Multinet link to one of its nodes: a host and port to connect to.

`samples/gateway.conf` is a level 1 router joining a local Ethernet
segment to a wider network over Multinet:

```
node 29.150 CPPNOD
routing 29.150 --type l1router

circuit eth-0 Ethernet pcap:eth0 --t3 10 --mop
circuit mul-0 Multinet 11.22.33.44:9618:connect --cost 10

http --http-port 8102
```

Replace the node address, interface, peer address and port with the ones
you were given. The far end listens on its side of the Multinet link.
Use `--type l2router` only if your node is to be an area router.

### Node names

`node @<file>` reads a node name database: lines of `<address> <NAME>`,
the format PyDECnet reads.

`node @<url> --cache <file>` keeps such a list up to date from a web
server, if your network publishes one:

```
node @http://names.example.org/nodes.dat --cache /var/lib/decnet/nodes.dat
```

The configuration only ever reads the cache, so the node starts with the
names it had last time whether or not the network is up. The fetch runs
in the background afterwards and rewrites the cache; a failure is a
logged warning and nothing else, since node names change what a page says
and never how anything routes.

Refresh is weekly by default, `--refresh <seconds>` to change it, zero to
fetch once at startup. Each refresh sends `If-Modified-Since` with the
`Last-Modified` from the previous fetch, which a server answers with `304
Not Modified` when nothing has changed, so the usual weekly cost is one
small exchange and no rewrite.

A name the configuration gives is never overwritten by a fetched one, so
local overrides stay put wherever they appear in the file. Only `http://`
is supported, as there is no TLS.

`decnetd --fetch-nodes <config>` refreshes the caches and exits, for cron
or for a first run:

```
$ decnetd --fetch-nodes /etc/decnet/decnetd.conf
1257 node names from http://names.example.org/nodes.dat to /var/lib/decnet/nodes.dat
$ decnetd --fetch-nodes /etc/decnet/decnetd.conf
http://names.example.org/nodes.dat unchanged since Thu, 17 Sep 2026 22:52:00 GMT
```

`node @neighbours` learns names from the network itself, for the nodes
nobody's list has. Each neighbour is asked for the names it knows (as
`TELL n SHOW KNOWN NODES` would) once its adjacency is up, and again every
hour (`--refresh <seconds>` to change that). And any node a logical link
runs to, in either direction, is asked its own name (`TELL n SHOW
EXECUTOR`) if we have none for it. Open a file on an unnamed VMS node and
from then on you can call it by name. Learned names only fill gaps: they
never replace a name from the configuration or a fetched list, and never
give one name to two addresses. They are not kept across restarts; the
neighbours are simply asked again. An extension, not in PyDECnet.

```
node @neighbours
```

If a simulator on the same host shares the Ethernet segment, the host
needs a bridge and a tap device; see `samples/gateway/README.txt`.

### Countries and regions

`areas @<file>` names the country or region each range of addresses is
for, the network's numbering plan:

```
areas @areas.csv
```

The file is CSV, a line for each range, and a relative path is beside
the configuration file. [samples/areas.csv](samples/areas.csv) is a plan
to start from:

```
COUNTRY_OR_REGION,RANGE
Germany,16.1-16.1023
United Kingdom (Primary),29.1-29.1023
```

A range may be part of an area or run over several, and no two may
overlap. A name may have commas in it. Lines starting with `#` are
comments.

`,closed` after a range keeps that region off the list offered to people
joining, as the sample does for the backbone and the unallocated areas.

**Asking people for their region.** On the **Accounts** page, make a
**New invite** for a user with the allocation left empty and **Country or
region** at "asked when they join". **Addresses** says how many they get,
10 unless changed. Whoever opens the invite is asked "What region are you
in?", and decnetd gives their account the first free run of that many
addresses there. They see it on the page they arrive at:

```
Welcome, ANNA.  Your account is ready.  Your addresses are 16.1-16.10, in Germany.
```

Addresses count as taken if another user or a waiting invite has them, a
node this one knows of does, or they are in MOP AUTOCONFIG's range or a
DECDHCP pool. The temporary area (63) is never used. With no room for
them all together, they are asked to choose another region.

On the same form you can choose the region yourself: the addresses are
then found and held at once. A range typed there may leave out the area
(`100-199`) and must be inside the region, and a zone admin with no
allocation typed gets the whole region.

**One backbone for every region.** One decnetd can serve all the regions
until they have routers of their own. Run it as an area router:

```
routing 29.150 --type l2router
```

`--routers-only` on that line makes it a backbone that only routers may
join: endnodes are turned away on every circuit, Multinet, TLS and
Ethernet alike, logged as `MUL-0: rejecting neighbour 29.20 from ...: an
endnode, and only routers may connect here (--routers-only)`. Users then
connect by a router of their own (a level 1 router for a LAN, see below),
and their endnodes sit behind it.

| Who connects | Their `routing` line | Needs |
|---|---|---|
| a user with a few nodes, in any area | `16.4 --type endnode`, each node on its own | their token, and cppdecnet |
| a user's LAN, in any area | `16.1 --type l1router`, its machines behind it | their token, and cppdecnet on the router |
| a home cluster or LAN in the backbone's own area | `29.20 --type l1router` | nothing special: ordinary DECnet |
| a country or region with its own hub | `20.1 --type l2router` | nothing special; if by token, a zone admin's, whose area it is |
| a cluster behind a region's hub | `20.2 --type l1router`, connected to that hub | nothing special |

- **Level 1 routers** (`l1router`) know the nodes of one area, and send
  everything else to the nearest area router. One can connect only to
  routers and nodes of its own area, so a cluster in area 20 needs area
  20's hub.
- **Level 2 routers** (`l2router`, area routers) also know the way to each
  area, by lowest cost. They link countries, regions and hubs.
- **Users' endnodes in other areas.** The backbone takes one when it
  connects by Multinet over TLS with the account's token and the address
  is in the account's allocation. Both ends must be cppdecnet with this
  feature: other systems turn down a router in another area. While a
  region has no area router connected to the backbone, the backbone stands in as
  one, so every other region can reach those users.
- **Users' LANs in other areas.** A user's level 1 router comes in the
  same way, with the user's token, for a LAN of VAXes and PDP-11s behind
  it. The backbone routes to the nodes it reports, but only those in the
  account's allocation: a node it reports outside them is left out, so
  one user cannot draw another's traffic. It tells the router about its
  own area (the other users' nodes there that it reaches) and is the
  router's way to every other area. The machines on the LAN need nothing
  special; only the router must be cppdecnet. Logged as `16.1 is a level
  1 router of area 16, let in by its token: routing for the nodes of it
  there`.
- **When a region gets its own hub**, connect the hub straight to the
  backbone and have that region's users connect to it. The backbone
  passes the area on to the hub as soon as it is up, and a user still on
  the backbone is then out of reach of nodes behind that hub.
- A token lets an area router in only if its account has the whole area,
  so a user with ten addresses cannot answer for a country.

`/areas` lists every region of the file, with whether it can be reached
and how many neighbours are in it.

The names also show beside area numbers, on `/areas`, the **Accounts** page
and an invite's page. The file does not limit which addresses nodes use.
Changes to it are picked up without a restart. A line that is wrong is
left out, and shown in the log and to system accounts on the Accounts
tab; it never stops the node.

## Monitoring

### NCP

Object 19 answers NICE READ INFORMATION for all entities, and LOOP NODE:

```
NCP> TELL CPPNOD SHOW KNOWN CIRCUITS
NCP> TELL CPPNOD SHOW EXECUTOR CHARACTERISTICS
```

SET returns "unrecognized function", as PyDECnet does. ZERO COUNTERS
returns "privilege violation".

### HTTP

```
http --http-port 8102 [--https-port 8443] [--cert FILE --key FILE]
```

Then browse to `http://<this host>:8102/`. Every page needs a signed-in
account, so the plain HTTP port only redirects to HTTPS, which is on port
8443 unless `--https-port` says otherwise. The first visit makes the first
system account (see [Signing in](#web-configuration)); after that, any
page asks you to sign in first and then takes you where you were going.
A configuration with no `routing` line (as the `.deb` writes) is set up
next by the setup wizard: see [Quick start](#quick-start).

**Certificates.** Without `--cert` and `--key`, decnetd makes a
self-signed certificate on first start and keeps it in the state
directory (`https-cert.pem`, `https-key.pem`), so browsers warn about it
once and remember the exception. If you have a real certificate, name
it and its key:

```
http --http-port 8102 --cert /etc/decnet/web.crt --key /etc/decnet/web.key
```

The certificate file may hold the chain after the certificate itself,
as most certificate authorities issue it. The key must be readable by
the user decnetd runs as, and by nobody else.

`--https-port 0` turns HTTPS off, and with it the sign-in: the pages are
then served to anyone over plain HTTP, read only, with no **Settings** tab.
That is also the only way to have pages on a decnetd built without
OpenSSL; with HTTPS asked for and not working, the pages are not served
at all.

![The overview page](doc/images/web-overview.png)

The tabs are **Overview**, **Network** (the entity pages below, each a
choice in the row under it), **Files**, and, when signed in over HTTPS,
**Settings**. Your name at the top right opens a menu: **Accounts** (system
accounts and zone admins), **Your password** and **Sign out**.

| Page | Contents |
|---|---|
| `/` | overview: the executor, and every circuit with its state and neighbour (or, for a LAN, how many adjacencies it has) |
| `/nodes` | nodes (`?all=1` includes unreachable nodes) |
| `/circuits` | circuits and adjacencies |
| `/lines` | lines |
| `/areas` | reachable areas, with their [countries or regions](#countries-and-regions) |
| `/modules` | modules |
| `/logging` | event sinks and filters |
| `/files` | file sharing: see [File access](#file-access) |

**Entity pages.** Each entity is a card, with its state as a badge:

- green for On and Reachable,
- grey for Off and Unreachable,
- amber for a substate, such as Synchronizing.

The switch at the top right picks the level of detail, which is the same
as adding `?info=summary|status|char|counters` to the address. On the
counters level the figures are right aligned.

![Circuits at the status level](doc/images/web-circuits.png)

![Line counters](doc/images/web-counters.png)

**Look.** The pages follow the browser's light or dark setting. They are
self contained, with no scripts and nothing fetched from elsewhere, so
they work on a node with no route to the internet.

![Dark mode](doc/images/web-dark.png)

The node pages hide entries with nothing to report and say how many, with
a **Show all** button at the foot that adds `?all=1`; the button on the
full page hides them again. "Nothing to report" means no parameters at
all -- which is every node but the executor on a characteristics read --
or, on a counters read, a counter set that is entirely zero apart from
"seconds since last zeroed", which is this node's uptime rather than
anything about the node listed. The executor is always shown. Circuits
and lines are never filtered: there are few of them and an idle one is
still worth seeing.

On a node carrying a large node list this is the difference between a
readable page and an unreadable one -- 121 rows of 2159 on the summary
page, 1 of 1257 on characteristics.

Counters are kept across the layers and reported on every page that has
them: the twelve NSP per-node counters plus the executor's eight, the
routing layer's per-circuit terminating, originating and transit counts
with circuit down, initialization failure, adjacency down and peak
adjacencies, the datalink traffic counters, and DDCMP's NAK and reply
timeout counters. `NOTDONE.md` lists the architected counters that are
still not kept and why.

### Web configuration

With HTTPS (the default), the pages gain a **Settings** tab that changes the
running node and keeps the changes:

```
http --http-port 8102 --https-port 8443 [--state /var/lib/decnet]
     [--write-config] [--cert FILE --key FILE] [--setup-from 192.168.10.0/24]
```

![Settings, General](doc/images/web-config.png)

**What it can change:**

| Page | Changes | Takes effect |
|---|---|---|
| General | where changes are kept, what waits for a restart, and **Restart decnetd** | |
| Node names | set or remove a node's name (zone admins and users: inside their allocation) | at once |
| Connections | add or remove a circuit: Multinet (connect, listen, UDP, `:server`), Ethernet (`udp:`, `tap:`, `pcap:`, with `--mop`), DDCMP; **Incoming connection** makes the line for another node to call this one by Multinet over TLS (anyone, for their own account) | at once |
| File shares (**Files**, **Manage**) | add or remove users of a file share that has a users file | at the next connection |
| DECDHCP | make and revoke tokens for nodes asking for an address, each with its own pool (built with `DECDHCP=yes`, and a `dhcp --pool` line); see [DECDHCP](#decdhcp-handing-out-addresses) | at once |
| Boot (MOP) | MOP AUTOCONFIG: on or off, the address range and lease length, and the leases given, with **Release** (built with `MOPAUTO=yes`); see [MOP AUTOCONFIG](#mop-autoconfig-addresses-by-mop-load) | at once |
| Accounts (in the menu under your name) | web accounts, their roles and allocations, and invites to make them (system accounts; zone admins for the users in their areas) | at once |
| Your password (in the menu under your name) | your own password | at once |

Changes apply to the running node as they are made, and only the circuit
being added or removed is touched: the others carry on.
Removing a Multinet server line closes the connections it accepted.

The one change that still needs a restart is this node's own name. It is
listed on **Settings**, **General**, with a **Restart decnetd** button. decnetd stops
the node cleanly and starts itself again in place, as the same process.
If it cannot (on a system other than Linux), it exits with status 75,
so a service manager that restarts it on failure (as the installer's
unit does) starts it again.

![Adding and removing circuits](doc/images/web-config-circuits.png)

**Adding a connection.** The Connections page asks what you want to connect,
then only what that needs, and names the circuit itself:

- **another cppdecnet node, over the internet**: paste the line its owner
  made for you. For a node to call this one, use **Incoming connection**
  on the same page: it shares the web pages' port, so there is nothing to
  fill in;
- **DECnet machines on your own network**: choose the interface;
- **an older Multinet node** (VMS with Multinet, or PyDECnet), called by
  this node or calling it: an address and a port, or only a port;
- **a LAN over the internet (VXLAN)**, joined or hosted;
- **something else**: a circuit line, as under [Circuits](#circuits).

An endnode has one connection, so it has to be removed before another is
added, and the change takes a restart.

**Where changes are kept.** With `--write-config`, changes are written
into the main configuration file itself:

- a name is changed on its node's own line, with any comment on the line
  kept;
- new lines are added at the end, under `# Added on the web configuration
  pages.`;
- a removed circuit's line is commented out with the date, not deleted;
- everything else, comments included, is left as it was;
- before each change, the file as it was is copied to
  `<state>/<name>.prev`.

decnetd must be allowed to write the file. It is written in place, so
its directory need not be writable:

```sh
sudo chown richard /etc/decnet/decnetd.conf     # the user decnetd runs as
```

The installer's service unit makes `/etc` read-only for decnetd
(`ProtectSystem=full`). Keep the file elsewhere, or drop that line, to
use `--write-config` there.

Without `--write-config`, or when decnetd may not write the file (the
overview says why), changes go in an overlay in the state directory
instead. If the overlay already has changes when `--write-config` starts
working, they are moved into the main file once. The state directory is
`/var/lib/decnet` unless `--state` says otherwise:

| File | Holds |
|---|---|
| `web.conf` | the overlay: `node`, `circuit`, `remove node ADDR` and `remove circuit NAME` lines, read after the main file and winning over it |
| `fal-web.users` | file-share users added on the web. `dnfal` reads it after the share's own users file, which wins on a name both have |
| `web-users` | web accounts: name, role (`system`, `zone`, `user`), password hash and allocation (mode 600) |
| `web-invites` | invites not yet used: the code's first characters and SHA-256, role, allocation, expiry, who made it and the name suggested (mode 600) |
| `dhcp-tokens` | DECDHCP tokens: whose each is (a name), its pool, what it has given out and to which system (hardware address), and the token itself, with a hash it is checked against (mode 600: it holds the tokens) |
| `dhcp-address` | on a DECDHCP client, not the server: the address it was given, and its name |
| `mop-autoconfig` | MOP AUTOCONFIG's settings (on or off, range, lease length) and its leases: MAC address, address, expiry, when given and renewed (mode 600) |
| `dhcp-hwaddr` | on a DECDHCP client with no hardware address of its own: the one it made up, used from then on |
| `https-cert.pem`, `https-key.pem` | the self-signed certificate made on first start, unless `--cert` and `--key` name your own |

A name set on the web keeps the node's other settings (verification
strings, for instance), wins over the main file and any fetched list,
and moves from any node that had it. Removing a name lets a fetched or
learned one apply again.

**Signing in.** Every page, the monitoring pages as well as the
configuration pages, is served only over HTTPS and only to a signed-in
account; a plain HTTP request is redirected to HTTPS, and a request
without a session to the login page, which goes back to the page asked
for once you are in. Browsers will warn about the self-signed
certificate the first time.

- **The first account.** While there is no account, every page leads to
  a form to make the first system account. It is offered only to a
  browser on the node's home network: the loopback, the networks of the
  node's own interfaces, or the `--setup-from` networks if given.
- **Roles.** Accounts follow the way DECnet addresses are handed out:

  | Role | Allocation | May change |
  |---|---|---|
  | System | everything | everything: circuits, shares, DECDHCP, restart, every node's name, every account |
  | Zone admin | one or more areas, as `1,2` | the names of nodes in those areas, and the users in them: inviting them, giving them ranges inside the zone admin's areas, setting their passwords, removing them |
  | User | one or more ranges in an area, as `1.100-1.200, 1.300-310` | the names of the nodes in those ranges |

  Users' ranges never overlap, so each address is one user's at most;
  zone admins may share an area. A name set by a zone admin or user does
  not move from a node outside their allocation, and this node's own
  name needs a system account. Everyone may see every page, monitoring
  and configuration; the allocation only limits what they may change.
  The last system account cannot be removed or demoted.
- **Accounts.** System accounts and zone admins have an **Accounts** page
  (`/accounts`), in the menu under their name. It is laid out as addresses are: the system accounts,
  then a card for each area with its zone admins and its users in
  address order. Each row's **Manage** opens its changes: role and
  allocation, a new password, and removing it. A zone admin sees only
  its own areas. An account name is up to 16 letters, digits, `$` or
  `_`, and a password 8 or more characters.
- **Creating an account yourself.** **New account** on the Accounts page
  (system accounts) makes a system account, zone admin or user at once,
  with the name and password you type. **Or create the user now**, at the
  foot of each area, does the same for a user there, and zone admins have
  it for their areas. Pass the name and password on; the person can change
  the password.
- **Invites.** An invite leaves the name and password to the person, so you
  never know the password. You settle the role and the
  allocation, and may suggest an account name; you get a link
  (`https://HOST/invite?c=CODE`), shown once, to send to the person.
  Opening it, signed in or not, shows what the account will be and who
  invited them; they choose the name (yours is filled in) and a
  password, and are signed in with that role and allocation, their
  Multinet token and circuit line on the page. **New invite** at the top
  of the Accounts page (system accounts) makes an invite for any role;
  **Invite a user in area N** at the foot of each area (system accounts,
  and that area's zone admins) makes one for a user, the area filled in.
  A zone admin may invite only users, in its own areas.
  - An invite works once, until it expires: **Expires after** on the form
    chooses 1 hour, 1 day, 3 days, 7 days (the default) or 30 days, and
    the note under the link says when. **Invites** on the Accounts page
    lists those waiting, by the code's first four characters, with when
    each expires and **Cancel**.
  - A user invite's ranges are held for it: no account or other invite
    may be given them until it is used, cancelled or expired.
  - The link is made from the address the page was reached at, so behind
    a Cloudflare tunnel it carries the public name.
  - Invites are kept in `web-invites`, beside `web-users`, by the code's
    first characters and SHA-256, so they last over a restart. Wrong
    codes are held back as failed logins are.
- **Removing and passwords.** Removing an
  account, or setting a new password for someone else, ends their
  sessions at once. Everyone can change their own password: **Your
  password**, in the menu under their name.
- **Tokens.** Every account has a token, for a node of its to connect by
  Multinet over TLS (see Circuits). It is shown once, when the account
  is made, when **Incoming connection** on the Connections page makes a line,
  or with **New token** under **Manage**. Afterwards only its first four characters are shown;
  `web-users` keeps only those and its SHA-256. A new token stops the old
  one at once, though a circuit already up stays up. Accounts from before the three roles carry on:
  `admin` reads as a system account, `viewer` as a user with no range.
- **Sessions.** The header of every page shows who is signed in, with a
  **Sign out** button. A session ends on **Sign out**, after two hours
  unused,
  or after twelve hours. Its cookie is `HttpOnly`, `Secure` and
  `SameSite=Strict`.
- **Forms.** Every form carries a per-session token, and a post from
  another site is refused, so a page elsewhere cannot make a signed-in
  browser change the node.
- **Failed logins.** After five failures for one account from one
  address within ten minutes, that account may not be tried from that
  address for five minutes. An address is never locked out as a whole:
  many people may share one (CGNAT, an office), and someone guessing at
  one account there does not stop the others signing in. Every login,
  failure and change is logged.
- **Behind a Cloudflare tunnel.** cloudflared connects to the pages from
  the node itself, so every visitor would look like the loopback:
  anyone could pass the home network test, and the log would not say who
  was there. So a request from the loopback that carries a
  `CF-Connecting-IP` header is taken to be from that address, for the
  failed-login limit, the first-account test and the log. From any other
  address the header is ignored. Point the tunnel's public hostname at
  the plain HTTP port, `http://localhost:<http port>`: Cloudflare does
  the HTTPS, so what comes from cloudflared is served there, sign-in and
  all, and node connections by `--websocket` come the same way (see
  Circuits). A visitor who reached Cloudflare by plain `http://` is sent
  to `https://` first. Anyone else on the plain port is still sent to
  the HTTPS port, so passwords never cross your own network in the clear.
  `https://localhost:<https port>` with **No TLS Verify** works too.

![File-share users](doc/images/web-config-shares.png)

## Objects

Other nodes reach a node's services as objects: a number, a name or both.
cppdecnet has these built in, and runs your own programs as more.

| Object | What it does | How to use it |
|---|---|---|
| 0, `TIMESTAMP` | tells the time | `NODE::"0=TIMESTAMP"`; see below |
| 0, `ADDRESS` | gives a neighbour its DECnet address from AUTOCONFIG's range (`MOPAUTO=yes`) | `NODE::"0=ADDRESS"`; see [MOP AUTOCONFIG](#mop-autoconfig-addresses-by-mop-load) |
| 17, `FAL` | file access, with `dnfal` (configured) | `DIRECTORY NODE::`, `COPY`, `TYPE`; see [File access](#file-access) |
| 19, `NML` | network management, read only | `NCP> TELL NODE SHOW KNOWN CIRCUITS`; see [NCP](#ncp) |
| 23 | RSX remote terminal (configured with `chost`) | `>RMT NODE` on RSX; see [SET HOST](#set-host-chost) |
| 25, `MIRROR` | loopback: sends back what it gets | `NCP> LOOP NODE NODE` |
| 26, `EVENTLOGGER` | takes event records other nodes send | a remote logging sink pointed at this node |
| 42 | CTERM (configured with `chost`) | `$ SET HOST NODE` on VMS; see [SET HOST](#set-host-chost) |
| 0, `DECDHCP` | hands out node addresses (built with `DECDHCP=yes`, and a `dhcp --pool` line) | a new cppdecnet node asks it; see [DECDHCP](#decdhcp-handing-out-addresses) |
| any name | your own program, from an `object` line | `TYPE NODE::"TASK=NAME"`; see below |

A configured object with the same number or name replaces a built-in one.

### Asking for the time

`TIMESTAMP` has a name but no number, so it is asked for as
`NODE::"0=TIMESTAMP"`. Each request is two characters, and each one gets
one answer:

| Request | Answer |
|---|---|
| `LA` | local time as VMS text, such as `28-NOV-2026:12:04:31.27` |
| `UA` | UTC as text |
| `LB` | local time as a VMS binary time: 8 bytes, little endian, in 100 ns units since 17-NOV-1858 |
| `UB` | UTC as a binary time |

The first letter picks the clock: `U` for UTC, anything else for local
time. The second picks the form: `B` for binary, anything else for text.
A request shorter than two characters gets local time as text.

From VMS DCL:

```
$ OPEN/READ/WRITE T CPPNOD::"0=TIMESTAMP"
$ WRITE T "LA"
$ READ T NOW
$ CLOSE T
$ SHOW SYMBOL NOW
  NOW = "28-NOV-2026:12:04:31.27"
```

From RSX, `TSTIME` in [RSX/](RSX/README.md) asks for `UB` and prints the
time the way `TIM` does. `TSTIME CPPNOD/SET` sets the RSX clock from it:

```
>TSTIME CPPNOD
12:04:31 28-NOV-2026
```

From Linux, through the [API](#api):

```python
conn, reply = api.connect (dest = "CPPNOD", remuser = "TIMESTAMP")
conn.data (b"UA")
print (bytes (conn.recv ()))        # b"28-NOV-2026:12:04:31.27"
conn.disconnect ()
```

### Your own programs

An `object` line runs a program for each connection, speaking PyDECnet's
object protocol on its standard input and output, so PyDECnet
applications run unchanged:

```
object --name HELLO --file /usr/local/bin/hello --argument world
object --number 17 --name FAL --file /usr/local/bin/dnfal --argument /srv/decnet
```

A program that only writes and then closes can be read with `TYPE`:

```
$ TYPE CPPNOD::"TASK=HELLO"
```

A program can also hold a conversation, reading what the caller sends
and answering, as `TIMESTAMP` does; see the object protocol in PyDECnet's
documentation. A program that writes sixel graphics can even play video
on a VT340 or a sixel terminal emulator, through `TYPE`.

### MOP AUTOCONFIG: addresses by MOP load

MOP AUTOCONFIG hands out Phase IV addresses to stations on an Ethernet,
using MOP load (protocol 60-01) with decnetd as the load server. It is
left out of the build unless asked for: `make MOPAUTO=yes` (CMake:
`-DCPPDECNET_MOPAUTO=ON`). Switching it rebuilds everything. decnetd is
the server, and can also be a station itself (`routing mop`, below).

DEC's own message for giving a machine its name and address, MOP's
Parameter Load, is described in
[doc/mop-parameter-load.md](doc/mop-parameter-load.md). decnetd sends it to
a station that asks for a system image, and takes it as a station itself.

**Which way to use.** It depends on what the new system is, and on who
is to choose its address:

| New system | How it asks | Who chooses the address | Set up for each system |
|---|---|---|---|
| cppdecnet, with `routing mop` | MOP, from decnetd | decnetd, from its range | nothing |
| PDP-11 or other station that asks for `CONFIG_xxxx` | MOP, from decnetd | decnetd, from its range | nothing |
| VMS, started from its own disk | DECnet, from decnetd: [`GETADDR.COM`](VMS/GETADDR.COM), below | decnetd, from its range | a spare address to begin with, and one line in its startup |
| cppdecnet, with `routing mop` | MOP, from a VMS load server | you, in NCP on VMS | its hardware address, name and address |

VMS is in a row of its own because VMS started from its own disk never
asks for its address by MOP: it reads the one in its permanent database.
Only a machine booted over the network asks.

**How a station asks.** It asks for the program `CONFIG_xxxx`, the
`xxxx` being its present address as four hex digits of the 16-bit
address (area times 1024 plus node). `CONFIG_74A0` is 29.160, and
`CONFIG_FFFF` means it has none.

1. It multicasts a Request Program to the load assistance address
   AB-00-00-01-00-00. decnetd volunteers if it has an address to give.
   It never answers requests for other programs, so real load servers on
   the LAN carry on as before.
2. It sends the Request Program again, straight to decnetd. The answer
   depends on the program type it asks for:
   - **2, a system:** DEC's own sequence. The file comes in a Memory Load,
     load number 0, then a Parameter Load, number 1, with the station's
     name and address, decnetd's, and the time. decnetd repeats each until
     it is answered.
   - **anything else:** one Memory Load with Transfer Address, load number
     0, holding the file.
3. It acknowledges each with a Request Memory Load for the next load
   number. The same number, or an error, gets the same piece again.

**The file.** ASCII lines ending in CR LF:

```
ADDRESS 29.160
CHANGED 29.170                 (only if it asked for another address)
NAME FOO                       (only if the node has a name here)
EXPIRES 2026-12-18T21:00:00Z   (or NEVER)
SERVER 29.150 CPPNOD
```

**Which address.**

- **Renew:** `CONFIG_xxxx` with the station's own address renews its
  lease. The MAC address and the Phase IV address must match: the request
  has to come from that address's DECnet MAC (AA-00-04-00-…, the one a
  station running with the address uses). From any other MAC the address
  it named does not count, so nobody can renew an address they are not
  using; it is answered as if it had asked with `CONFIG_FFFF`.
- **Changed:** whenever the station is given an address other than the
  one it asked for (the MAC did not match, the address is taken or
  outside the range), the file has a `CHANGED` line with the address it
  asked for. `ADDRESS` is the new one, leased like any other.
- **Reclaim:** a station renewing an address in the range that has no
  lease (if the lease file was lost) is given it back.
- **Refresh:** `CONFIG_FFFF` from a station that has a lease returns that
  lease, renewed.
- **New:** anything else, including a renewal of an address outside the
  range, gets the lowest free address in the range.
  Addresses never given out are used first; lapsed leases come last, so
  a station returning late usually gets its old address back.
- **Never given out:** this node's own address, an address with an
  adjacency up, and an address the operator named (in the configuration
  file or on the Nodes page). Names from a fetched list, or learned from
  the network, do not count, since a full HECnet list names nearly every
  address.

**Leases** last a set time (any number of minutes, hours or days) or
never expire. They are kept, with the settings, in `mop-autoconfig` in
the state directory, so they last over a restart.

**The MOP tab** on the web configuration pages (all can look; system
accounts change it):

- turns AUTOCONFIG on and off;
- sets the range (`29.160-29.199`, or `29.160-199`) and the lease
  length;
- lists the leases, with **Release**, and how each station was last sent
  its address: the file, a DEC Parameter Load, or over DECnet;
- on a node with `routing mop`, shows its own address: who gave it, how,
  when it was last answered and when it expires. While it has none, it
  shows the hardware address it asks from and the NCP commands that
  enter it in a DEC load server such as VMS.

Changes apply at once. A lease outside a narrowed range lasts until it
expires but is not renewed; that station is given a new address. MOP must
be on for the Ethernet circuit (`--mop`), and the tab warns if no circuit
has it.

**This node as a station.** A node's address is normally set in the
configuration (`routing 29.160 ...`). Given as `mop` instead, it comes
from a MOP AUTOCONFIG server on the LAN:

```
routing mop --type endnode
circuit eth-0 Ethernet vxlan:hub.example.org:4789 --mop
```

At least one Ethernet circuit needs `--mop`; the request goes out on
every one that has it. Any Ethernet does, VXLAN client or not.

1. With no address yet, the node starts on a temporary one in area 63
   and asks for `CONFIG_FFFF`. If nothing answers it also asks as a DEC
   system does when it boots, in turn with the first (see below). It keeps
   what it is given as `mop-address` in the state directory and restarts
   on that address.
2. From then on it starts on the stored address, and renews it at once
   and each hour after, asking for `CONFIG_xxxx` from that address's
   DECnet MAC, as a renewal must. If the server cannot be reached it
   carries on with the address it has.
3. Given another address (`CHANGED`), it stores that and restarts on it.

The node's name is the file's `NAME`, the one the configuration gives
its address, or else one made from the address: `N74A0` for 29.160.
Delete `mop-address` to ask for a new address.

**From a DEC load server.** A DEC load server can give the node its name
and address too, by Parameter Load. There is no range: its operator enters
each station by hardware address. The log gives the one this node asks
from. A circuit with none of its own (a VXLAN client, TAP, or
`--random-address`) uses one made up once and kept in `mop-hwaddr` in the
state directory. The server also needs some file to load, whose contents
are ignored. An address given this way never expires; an unanswered
renewal is tried less and less often, down to every ten minutes.

**Setting up VMS to give the address.** Tested with OpenVMS VAX 6.2 and
DECnet Phase IV. VMS and the node must be on the same LAN; MOP is not
routed.

1. Start the node with `routing mop`, and note the hardware address it
   asks from. The web MOP tab shows it, and so does the log:

   ```
   MOP AUTOCONFIG: no address yet; asking for one on ETH-0, from hardware address d6-f8-19-d6-15-94
   ```

2. On VMS, log in as SYSTEM and find the Ethernet circuit's name. It is
   `SVA-0` here; other models have `ESA-0`, `ISA-0` and so on.

   ```
   $ MCR NCP
   NCP> SHOW KNOWN CIRCUITS
   ```

3. Choose the address and name VMS is to give the node, and enter them
   with the hardware address from step 1. The node does not need to know
   its address; VMS does, because it has no pool to take one from. It
   looks the hardware address up and sends back the address and name
   entered for it, so each node is entered by hand. Use a free address,
   and a name of up to six characters:

   ```
   NCP> SET NODE 29.210 NAME VMSTST
   NCP> SET NODE VMSTST HARDWARE ADDRESS D6-F8-19-D6-15-94
   NCP> SET NODE VMSTST SERVICE CIRCUIT SVA-0
   NCP> SET NODE VMSTST LOAD FILE MOM$SYSTEM:READ_ADDR.SYS
   ```

   `READ_ADDR.SYS` comes with VMS. VMS will not answer without a load
   file, but the node throws it away.

4. Enable service on the circuit. This can be changed only while the
   circuit is off ("Component in wrong state" otherwise), which **cuts
   VMS's DECnet links on it**. Do it from the console or a terminal line,
   not over `SET HOST`:

   ```
   NCP> SET CIRCUIT SVA-0 STATE OFF
   NCP> SET CIRCUIT SVA-0 SERVICE ENABLED
   NCP> SET CIRCUIT SVA-0 STATE ON
   ```

The node asks every five seconds, changing between the two ways of
asking, so it should have its address within half a minute. It logs
`this node is 29.210 (VMSTST)` and restarts on it.

`SET` changes only the running system. To keep the settings over a reboot
of VMS, give the same commands with `DEFINE` in place of `SET` as well,
leaving out the two `STATE` ones. To undo them:

```
NCP> CLEAR NODE VMSTST ALL
NCP> PURGE NODE VMSTST ALL              (if it was DEFINEd)
```

Do not run a cppdecnet AUTOCONFIG server on the same LAN for such a node.
It needs no entry for the node, so it is likely to answer first, and at
a renewal it replaces an address outside its own range.

If nothing happens, check that `SHOW CIRCUIT SVA-0 CHARACTERISTICS` says
`Service = enabled`, and that `SHOW NODE VMSTST CHARACTERISTICS` has the
hardware address the node asks from now. Deleting `mop-hwaddr` changes
it.

**Giving a VMS system its address.** VMS has to start DECnet to ask, so it
starts on a spare address, asks decnetd over DECnet for its real one, and
starts DECnet again on that. It takes only DCL and NCP: nothing is
installed on VMS but a command procedure,
[`VMS/GETADDR.COM`](VMS/GETADDR.COM). This is for DECnet Phase IV, and not
for a VAXcluster member, whose address is tied to `SCSSYSTEMID`.

On decnetd's side AUTOCONFIG must be on with a range, and VMS must be a
direct neighbour, as on the same LAN. On the new VMS system, from SYSTEM:

1. Copy `GETADDR.COM` to `SYS$MANAGER:`.
2. Give it a spare address: in decnetd's area, **outside** the AUTOCONFIG
   range, and used by nothing else. If DECnet has never been set up, run
   `@SYS$MANAGER:NETCONFIG` and answer with that address. Otherwise:

   ```
   $ MCR NCP DEFINE EXECUTOR ADDRESS 29.1000
   $ MCR NCP DEFINE NODE 29.1000 NAME NEWVAX
   ```

   The name is the one it keeps, unless decnetd's configuration has a name
   for the address it is given. An address in another area will not do:
   decnetd, as the area's router, does not take it as a neighbour.
3. In `SYS$MANAGER:SYSTARTUP_VMS.COM`, add a line after the one that runs
   `STARTNET`, with decnetd's address:

   ```
   $ @SYS$MANAGER:GETADDR 29.150
   ```

4. Reboot.

DECnet starts on the spare address, and some 20 seconds later starts again
on the real one. Tested with OpenVMS VAX 6.2. At startup VMS may say that
DECdtm was not started because the address is not equal to `SCSSYSTEMID`;
that matters only if you use DECdtm.

It logs what happened in `SYS$MANAGER:GETADDR.LOG`. The lease goes by the
hardware address, so each later boot renews it and gets the same address,
and DECnet is not restarted. If decnetd does not answer within about a
minute, VMS stays on the address it has.

Set up one new system at a time: two cannot be on the same spare address.
The address is renewed only at boot. decnetd does not give an address
away while the system using it is up, even if its lease has lapsed.

The procedure asks object `ADDRESS`, which other systems can use the same
way. There is one request, `REQUEST` and the Ethernet hardware address,
and one answer:

```
$ OPEN/READ/WRITE A 29846::"0=ADDRESS"          (29.150 as one number)
$ WRITE A "REQUEST 08-00-2B-46-00-63"
$ READ A ANSWER                                  (OK 29.161, OK 29.161 NAME or ERR and why)
$ CLOSE A
```

It answers only direct neighbours, and is built in with `MOPAUTO=yes`.

### DECDHCP: handing out addresses

DECDHCP is left out of the build unless asked for: build with `make
DECDHCP=yes` (CMake: `-DCPPDECNET_DECDHCP=ON`), on the server and on
each node that asks. Without it a `dhcp` line or `routing dhcp` is a
configuration error, the DECDHCP page and object are not there, and the
bootstrap area lets nobody in. Switching it rebuilds everything, so a
plain `make` afterwards keeps what was asked for only if `DECDHCP=yes`
is given again. `tools/install-decnetd.sh --dhcp` builds it in itself.

Every DECnet Phase IV node must know its own address before it starts:
its first message on a link says who it is, and on Ethernet its hardware
address is made from it. So there is nothing in the architecture for a
node to ask for one. DECDHCP adds that for cppdecnet nodes, using a
temporary address in an area nobody uses.

**The server** hands out addresses from a range you own, given by
`dhcp --pool`. It needs the web configuration (an HTTPS port), where the
tokens are made, and a Multinet server line for new nodes to dial:

```
dhcp --pool 29.150-29.159 [--bootstrap-area 63]
circuit mul Multinet :7200:server --cost 3
http --http-port 8102 --https-port 8443 --write-config
```

An address counts as free if no node has its name, it is not reachable,
and no token has given it out.

**Tokens.** On the **DECDHCP** page of the Settings tab, an admin makes a
token for each person setting up nodes, such as `4-9F3A6C21B0D4E8F2`.

- **A name.** The admin types the name of the person the token and its
  pool belong to: Fred, Paul, John. It is only a label, shown on the
  page and in the log, and plays no part in checking a token.
- **Its own pool.** Each token has a block of addresses inside the
  range, chosen when it is made: say 29.152 to 29.154 for Alice and
  29.155 to 29.156 for Bob. Pools of different tokens may not overlap.
- **One address per system.** A token gives one address to each system
  that asks from its pool, so one person can set up several. Asking again
  from the same system gets the same address; see below.
- **Seen again.** Select a pool on the DECDHCP page to see its token,
  and the line to run on a new cppdecnet, VMS or RSX system, filled in.
  Each is a script that does the whole job (see below). Only admins see
  the token. Nothing more is needed on the server: a token works as soon
  as it is made.
- **Managing them.** The DECDHCP page shows it all at a glance:
  - figures: the addresses in the range, people with pools, addresses
    given out, free in pools, spare (in no pool yet), and nodes asking now;
  - a map of the range, one cell per address, in the colour of the pool it
    belongs to. It shows what was given out and to which node, what is
    free, what is in use but not from DECDHCP (this node, PNW...), what is
    spare, and a dot for each node that is up;
  - the pools: each person's name, token, pool, a bar of how much is used,
    and the date it was made, with Revoke. Select one to see its token
    and setup steps;
  - the allocations: each address given out, its node, whose pool, the
    system's hardware address, and whether it is up now and on which
    circuit;
  - the nodes asking now: those on a bootstrap address, in quarantine.

  Making a token suggests the first run of spare addresses as its pool.
  Revoking a token stops it giving out more; the addresses it gave keep
  their names until you remove them.

![The DECDHCP page](doc/images/web-config-dhcp.png)

**The new node** is told the server, its name and the token, instead of
an address:

```
routing dhcp --type endnode
node 29.150 CPPNOD
dhcp --server 29.150 --name NEWBIE --token 4-9F3A6C21B0D4E8F2 [--hwaddr 08-00-2B-12-34-56]
circuit mul-0 Multinet 192.168.10.151:7200:connect
```

The first time it starts, it has no address. What happens then:

1. It takes a temporary address in the bootstrap area at random, such
   as `63.632`, and dials the Multinet server.
2. It connects to `DECDHCP` and sends `REQUEST NEWBIE <token>
   <hardware address>`.
3. The server picks the first free address in that token's pool, names
   it, saves that like any web change, and answers `OK 29.152 NEWBIE`
   (or `ERR` and why).
4. The new node stores the address in `<state>/dhcp-address`, restarts
   on it, and is an ordinary node from then on.

If it has no link within 30 seconds, perhaps because another new node
picked the same temporary address, it starts again on another.

**One address per system.** Every request must give the system's
hardware address, the Ethernet controller's own, which is unique to each
DEC (and every other) Ethernet board. The server keeps it with the
address it gives:

- the same system asking again, under any name, gets the same address;
- a system that already has an address cannot get another with a
  different token;
- a name given to one system is refused to any other;
- a system that already had a name and an address in the token's pool
  before DECDHCP, VAXXY at 29.157 say, gets that address back when it asks
  under that name (the reclaim rule). That holds while no token has given
  the address out, and while the address is not up (it answers "still up,
  try again" until the old adjacency has gone). This lets an existing
  system move onto DECDHCP without changing address.

A cppdecnet node sends the first of these it has:

1. its Ethernet circuit's hardware address;
2. `--hwaddr` on its `dhcp` line;
3. one it made up before and kept in `<state>/dhcp-hwaddr`;
4. the host's own network card (on Linux);
5. failing all of those, one made up now, at random.

A made-up address is unicast and locally administered (`02-...`), so it
is no real board's. It is kept in `<state>/dhcp-hwaddr` and used at
every start from then on, so the server knows the system again. An
address made up by `--random-address` on a circuit is never used, since
it changes every start.

The DECDHCP page shows each system's hardware address beside the address
it was given. One caution: SIMH machines take their hardware address
from the emulator's settings, so two copies of the same setup can share
one. Give each its own (`set xq mac=...`).

**Kept in quarantine.** While a node is on a temporary address:

- the server lets it in only as an endnode in the bootstrap area, on an
  Ethernet circuit or a circuit a Multinet server made;
- it may connect only to `DECDHCP` and `FAL`, and anything else
  (`MIRROR`, `NML`, ...) is refused. FAL is there so a new system can
  copy the helpers (`DECDHCP.COM`, `DHCPRQ.MAC`) from this node's file
  share before it has an address. FAL's own accounts still decide what
  it may see: with no account it gets the read-only guest share;
- nothing is routed to it or from it except between it and this node;
- it is in no routing table, so neither its address nor area 63 is ever
  advertised to the area router or anywhere downstream;
- `DECDHCP` itself refuses any request from outside the bootstrap area.

Pick a bootstrap area your network does not use: 63 by default,
`--bootstrap-area` for another.

**Setting up a new system: one command.** Select the pool on the
DECDHCP page. Under its token it gives, filled in with this node, the
token and the next free address, the line to run on each kind of
system. Each is a script that does the whole job, rebooting as it needs
to. Nothing else is typed.

| System | What to run | What it does |
|---|---|---|
| cppdecnet (Linux) | `tools/install-decnetd.sh --dhcp TOKEN --server 29.150 CPPNOD --via HOST:PORT` | installs decnetd as a DECDHCP client (`routing dhcp`), starts it; it asks, and restarts on its address |
| OpenVMS | `$ COPY 29846::"DECDHCP.COM" SYS$MANAGER:` then `$ @SYS$MANAGER:DECDHCP 29.150 TOKEN` | [`VMS/DECDHCP.COM`](VMS/DECDHCP.COM): to 63.x, reboot, ask, define the address, reboot |
| RSX-11M-PLUS | `>NCP SET NODE 29.150 NAME CPPNOD`, `>NFT LB:[1,2]DECDHCP.CMD/AS=CPPNOD::DECDHCP.CMD`, then `>@LB:[1,2]DECDHCP 29.150 CPPNOD TOKEN` | [`RSX/DECDHCP.CMD`](RSX/DECDHCP.CMD): the same, with CFE and `BOO` |

The node's name is the machine's host name (cppdecnet) or its DECnet
name now (VMS, RSX); give another after the token. VMS and RSX reach the
server over Ethernet, and copy the script from its file share, so they
must already be on DECnet, on any address. (`29846::` is 29.150 as a
number, so VMS needs no name for it.) Otherwise copy the script from
cppdecnet's VMS or RSX folder some other way.

What the VMS and RSX scripts do:

1. Find the system's hardware address with NCP, and remember its present
   address. RSX also fetches `DHCPRQ.TSK` from the server into `LB:[1,2]`.
2. Give the system a temporary address in area 63, picked from the
   clock, and reboot: DECDHCP answers only a system on such an address.
   VMS uses `NCP DEFINE EXECUTOR`. RSX uses CFE on `LB:[5,54]CETAB.MAC`,
   since NCP will not change a running RSX system's address; a copy of
   the original is kept as `CETAB.SAV`.
3. At the next boot they carry on, from a line they add once to the
   site startup: `SYS$MANAGER:SYSTARTUP_VMS.COM` on VMS (before its last
   `EXIT`, after DECnet has started), `LB:[1,2]USERPROG.CMD` on RSX. They
   ask the server, trying for up to five minutes while the adjacency
   comes up.
4. Given an address, they make it the system's, with its name, and
   reboot onto it. Refused, or with no answer, they put the old address
   back and reboot onto that.

Each logs what it did, in `SYS$MANAGER:DECDHCP.LOG` or
`LB:[1,2]DECDHCP.LOG`, and on the console. The RSX script keeps the
token off the console.

Both have been run all the way through against CPPNOD, under SIMH:

- **VAXXY** (OpenVMS VAX 6.2), on 29.157, ran `@SYS$MANAGER:DECDHCP
  29.150 <token>`. It went to 63.128, rebooted, asked as VAXXY with its
  hardware address 08-00-2B-46-00-62, got `OK 29.157 VAXXY` (its old
  address, by the reclaim rule above), and rebooted onto 29.157.
- **RAXDA** (RSX-11M-PLUS 4.6), on 29.158, ran `@LB:[1,2]DECDHCP 29.150
  CPPNOD <token>`, with no `DHCPRQ.TSK` yet. It fetched the task, went to
  63.801 with CFE, rebooted with `BOO`, asked, got `OK 29.158 RAXDA`, and
  rebooted onto 29.158.

The tools underneath can be used by hand too:

| File | For | What |
|---|---|---|
| `DECDHCP.TXT` | both | how to copy and use them |
| `DECDHCP.COM` | VMS | the whole job, as above |
| `DECDHCP.CMD` | RSX | the whole job, as above |
| `DHCPRQ.TSK`, `DHCPRQ.MAC` | RSX | asks once and prints the answer (`DHCPRQ node name token [hwaddr]`), finding the hardware address with NCP; also writes it to `SY:DHCPRQ.ANS` |
| `DHCPRQ.EXE`, `DHCPRQ.MAR` | VMS | asks once and prints the answer, with the hardware address given |

A request is one line, so it can also be made from DCL by hand, the
same way as asking `TIMESTAMP` for the time:

```
$ OPEN/READ/WRITE D CPPNOD::"0=DECDHCP"
$ WRITE D "REQUEST NEWBIE 4-9F3A6C21B0D4E8F2 08-00-2B-12-34-56"
$ READ D ANSWER
$ CLOSE D
$ SHOW SYMBOL ANSWER
  ANSWER = "OK 29.152 NEWBIE"
```

To fetch files from a cppdecnet node's file share: RSX NFT needs `/AS`
for a text file and `/CO` for a task (INS takes only a contiguous file);
VMS `COPY` needs the remote name in quotes, since dnfal sends names back
in Unix form (`/DECDHCP.COM`), which VMS cannot parse. A bootstrap node
on 63.x may use FAL, so a system can fetch them from there too.

#### Worked example: a new VMS system

Alice is setting up a new OpenVMS VAX system, NEWBIE, on the same
Ethernet as CPPNOD (29.150). The answers and log lines are as VAXXY and
CPPNOD gave them in testing; only the name, addresses, token and
hardware address are made up.

**1. On CPPNOD: a token for Alice.** Log in as an admin, go to
**Settings**, then **DECDHCP**, and make a token with name `Alice`, first
address `29.152` and last address `29.154`. The page opens Alice's pool:
her token, and the line for each kind of system, filled in. The log
records it, without the secret:

```
CPPNOD: INFO: DECDHCP: token 4 made for Alice, pool 29.152 to 29.154
```

**2. On NEWBIE, as SYSTEM: the two lines from the page.**

```
$ COPY 29846::"DECDHCP.COM" SYS$MANAGER:
$ @SYS$MANAGER:DECDHCP 29.150 4-9F3A6C21B0D4E8F2
This system is 08-00-2B-12-34-56, to be named NEWBIE.
Its address now is 1.20.
Added a line to SYS$SYSROOT:[SYSMGR]SYSTARTUP_VMS.COM to carry on after the reboot.
DECDHCP: NEWBIE (08-00-2B-12-34-56) going to 63.128 to ask 29.150 for an address
Rebooting on 63.128.  It asks 29.150 at the next boot, then
reboots again onto the address it is given.
```

That is all. NEWBIE reboots on 63.128, and CPPNOD lets it in,
quarantined:

```
CPPNOD: INFO: ETH-0: 63.128 is asking for an address (DECDHCP)
CPPNOD: INFO: ETH-0 adjacency up: 63.128 (Endnode)
```

At startup, NEWBIE asks, and the console shows:

```
DECDHCP: 29.150 answered: OK 29.152 NEWBIE
DECDHCP: now 29.152 (NEWBIE); rebooting onto it
```

CPPNOD gave it the first free address in Alice's pool:

```
CPPNOD: INFO: web configuration: node 29.152 is now NEWBIE
CPPNOD: INFO: DECDHCP: 29.152 is now NEWBIE (token 4, for Alice), asked from 63.128, hardware 08-00-2B-12-34-56
```

**3. Done.** NEWBIE reboots onto 29.152, an ordinary node:

```
DECnet event 4.10, circuit up
From node 29.152 (NEWBIE),  1-JAN-1977 00:00:53.64
```

```
CPPNOD: INFO: ETH-0 adjacency down: 63.128
CPPNOD: INFO: ETH-0 adjacency up: 29.152 (Endnode)
```

The DECDHCP page now lists NEWBIE in Alice's pool, with its hardware
address, up on ETH-0. `<state>/dhcp-tokens` holds the same, and the
token (it is mode 600):

```
# id	name	created	hash	pool	given	token
4	Alice	2026-11-28	$6$...	29.152-29.154	29.152=NEWBIE=08-00-2B-12-34-56	4-9F3A6C21B0D4E8F2
```

Run again, from any address, NEWBIE gets 29.152 again:

```
CPPNOD: INFO: DECDHCP: 08-00-2B-12-34-56 asked again, as NEWBIE: still 29.152 NEWBIE
```

An RSX system does the same with its three lines from the page; a new
cppdecnet node with its one. On first start the cppdecnet node logs:

```
INFO: DECDHCP: no address yet; asking 29.150 from 63.632
INFO: DECDHCP: this node is 29.154 (PIBOX); restarting on it
```

and from then on starts on 29.154, kept in `<state>/dhcp-address`.

#### When it says no

A refusal is one line, `ERR` and why, except from a system that is not
on a bootstrap address: it gets no link at all. These are the ones you
will meet:

| Answer | Why | What to do |
|---|---|---|
| no answer: the link is refused. `%SYSTEM-F-NOSUCHOBJ` from `DHCPRQ` on VMS (`DECDHCP.COM` says "Cannot reach CPPNOD"), or `STEP 000002 FAILED, STATUS 177666` on RSX | the system asked from its real address, and DECDHCP takes links only from area 63 | move to a 63.x address and reboot first |
| `ERR that token is not valid` | a mistyped or revoked token, or the `4-` prefix left off | copy the whole token, `<id>-<secret>`. The case does not matter |
| `ERR send REQUEST <name> <token> <hardware address>` | a part is missing | give all three |
| `ERR XYZ is not a hardware address` | the last part is not six hex bytes | copy it from `NCP SHOW KNOWN LINES CHARACTERISTICS`, or leave it off and let `DECDHCP.COM` or RSX `DHCPRQ` find it |
| `ERR this system (08-00-2B-...) already has 29.155, from token 5` | the system already has an address from another token | use that token, or revoke the other one |
| `ERR NEWBIE is another system's (08-00-2B-...)` | this token gave the name to a different machine | pick another name |
| `ERR the name NEWBIE is 29.140's` | the name belongs to a node outside the token's pool | pick another name |
| `ERR VAXXY (29.157) is still up; try again when it has gone` | a system reclaiming its old address while the old adjacency is still up | wait a minute or two for it to time out, then ask again |
| `ERR no address is free in this token's pool` | the pool is used up | ask for a token with a bigger pool |

## API

```
api /run/decnet/api.sock --mode 660
```

Programs talk to the node over a Unix socket, one JSON object per line,
in PyDECnet's format, so PyDECnet's `decnet/connectors.py` and
`async_connectors.py` work unchanged. The socket defaults to `$DECNETAPI`
or `/tmp/decnetapi.sock`, mode 666 (on Windows, `decnetapi.sock` in
`%TEMP%`). A socket file left by a node that died is replaced; one that
still answers stops the second node's API from starting.

```
api --on-demand --idle 7200
```

`--on-demand` is an extension, for a desktop node that's on the network
only while it's being used. The node starts with its routing circuits
down, so it connects to nothing, and brings them up when the first API
client connects. Once the last client has gone, it takes them down again
after `--idle` seconds (two hours if not given), unless another client
connects first. The first request after a quiet spell takes a second or
two longer, while the circuit comes up.

`{}` lists the system and its APIs. The `session` API opens and accepts
logical links:

| Request `type` | Fields | Reply, then events |
|---|---|---|
| `connect` | `dest` (name or address), `remuser` (number or name), `localuser`, `data`, `username`, `password`, `account`, `proxy` | `connecting` with a `handle`, then `accept` or `reject` with a `reason` |
| `bind` | `num` and/or `name` | `bind` with a handle; inbound links arrive as `connect` with `listenhandle` |
| `accept`, `reject` | `handle`, `data` | `runstate` once the link is running |
| `data`, `interrupt` | `handle`, `data` | `data`, `interrupt` from the far end |
| `disconnect`, `abort` | `handle`, `data` | `disconnect` with a `reason` from the far end |

Byte strings are latin-1 JSON strings. A `tag` on a request comes back on
its reply. Disconnecting a bind handle withdraws the object. When a client
goes away its links fail with reason 38 ("object failed") and its objects
are withdrawn.

```python
from decnet.connectors import SimpleApiConnector
api = SimpleApiConnector ("/run/decnet/api.sock")
conn, reply = api.connect (dest = "VAXXY", remuser = 25)   # MIRROR
conn.data (b"\x00hello")
print (bytes (conn.recv ()))                               # b"\x01hello"
conn.disconnect ()
```

The `mop` API works on Ethernet circuits with `--mop`. A node that runs
only MOP, with no `routing` line, still has an API, offering only `mop`.
`circuit` names the circuit; it can be left out when there is only one.
A station (`dest`) is an Ethernet address, or a node name or address,
which stands for its DECnet Ethernet address.

| Request `type` | Fields | Reply |
|---|---|---|
| `get` | | `circuits`: each one's `name`, `hwaddr`, `macaddr`, `services` |
| `sysid` | `circuit` | `sysid`: every station heard, with its `srcaddr`, `software`, `device`, `processor`, `services`... and `age` in seconds |
| `sysid` | `dest`, `timeout` | asks that station: `status` `ok` with `sysid`, or `timeout` |
| `counters` | `dest`, `timeout` | `status`, and the station's Ethernet counters |
| `loop` | `dest` (one, a list of up to three, or none for the loopback multicast), `timeout`, `packets`, `fast` | `status`, `dest` (who answered), `delays`: each round trip in seconds, -1 for none |

The replies to requests that ask another station come when it answers,
matched to the request by its `tag`. `timeout` is in seconds, 1 to 60,
default 3. A loop of several packets pauses a second after each answer,
as PyDECnet does, unless `fast` is true.

[PathNoWorks](https://github.com/RichardPar/PathNoWorks) is built on
this API: network management, file access, a FUSE mount, remote login,
mail, MOP, X11 over DECnet and a Qt desktop, all for Linux. Its
`build.sh` clones cppdecnet for you.

The session and mop APIs are implemented; the node, nsp and routing ones
are not. Anyone who can open the socket can make and accept connections
as this node, so set the mode accordingly.

## File access

`dnfal` is a File Access Listener: it lets other nodes list, read and
write files in one directory. decnetd runs it as object 17, one process
per connection, in place of PyDECnet's `fal.py`. It works with VMS
`DIRECTORY`, `TYPE`, `COPY`, `RENAME` and `DELETE`, and with the
PathNoWorks file tools.

### Setting up a file server

This makes the machine a file server for the rest of the network, with a
public directory anyone may read and a private one for you. The examples
assume decnetd runs as the user `richard` and is set up as a service the
way `tools/install-decnetd.sh` does it, with its configuration in
`/etc/decnet/decnetd.conf`.

**1. The directories.** dnfal serves one directory tree, the root, and
reads and writes files as the user decnetd runs as, so that user must own
it:

```sh
sudo mkdir -p /srv/decnet/pub /srv/decnet/richard
sudo chown -R richard: /srv/decnet          # or decnet:, if it runs as decnet
echo "Welcome to PNW" > /srv/decnet/pub/readme.txt
```

**2. The users file.** Who may connect, with what password, to which
directory, and whether they may write. Make a password hash first;
`dnfal --hash` asks for the password and prints the hash:

```sh
$ dnfal --hash
Password:
$y$j9T$D2rJ5...
```

Then write `/etc/decnet/fal.users`:

```
# user    password hash      directory   access
RICHARD   $y$j9T$D2rJ5...    richard     rw
GUEST     -                  pub         ro

# Connections that give no user at all.  Leave this out to refuse them.
*         -                  pub         ro

# Proxy access: users on other nodes, let in without a password.
proxy     VAXXY::RICHARD     richard
proxy     *::SYSTEM          -
```

It holds password hashes, so keep it from other users, while letting
decnetd's user read it:

```sh
sudo chown root:richard /etc/decnet/fal.users
sudo chmod 640 /etc/decnet/fal.users
```

**3. The object.** Add this line to `/etc/decnet/decnetd.conf`, all on
one line, and restart decnetd:

```
object --number 17 --name FAL --file /usr/local/bin/dnfal --argument /srv/decnet --argument users=/etc/decnet/fal.users
```

```sh
sudo systemctl restart decnetd
```

The users file is read again for every connection, so changes to it apply
at once, with no restart. Only the `object` line needs one.

**4. Try it.** From another Linux machine with PathNoWorks, where PNW is
this node:

```sh
$ pnw-dir 'PNW::'                           # no user: the "*" entry, pub
Directory PNW::/

readme.txt                            1  02-OCT-26 10:36:54  [richard]  (,RWD,RWD,R)

Total of 1 file, 1 block.
$ pnw-type 'PNW"GUEST"::readme.txt'
Welcome to PNW
$ pnw-dir 'PNW"RICHARD secret"::'           # RICHARD's own directory
$ pnw-copy notes.txt 'PNW"RICHARD secret"::'
notes.txt -> PNW::/notes.txt (6 bytes, text)
$ pnw-copy notes.txt 'PNW"GUEST"::'
pnw-copy: Open error: privilege violation (OS denies access).
$ pnw-dir 'PNW"RICHARD wrong"::'
pnw-dir: cannot connect to FAL: Access control rejected
```

And from VMS:

```
$ DIRECTORY PNW::                              ! proxy, or the "*" entry
$ TYPE PNW"GUEST"::"readme.txt"
$ DIRECTORY PNW"RICHARD secret"::
$ COPY LOGIN.COM PNW"RICHARD secret"::
$ COPY PNW"RICHARD secret"::"notes.txt" []
```

VMS sends a password typed without quotes in capitals. dnfal tries one
that doesn't match as sent again in lower case, so a lower-case password
works either way; mixed-case ones are best avoided.

### Who gets in

Each connection is matched against the users file like this:

| The connection gives | It gets |
|---|---|
| a user and password that match a line | that line's directory and access |
| a user and a wrong password, or a user not in the file | refused |
| no user at all | the `*` line, or refused if there isn't one |
| a proxy request (no password, the proxy flag set) | the best `proxy` line, or the `*` line if none matches |

- Names match without regard to case.
- The hash is anything crypt(3) accepts: `dnfal --hash`,
  `openssl passwd -6` or `mkpasswd`. `-` means no password.
- A relative directory is under the root given to dnfal; an absolute one
  is used as it is. Nobody gets outside their directory, through `..` or
  a symbolic link.
- `rw` lets that user create, delete and rename files; `ro` is read only.

Proxy lines work as a VMS proxy database does. A proxy request says who
the user is at the far node; the most specific line wins (node and user,
then node, then user, then `*::*`), and `-` refuses:

```
proxy   VMSNOD::RICHARD   richard      # that user, from that node
proxy   VMSNOD::*         guest        # anyone else from that node
proxy   *::SYSTEM         -            # SYSTEM from anywhere: never
```

A node is a name or an address. With no matching line a proxy request
gets the `*` entry, as VMS falls back to its default account. The name a
proxy request gives is never taken as a user in the file. Proxy access
trusts the far node to say truthfully who its user is, as DECnet always
has, so give it out only to nodes you trust. VMS asks for proxy access
whenever no user and password are given, unless its executor's outgoing
proxy is disabled. From PathNoWorks, `pnw-dir --proxy 'PNW::'` asks as
your Linux login name.

**Users added on the web.** With the
[web configuration](#web-configuration), a system account can add users to a share
on the **Files** tab, under **Manage**: a name, a password, a directory
inside the share, and read only or read and write. They apply at the next
connection, with no restart.

- **Where they go.** They are kept in `<state>/fal-web.users`, not in the
  share's own users file, which decnetd never writes. decnetd gives each
  share that has a users file a second `users=` argument for it.
- **The share's file wins.** dnfal reads the share's own file first, so a
  name there cannot also be added on the web.
- **Only shares with a users file.** A share without one lets anyone in,
  and adding web users to it would shut everyone else out, so the page
  leaves such a share alone.

The [Files page](#on-the-monitoring-pages) lists both kinds together.

Without a users file at all, anyone who can reach the node can read the
root, and, with `--argument rw`, change it too. That's fine on a private
network of your own, but please don't put a FAL on a shared network
without one.

### On the monitoring pages

With `http` configured, the **Files** tab (`/files`) shows each file
server and who may use it:

- The object, its program, and the directory it serves, with how many
  files that directory holds and their total size. A red badge means the
  directory is missing.
- How access is controlled: anyone read only, anyone read and write, or a
  users file.
- With a users file, each user's directory, read or read and write, and
  whether a password is needed. The proxy entries are listed too.
- The file access conversations in progress: which node, and which user.

![The Files page](doc/images/web-files.png)

Two things are deliberately never shown:

- **Password hashes.** The page says only whether a user has a password.
- **File names.** Every web account may see the pages, users
  included, so listing names would let any of them see what the users
  file keeps to particular users. They show only how many files there are and how big.

The page warns if the users file is inside a directory it serves. Anyone
allowed to read there could copy it, password hashes and all, which is
why the examples here keep it in `/etc/decnet`.

### Logging and trouble

dnfal logs each connection through decnetd (`journalctl -u decnetd`):

```
dnfal: connection from VAXXY (29.157) user GUEST, /srv/decnet/pub read only
dnfal: connection from VAXXY (29.157) user RICHARD by proxy as RICHARD, /srv/decnet/richard read/write
dnfal: access control rejected for user RICHARD from VAXXY (29.157)
```

| What you see | Why |
|---|---|
| `Access control rejected`; VMS says the login information is invalid | wrong user or password, no `*` line for a connection without one, or a proxy refused with `-`. It comes after a second's delay, on purpose |
| `Unrecognized object` (VMS: `%SYSTEM-F-NOSUCHOBJ`) | no `object --number 17` line, or decnetd wasn't restarted after adding it |
| `privilege violation` on a write | the user's access is `ro`; or the directory isn't writable by decnetd's user |
| decnetd's log says the users file has a mistake | it names the line; nobody gets in until it's fixed |

`--argument trace` logs every DAP message and its bytes, seen with decnetd
at `--log-level debug`. It's the first thing to look at when a transfer
misbehaves.

### Other arguments

`users=FILE` may be given more than once. The files are read in order
and merged, and a user in an earlier file wins over one of the same name
in a later one. A file after the first that is not there counts as empty.
This is how the web configuration's own users file joins a share's.

dnfal tells requesters it is VMS with an RMS-32 file system: VMS `COPY`
will not send a binary file to a file system it thinks is ULTRIX's, which
is what PyDECnet's FAL says it is. `--argument ostype=192 --argument
filesys=13` says that instead.

Directories can be made and removed by naming a directory and no file
in it, as `sub/` or `[.SUB]`: a create makes it (its parent must exist),
and an erase removes it, only if it's empty. An erase with no file name
at all is refused rather than taken to mean every file. VMS's own FAL does
neither; the PathNoWorks desktop uses DCL for VMS folders.

File names may be Unix (`sub/file.txt`) or VMS style
(`[SUB]FILE.TXT;1`); names match without regard to case, and versions are
ignored. Text sent as variable length records with carriage return
control is stored with a newline per record; anything else is stored as
received. A file being written is renamed into place only when the
transfer completes.

Block mode (block I/O) works both ways, a block at a time or the whole
file. Reading, the blocks are the file's bytes exactly as they are, whatever
format the requester asked for. Writing, the blocks are cut to the size the
requester's attributes give, and RMS variable length (and VFC) records are
unpacked as record mode would have stored them: a line each for text, the
bare records otherwise. VMS `COPY` still asks for records;
`EXCHANGE/NETWORK/TRANSFER_MODE=BLOCK` asks for blocks.

A binary file (its first block has a NUL, or a control character no text
has) is always described and sent as fixed 512 byte records, whatever
record format the requester asks for. VMS `COPY` asks for variable
length records, and would otherwise get an image (`.EXE`, `.TSK`) cut
into lines at each LF byte, which will not run. A text file goes as
records, a line each, as before. Tested with
OpenVMS VAX 6.2 both ways: text, a fixed 512 binary and Stream_LF, all
byte for byte.

Tested with OpenVMS VAX 6.2 as the requester: DIRECTORY, TYPE, COPY in
both directions (text, fixed and variable binary), RENAME and DELETE.

## SET HOST (CHOST)

`chost` lines offer local programs to `SET HOST` from VMS, RSX or Ultrix.
decnetd answers CTERM (object 42), and the older remote terminal protocol
(object 23) that RSX's RMT uses, and runs the program on a pseudo
terminal, as ssh would:

```
chost INVADERS --file /usr/local/bin/space_invaders --description "Space Invaders"
chost SHELL    --file /bin/bash --argument -l --description "A shell"
chost LOGIN    --file /bin/login --term vt220
```

```
chost <NAME> --file PROG [--argument A]... [--description TEXT] [--term TYPE]
```

With one `chost` line, `SET HOST` goes straight to its program. With
several, the user gets a menu and picks one by number, name or the start
of a name; ^Z leaves. When the program exits the session ends.

The program runs as decnetd's user, with `TERM` from `--term` (default
`vt100`) and the terminal's size as the far end reports it. It also gets
`DECNET_NODE` and `DECNET_NODEID` (who connected), `DECNET_USER` (their
end user) and `DECNET_CHOST`. Nothing checks who connects, so offer a
shell only behind `/bin/login`, which needs decnetd to run as root.

Every key goes to the pseudo terminal as typed: echo, line editing, ^C
and ^Z are the program's, as for any Unix program. An `object` line for
42 or 23 takes precedence over `chost` lines there. Not available on
Windows.

The object 23 side follows PyDECnet's notes on the protocol's RSX
variant, which were worked out from RSTS's terminal end; `--log-level
debug` logs each message it receives.

## Running as a service

`tools/install-decnetd.sh` does the whole job on a Linux machine with
systemd. It asks:

- the node's type (endnode, level 1 or level 2 router), name and address;
- how it reaches the network, once per circuit: Multinet to a peer that
  listens (its IP address or host name, and port), Multinet listening for
  a peer (and which address may connect), or Ethernet through pcap;
- the peer's DECnet name and address, so you can use its name;
- for an endnode, whether to disconnect when idle (`api --on-demand`);
- whether to learn node names from the network, and serve the monitoring
  pages;
- whether to run as you or as a `decnet` user of its own.

Then it shows the configuration, and once you say so, builds decnetd if
needed, installs it under `/usr/local`, writes `/etc/decnet/decnetd.conf`
and a systemd unit with only the capabilities the circuits need, and
starts it. Run it as yourself; it uses sudo where it must. If decnetd is
already running by hand, it offers to stop it first rather than put the
node on the network twice.

```sh
tools/install-decnetd.sh                  # ask, install, start
tools/install-decnetd.sh --dry-run DIR    # ask, write the files to DIR only
tools/install-decnetd.sh --uninstall      # stop and remove the service
```

To do it by hand instead, `samples/gateway/decnetd.service` runs the
daemon as an unprivileged user with only `CAP_NET_RAW` and `CAP_NET_ADMIN`:

```sh
sudo install -d /etc/decnet
sudo install -m 0644 samples/gateway.conf /etc/decnet/mygateway.conf
sudo install -m 0755 build/release/bin/decnetd /usr/local/bin/decnetd
sudo install -m 0644 samples/gateway/decnetd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now decnetd
```

Edit `User=`, `Group=` and the configuration path in the unit to suit.
`tools/deploy-arm.sh` copies, builds and installs on a remote host over
ssh.

For the [web configuration](#web-configuration) under systemd:

- **Restarting.** On Linux decnetd restarts itself in place, for the web
  page's **Restart decnetd** button and for a DECDHCP node that has just
  been given its address. Elsewhere it exits with status 75 instead, so
  the unit should restart it on failure (`Restart=on-failure` or
  `Restart=always`).
- **The state directory.** decnetd must be able to write it.
  `StateDirectory=decnet` in the unit provides `/var/lib/decnet` owned by
  the service's user; without it, make the directory and give it to that
  user.
- **`--write-config`.** decnetd must be able to write the configuration
  file, so give the file to the service's user. `ProtectSystem=full`
  (which the installer's unit has) makes `/etc` read-only, so either
  keep the configuration elsewhere or remove that line.
- **OpenSSL.** HTTPS needs decnetd built with OpenSSL (`libssl-dev` on
  Debian and Ubuntu). `make features` shows whether it was found.

## Development

```
include/decnet/     public headers
  common/           types, logging, timers, work queue, state machine, CRC, JSON
  packet/           packet layout framework
  datalink/         Multinet, Ethernet, DDCMP
  routing/          routing packets, adjacencies, circuits, routers
  nsp/              NSP
  session/          session control
  mop/              MOP
  nice/             NICE and the network management listener
  events/           event logging
  http/             monitoring pages
src/                implementation
tools/              command line tools and scripts
tests/              tests, one binary per test_*.cc
mk/                 build fragments
samples/            example configurations
RSX/                RSX-11M-PLUS test programs, built on the PDP-11
```

Each source file names the PyDECnet module it was ported from, and
unfinished code is marked `PORT:`. Design notes are in
[PORTING.md](PORTING.md).

`make check` runs the tests: unit tests ported from PyDECnet, wire format
checks against PyDECnet output, and end to end tests that run two nodes
in one process over real sockets. `BUILD` defaults to release; use
`make check BUILD=debug` for the sanitizer build.

### RSX programs

`RSX/` has a few MACRO-11 programs for testing from an RSX box, like
TSTIME for querying the TIMESTAMP object and DHCPRQ for asking DECDHCP
for an address. `VMS/DECDHCP.COM` does the latter from VMS. They get built on the PDP-11,
not by make. Source and a built .TSK are both in there; see
[RSX/README.md](RSX/README.md).

## Licence

BSD 3-clause. PyDECnet is copyright Paul Koning, also BSD 3-clause; its
notice is included in [LICENSE](LICENSE).

Thanks to Paul Koning for PyDECnet.

"DECnet" may be a trademark. Digital and its successors have no
involvement in this project.
