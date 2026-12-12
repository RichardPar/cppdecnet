# MOP Parameter Load: how DEC gives a machine its identity

DEC's own way to tell a machine its DECnet name and address over the
network is one MOP message, **Parameter Load with Transfer Address**
(code 20). A load server sends it at the end of a network boot. VMS
satellites are loaded this way.

This page is for anyone working on cppdecnet's MOP code or writing a
station that asks it for an address. cppdecnet sends and receives code 20
as part of its [MOP AUTOCONFIG](../README.md#mop-autoconfig-addresses-by-mop-load)
(built with `MOPAUTO=yes`); [what it does](#what-cppdecnet-does) is below.
It does not load operating systems.

What the message does not do:

- **Hand out addresses.** It carries what an administrator already
  entered for that machine on the load server. There is no pool, lease,
  expiry or renewal.
- **Renumber a running system.** It is part of a boot, so it does not
  reach a VMS node that boots from its own disk.

Section numbers are from MOP V3.0.0 (Phase IV), or V4.0.0 (Phase V) where
marked. See [Sources](#sources).

## On the wire

| | |
|---|---|
| Ethernet protocol type | 60-01, dump/load |
| Load assistance multicast | AB-00-00-01-00-00 |
| Padding | yes: a two-byte length, low byte first, before the message |
| Byte order | low byte first in every binary field |

## The sequence

This is the load of an operating system (program type 2), the only kind
that ends in a Parameter Load. Sections 4.2.1 and 4.2.2.

| Step | From | Message |
|---|---|---|
| 1 | station, to the multicast | Request Program (8) |
| 2 | each willing server | Assistance Volunteer (3) |
| 3 | station, to the first to answer | Request Program (8) again |
| 4 | server | Memory Load (2), load number 0 |
| 5 | station | Request Memory Load (10) for load number 1 |
| | | steps 4 and 5 repeat for each piece of the image |
| 6 | server | **Parameter Load (20)**, load number *n* |
| 7 | station | Request Memory Load (10) for *n* + 1 |

- **Load numbers** start at 0, go up by one for each load message, and
  wrap from 255 to 0.
- **Asking again.** A station that asks for the number it was just sent
  wants it resent. Asking for the next one acknowledges it.
- **The last request** is only an acknowledgement. The server sends
  nothing more.
- **The end.** The station then jumps to the transfer address, and hands
  the parameters to the program it loaded.

## The messages

Sizes are in bytes and codes are in decimal.

### Parameter Load with Transfer Address (5.1.8)

| Field | Size | Value |
|---|---|---|
| Code | 1 | 20 |
| Load number | 1 | the next in the sequence |
| Parameters | any | none or more, each as below |
| End mark | 1 | 0 |
| Transfer address | 4 | where to start the loaded program |

Each parameter is a type (1), a length (1) and that many bytes of value:

| Type | Parameter | Length in V3 | Length in use |
|---|---|---|---|
| 1 | Target system name, ASCII | 1 to 16 | |
| 2 | Target system address | 1 to 6 | 2 |
| 3 | Host system name, ASCII | 1 to 16 | |
| 4 | Host system address | 1 to 6 | 2 |
| 5 | Host system time | 10 | 10 |
| 6 | Host system time, V4 only | | 16, binary absolute time |

The *target* is the machine being loaded: types 1 and 2 are the name and
address it is to use for itself. The *host* is the system assigned to it,
which need not be the load server.

**Send addresses as two bytes.** V3 allows up to six, but V4 (G.5) says
that every known implementation sends two, and requires it. The value is
the 16-bit Phase IV address, area times 1024 plus node, low byte first:
29.160 is 74A0 hex, sent as `A0 74`.

**Older stations.** MOP 2.1 had no host system time, and its stations may
not take a name longer than 6 bytes or an address longer than 2.

The V3 host system time is ten one-byte fields:

| Field | Range |
|---|---|
| Century | 0 to 127 |
| Year of the century | 0 to 99 (V3 prints 100) |
| Month | 1 to 12 |
| Day | 1 to 31 |
| Hour | 0 to 23 |
| Minute | 0 to 59 |
| Second | 0 to 59 |
| Hundredths of a second | 0 to 99 |
| Time differential, hours | -12 to +13 |
| Time differential, minutes | -59 to +59, same sign as the hours |

The spec calls the century "the century base for reckoning the absolute
year". PyDECnet takes that as the year divided by 100, so 2026 is 20 and
26, and so does the example below.

### Request Program (5.1.4)

| Field | Size | Value |
|---|---|---|
| Code | 1 | 8 |
| Device type | 1 | the station's network device |
| Format version | 1 | 1 (V4 format: 4) |
| Program type | 1 | 0 secondary loader, 1 tertiary loader, 2 system; V4 adds 3 management image, 4 CMIP script |
| Software ID | 1 to 17 | a form byte, then a name if the form is above 0 |
| Processor | 1 | 0 system, 1 communication |
| Other info | rest | items as in a System ID message |

The software ID's form byte is the length of the name that follows, or 0
for none, -1 for the standard operating system, or -2 for the maintenance
system. Everything from the program type on may be left out, which means
type 0.

V4 strongly encourages sending the data link buffer size in the other
info, since a server may otherwise assume only 262 bytes.

### Assistance Volunteer (5.1.10)

One byte, the code: 3.

### Memory Load (5.1.2)

| Field | Size | Value |
|---|---|---|
| Code | 1 | 2 |
| Load number | 1 | |
| Load address | 4 | where the data goes in memory |
| Image data | rest | may be empty |

### Memory Load with Transfer Address (5.1.1)

| Field | Size | Value |
|---|---|---|
| Code | 1 | 0 |
| Load number | 1 | |
| Load address | 4 | may be left out, with the data |
| Image data | all but the last 4 | may be empty |
| Transfer address | 4 | |

With image data this is a whole secondary loader in one message. Without,
it ends the load of a tertiary loader. A station loading anything but a
secondary loader must ignore one that has image data (V3 4.2.2, V4
4.5.1).

### Request Memory Load (5.1.5)

| Field | Size | Value |
|---|---|---|
| Code | 1 | 10 |
| Load number | 1 | the one wanted next |
| Error | 1 | 0, or 1 if the last piece could not be stored |

V4 makes the error byte reserved: send 0 and ignore what arrives. Servers
must also accept the message without it.

## An example

Made up from the layout above, not captured from a real system. The
station is to be 29.160, HOMER. Its host is 29.150, CPPNOD, and the time
there is 12 December 2026, 12:34:56.78, UTC. One Memory Load came first,
so the load number is 1.

```
14 01                              code 20, load number 1
01 05 48 4F 4D 45 52               target name HOMER
02 02 A0 74                        target address 29.160
03 06 43 50 50 4E 4F 44            host name CPPNOD
04 02 96 74                        host address 29.150
05 0A 14 1A 0C 0C 0C 22 38 4E 00 00   host time
00                                 end mark
00 00 00 00                        transfer address 0
```

The message is 42 bytes, so on Ethernet `2A 00` goes before it.

## What VMS does with it

- **The administrator decides.** `CLUSTER_CONFIG` enters the satellite
  in the load server's DECnet or LANCP database: its name, address,
  hardware address, load file and load assist agent.
- **The load file** is `NISCS_LOAD.EXE` for a VAX satellite and `APB.EXE`
  for an Alpha. The server sends it "along with the required parameters",
  which include the system disk's name and the satellite's root.
- **The load assist agent**, `SYS$SHARE:NISCS_LAA.EXE`, is configured
  with that disk and root as its load assist parameter.

A VMS system started from its own disk never asks: it takes its address
from its permanent database. To give one its address from decnetd, see
[Giving a VMS system its address](../README.md#mop-autoconfig-addresses-by-mop-load)
in the README, which does it over DECnet.

Not found: how the disk and root are laid out in the load. They are not
among the MOP parameter types above, so loading a real satellite needs
more than this page.

## What cppdecnet does

**As the server.** decnetd answers only requests for `CONFIG_xxxx`, so it
never gets in the way of a real boot. The program type decides the answer:

| Program type asked for | Answer |
|---|---|
| 2, system | DEC's sequence: the AUTOCONFIG file as Memory Load 0, then Parameter Load 1 with target name and address, host name and address, and host time |
| any other | the file alone, as the image data of one code 0 message |

The target name is left out if the address has no name here. In DEC's
sequence decnetd repeats a message that is not answered, every 4 seconds
up to 15 times, as V4 has it. With the code 0 answer the station must ask
again itself.

The addresses are still leased from AUTOCONFIG's range, which is
decnetd's own addition: the lease's expiry is in the file, since the
Parameter Load has nowhere for it.

**As the station** (`routing mop`). With no address yet it asks in turn:

1. for `CONFIG_FFFF`, program type 2, which another decnetd answers;
2. as a DEC system does, for program type 2 with software ID -1, the
   standard operating system, which a DEC load server may answer.

It takes either of decnetd's answers. From a DEC load server it
acknowledges the Memory Loads, throws the image away, and takes its name
and address from the Parameter Load. Such an address does not expire.

**Compared with DEC's own use:**

| | DEC | cppdecnet |
|---|---|---|
| Purpose | identity for a machine being booted | an address for a station already running |
| Who picks the address | an administrator, for each machine | decnetd, from a range |
| Lease and renewal | none | yes |

The code 0 answer with image data is not standard: by the rule above, a
MOP client ignores it unless it asked for a secondary loader.

## Sources

- *DECnet Digital Network Architecture, Maintenance Operations Functional
  Specification*, V3.0.0, September 1983 (AA-X436A-TK):
  [text](https://linux-decnet.sourceforge.net/docs/maintop30.txt)
- *Digital Network Architecture, Maintenance Operations Protocol
  Functional Specification*, V4.0.0, June 1992 (EK-DNA11-FS-001):
  [scan](https://bitsavers.org/pdf/dec/decnet/EK-DNA11-FS-001_MOP_Functional_Specification_V4.0.0_Jun92.pdf),
  5.1.6 and Appendix G
- *OpenVMS Cluster Systems*:
  [V7.2-1, the satellite boot steps](https://ftp.zx.net.nz/rom/OVMSDOC_0721/721FINAL/4477/4477PRO_004.HTML)
  and [V8.4, MOP server databases](https://www.zx.net.nz/mirror/h71000.www7.hp.com/doc/84final/4477/4477pro_022.html)
