# RSX bits

Odds and ends for poking at cppdecnet from a real RSX-11M-PLUS box.
Built and tested on BAJI (RSX-11M-PLUS V4.6 BL87, DECnet-11M-PLUS).

## TSTIME

Asks the TIMESTAMP object on a node what time it is and prints it the
way TIM does, but with the full year. It can also set the clock from
it.

```
>TSTIME CPPNOD
17:23:20 27-SEP-2026
>TSTIME CPPNOD,A29RT1
17:11:13 27-SEP-2026
17:11:14 27-SEP-2026
>TSTIME CPPNOD/SET
17:11:20 27-SEP-2026
```

Under the hood it sends "UB" and gets back UTC as a VMS quadword (100ns
ticks since 17-NOV-1858). It adds SYS$UTC_OFFSET, the local offset in
minutes that LB:[1,2]TZ.CMD looks after, so what you see is local time
and matches TIM. The part of a second is worked out in real clock
ticks, using the rate GTIM$ reports.

More than one node gives one line each. Spaces or commas between
names, and "NODE::" works too. With /SET it sets the clock from the
first node that answers and stops there. The date sums only cope with
2000-2099, which should do.

It connects by name, so RSX needs to know the node. If it doesn't:

```
>NCP SET NODE 29.150 NAME CPPNOD
```

(SET is gone after a reboot, use DEFINE if you want it to stick.)

If something fails you get the node, a step number (1 open, 2 connect,
3 send, 4 receive, 5 setting the clock) and the status, and it moves
on to the next node.

## DECDHCP.CMD

Gives this system its DECnet address from a cppdecnet node's DECDHCP,
with one command and nothing else to do. The token comes from that
node's web configuration pages (Config, DECDHCP, select the pool), which
also give these lines, filled in:

```
>NCP SET NODE 29.150 NAME CPPNOD
>NFT LB:[1,2]DECDHCP.CMD/AS=CPPNOD::DECDHCP.CMD
>@LB:[1,2]DECDHCP 29.150 CPPNOD 4-9F3A6C21B0D4E8F2
```

Run it privileged (it uses CFE, INS and `BOO`). The name is the
system's DECnet name now; give another after the token. It:

1. remembers the system's address, and fetches `DHCPRQ.TSK` from the
   server into `LB:[1,2]` if it is not there;
2. puts a temporary address in area 63 into `LB:[5,54]CETAB.MAC` with
   CFE (a copy of the original is kept as `CETAB.SAV`), and reboots
   with `BOO LB:[1,54]RSX11M.SYS`;
3. at the next boot, from two lines it adds once to
   `LB:[1,2]USERPROG.CMD`, asks with `DHCPRQ`, trying for up to five
   minutes, puts the address it is given into CETAB, and reboots onto
   it. Refused, or with no answer, it puts the old address back instead.

It logs to `LB:[1,2]DECDHCP.LOG` and the console, and keeps the token
off the console. Run on RAXDA (RSX-11M-PLUS V4.6 BL87, under SIMH): from
29.158 it went to 63.801, rebooted, got `OK 29.158 RAXDA`, and rebooted
onto 29.158, with no other input.

## DHCPRQ

Asks a cppdecnet node's DECDHCP object for a DECnet address for this
system, with a token from that node's web configuration pages, and
prints the answer:

```
>DHCPRQ CPPNOD NEWBIE 4-9F3A6C21B0D4E8F2
THIS SYSTEM IS AA-00-04-00-9E-74
OK 29.152 NEWBIE
```

Every request carries the system's hardware address, the Ethernet
controller's own: it is how the server tells systems apart. It gives
each one address, and the same one if it asks again. `DHCPRQ` finds it
by itself. It runs `NCP SHOW KNOWN LINES CHARACTERISTICS TO
SY:DHCPHW.TMP` (spawned through MCR), takes the first "Hardware address"
in that file, and deletes the file. To use another address, give it as a
last argument:

```
>DHCPRQ CPPNOD NEWBIE 4-9F3A6C21B0D4E8F2 08-00-2B-12-34-56
```

If NCP shows none, it says so and asks for it as the last argument.

DECDHCP only answers a node on a bootstrap address, so first give the
system a temporary address in area 63 (any number from 1 to 1023) and
start DECnet on it. RSX also has to know the server's name
(`NCP SET NODE 29.150 NAME CPPNOD`). Once it has an answer, set that
address as the system's, the same way it was set in the first place,
and restart DECnet.

RSX will not change the address of a running system (`NCP SET EXECUTOR
ADDRESS` answers "parameter not applicable"). Change it in the permanent
database with CFE, then shut down and boot:

```
>PIP DB0:[5,54]CETAB.SAV=DB0:[5,54]CETAB.MAC   ; a copy, to be safe
>RUN DB0:[5,54]CFE
Enter filename: DB0:[5,54]CETAB.MAC
CFE>DEFINE EXECUTOR ADDRESS 63.418
CFE>DEFINE EXECUTOR HOST 63.418
CFE>DEFINE NODE 29.150 NAME CPPNOD             ; known after reboots too
CFE>EXIT
>@LB:[1,2]SHUTUP
```

Boot, run `DHCPRQ`, then do the same with the address it gave.

A refusal comes back as `ERR` and the reason, such as a token that is
not valid or a pool with nothing left. A failure on the way gives a step
number (1 open, 2 connect, 3 send, 4 receive) and the status, as TSTIME
does.

Built and run on RAXDA (RSX-11M-PLUS V4.6 BL87, under SIMH). From 29.158
it connects to DECDHCP, which refuses it as not on a bootstrap address,
and reports `STEP 000002 FAILED, STATUS 177666`, as it should.

It has also been run all the way through. RAXDA was moved to 63.418 with
CFE and rebooted. `DHCPRQ CPPNOD RAXDA <token> AA-00-04-00-9E-74` got
`OK 29.158 RAXDA`, its old address back by the reclaim rule. CFE put
29.158 back, and after a reboot RAXDA was adjacent to CPPNOD on 29.158.

To fetch the source from a cppdecnet node's file share, use NFT's `/AS`
switch, or the lines arrive joined together and MAC sees a few enormous
ones:

```
>NFT DHCPRQ.MAC/AS=CPPNOD::DHCPRQ.MAC
```

`DHCPRQ.TSK` here, and in CPPNOD's guest share, is the image built on
RAXDA, so you can skip building it. Fetch it contiguous, since INS will
not install a task file that is not:

```
>NFT DHCPRQ.TSK/CO=CPPNOD::DHCPRQ.TSK
>INS DHCPRQ/TASK=...DHC
```

Run with nothing after it, it says how to use it.

Under SIMH the "Hardware address" NCP shows is the one set in the
emulator's configuration (`set xu mac=...`), often the DECnet address
itself, such as `AA-00-04-00-9E-74` for 29.158. It stays the same
whatever DECnet address RSX later uses, so it still identifies the
system, as long as no two machines are configured with the same one.

Build it the same way:

```
>MAC DHCPRQ,DHCPRQ/-SP=LB:[1,1]NETLIB/ML,SY:DHCPRQ
>TKB
TKB>DHCPRQ/-FP=DHCPRQ
TKB>/
Enter Options:
TKB>ASG=NS0:1:2,TI0:5
TKB>//
>INS DHCPRQ/TASK=...DHC
```

It needs no privileges: unlike TSTIME it changes nothing itself.

## Keeping the clock right

Run with no command line at all it takes the nodes from the logical
TSTIME$NODE and sets the clock without printing anything unless it
fails. That's what you schedule. RUN won't touch a ...XXX task, so it
gets installed a second time as TSTSYN:

```
>INS TSTIME/TASK=TSTSYN
>DFL CPPNOD=TSTIME$NODE/GBL
>RUN TSTSYN 1M/RSI=10M
```

USERPROG.CMD in here does all of that at boot - STARTUP.CMD calls
LB:[1,2]USERPROG.CMD at the end if it exists. CLQ shows it queued.



TSTIME.TSK in here is the image I built, so you can skip the rest if
you just want to run it. FTP it over in binary mode.

## Building

You need MAC, TKB, and LB:[1,1]NETLIB.MLB from the DECnet kit. Get
TSTIME.MAC onto the box first - FTP in ASCII mode is easiest.

No FTP? `PIP TSTIME.MAC=TI:`, paste, ^Z. Paste slowly though. At
19200 on my console anything quicker than ~4ms a character gave me a
data overrun, PIP gave up, and the rest of the file got fed to MCR as
commands. Harmless but messy. Check the file size afterwards.

Assemble:

```
>MAC TSTIME,TSTIME/-SP=LB:[1,1]NETLIB/ML,SY:TSTIME
```

No output means no errors. If it says "Errors detected", look in
TSTIME.LST (`PIP TI:=TSTIME.LST` - not /SP, that sends it to the
printer, ask me how I know).

Task build:

```
>TKB
TKB>TSTIME/-FP/PR:0=TSTIME
TKB>/
Enter Options:
TKB>ASG=NS0:1:2,TI0:5
TKB>//
```

LUN 1 is the network, LUN 2 the link, 5 the terminal. /PR:0 makes it
privileged, which STIM$ needs - without it /SET fails with status
177760 (IE.PRI).

Install it as ...TST so MCR hands it the command line:

```
>INS TSTIME/TASK=...TST
>TSTIME CPPNOD
```

REM ...TST (and TSTSYN) before installing a new build. It won't survive a reboot
either, so put the INS in your startup file if you want it permanent.

## Getting the .TSK back off the box

FTP in binary mode. Failing that, `DMP TI:=TSTIME.TSK/BL:1:9.` (however
many blocks DIR says it is) and turn the octal back into bytes, low
byte first. Note the dot - DMP assumes octal otherwise. I dumped it twice
and compared, a flipped digit on the serial line would be easy to miss.
