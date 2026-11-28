$! DECDHCP.COM -- ask a cppdecnet node's DECDHCP object for a DECnet
$! address, and make it this system's.
$!
$!     $ @DECDHCP server name token [hardware-address]
$!     $ @DECDHCP CPPNOD NEWBIE 4-9F3A6C21B0D4E8F2
$!
$! The hardware address identifies this system: the server gives each
$! system one address, the same one each time it asks.  Without it, it is
$! read from NCP SHOW KNOWN LINES CHARACTERISTICS ("Hardware address").
$!
$! The token comes from the cppdecnet node's web configuration pages
$! (Config, DECDHCP).  DECDHCP answers only a node on a bootstrap address,
$! so first give this system a temporary address in area 63 (any number
$! from 1 to 1023), reboot, and make sure it knows the server's name:
$!
$!     $ MCR NCP DEFINE EXECUTOR ADDRESS 63.417
$!     $ ! reboot
$!     $ MCR NCP SET NODE 29.150 NAME CPPNOD
$!
$! Given an address, this defines it as this system's with NCP, in the
$! permanent database; reboot to come up on it.  Needs the privileges
$! NCP DEFINE needs (SYSPRV, OPER).
$!
$! Run on OpenVMS VAX V6.2 (VAXXY, under SIMH): from 63.417 it asked
$! CPPNOD, got OK 29.157 VAXXY, and after a reboot VAXXY was 29.157 again.
$!
$   SET NOON
$   server = P1
$   name   = F$EDIT (P2, "UPCASE,TRIM")
$   token  = F$EDIT (P3, "UPCASE,TRIM")
$   hw     = F$EDIT (P4, "UPCASE,TRIM")
$   IF server .EQS. "" .OR. name .EQS. "" .OR. token .EQS. ""
$   THEN
$       WRITE SYS$OUTPUT "Usage: @DECDHCP server name token [hardware-address]"
$       EXIT
$   ENDIF
$   IF hw .EQS. "" THEN GOSUB find_hwaddr
$   IF hw .EQS. ""
$   THEN
$       WRITE SYS$OUTPUT "No hardware address: give it as the fourth argument, as"
$       WRITE SYS$OUTPUT "NCP SHOW KNOWN LINES CHARACTERISTICS shows it."
$       EXIT
$   ENDIF
$   WRITE SYS$OUTPUT "This system is ''hw'"
$!
$   OPEN/READ/WRITE/ERROR=no_link link 'server'::"0=DECDHCP"
$   WRITE/ERROR=no_answer link "REQUEST ''name' ''token' ''hw'"
$   READ/ERROR=no_answer link answer
$   CLOSE link
$   WRITE SYS$OUTPUT answer
$!
$   IF F$ELEMENT (0, " ", answer) .NES. "OK" THEN GOTO refused
$   address = F$ELEMENT (1, " ", answer)
$   MCR NCP DEFINE EXECUTOR ADDRESS 'address'
$   MCR NCP DEFINE NODE 'address' NAME 'name'
$   WRITE SYS$OUTPUT "This system is now ''address' (''name') in the permanent"
$   WRITE SYS$OUTPUT "database.  Reboot to come up on it."
$   EXIT
$!
$ refused:
$   WRITE SYS$OUTPUT "''server' did not give an address."
$   EXIT
$ no_link:
$   WRITE SYS$OUTPUT "Cannot reach ''server'::""0=DECDHCP"": is this system on a"
$   WRITE SYS$OUTPUT "63.x address, and does it know ''server'?"
$   EXIT
$ no_answer:
$   CLOSE/NOLOG link
$   WRITE SYS$OUTPUT "''server' did not answer."
$   EXIT
$!
$! The first line's hardware address, from NCP.
$ find_hwaddr:
$   tmp = "SYS$SCRATCH:DECDHCP_NCP.TMP"
$   DEFINE/USER_MODE SYS$OUTPUT 'tmp'
$   MCR NCP SHOW KNOWN LINES CHARACTERISTICS
$   OPEN/READ/ERROR=fh_done ncp 'tmp'
$ fh_loop:
$   READ/END_OF_FILE=fh_close ncp line
$   IF F$LOCATE ("Hardware address", line) .EQ. F$LENGTH (line) THEN GOTO fh_loop
$   hw = F$EDIT (F$ELEMENT (1, "=", line), "TRIM,UPCASE")
$ fh_close:
$   CLOSE ncp
$   DELETE/NOLOG/NOCONFIRM 'tmp';*
$ fh_done:
$   RETURN
