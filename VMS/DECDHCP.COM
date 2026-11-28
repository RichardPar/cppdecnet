$! DECDHCP.COM -- ask a cppdecnet node's DECDHCP object for a DECnet
$! address, and make it this system's.
$!
$!     $ @DECDHCP server name token
$!     $ @DECDHCP CPPNOD NEWBIE 4-9F3A6C21B0D4E8F2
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
$! Not yet tested against a real VMS system.
$!
$   SET NOON
$   server = P1
$   name   = F$EDIT (P2, "UPCASE,TRIM")
$   token  = F$EDIT (P3, "UPCASE,TRIM")
$   IF server .EQS. "" .OR. name .EQS. "" .OR. token .EQS. ""
$   THEN
$       WRITE SYS$OUTPUT "Usage: @DECDHCP server name token"
$       EXIT
$   ENDIF
$!
$   OPEN/READ/WRITE/ERROR=no_link link 'server'::"0=DECDHCP"
$   WRITE/ERROR=no_answer link "REQUEST ''name' ''token'"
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
