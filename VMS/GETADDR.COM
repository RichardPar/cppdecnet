$! GETADDR.COM -- this system's DECnet address from a cppdecnet node with
$! MOP AUTOCONFIG on, with nothing but DCL and NCP.
$!
$!     $ @SYS$MANAGER:GETADDR server-address
$!     $ @SYS$MANAGER:GETADDR 29.150
$!
$! Put that line in SYS$MANAGER:SYSTARTUP_VMS.COM, after STARTNET.  Give
$! the system any spare address to begin with, in the server's area and
$! outside its AUTOCONFIG range (NETCONFIG, or NCP DEFINE EXECUTOR ADDRESS).
$!
$! DECnet starts on the address it has.  This asks the server, on the same
$! LAN, for the real one.  If that is another, it goes into the permanent
$! database and DECnet is started again on it.  Every later boot asks
$! again, gets the same one, and changes nothing.  With no answer the
$! system stays on the address it has.
$!
$! Restarting DECnet cuts its links, so it belongs in the startup.  What
$! happened is logged in SYS$MANAGER:GETADDR.LOG.  Not for a VAXcluster
$! member, whose address is tied to SCSSYSTEMID.
$!
$   SET NOON
$   log = "SYS$MANAGER:GETADDR.LOG"
$   tmp = "SYS$MANAGER:GETADDR.TMP"
$   server = F$EDIT (P1, "TRIM")
$   IF server .EQS. "" .OR. F$LOCATE (".", server) .EQ. F$LENGTH (server)
$   THEN
$       WRITE SYS$OUTPUT "Usage: @GETADDR server-address      (such as 29.150)"
$       EXIT
$   ENDIF
$   IF F$GETSYI ("CLUSTER_MEMBER")
$   THEN
$       CALL note "a VAXcluster member keeps its address; nothing done"
$       EXIT
$   ENDIF
$!
$!  The hardware address, and the address and name now, from NCP.
$   key = "Hardware address"
$   DEFINE/USER_MODE SYS$OUTPUT 'tmp'
$   MCR NCP SHOW KNOWN LINES CHARACTERISTICS
$   GOSUB find
$   hw = F$EDIT (value, "UPCASE")
$   key = "Executor node"
$   DEFINE/USER_MODE SYS$OUTPUT 'tmp'
$   MCR NCP SHOW EXECUTOR SUMMARY
$   GOSUB find
$   oldaddr = F$ELEMENT (0, " ", value)
$   name = F$ELEMENT (1, " ", value) - "(" - ")"
$   IF name .EQS. " " THEN name = ""
$   IF hw .EQS. "" .OR. oldaddr .EQS. ""
$   THEN
$       CALL note "DECnet is not running on an Ethernet line; nothing done"
$       EXIT
$   ENDIF
$!
$!  Ask.  Just after STARTNET the server may not have heard this system
$!  yet, so a minute of trying.
$   node = F$INTEGER (F$ELEMENT (0, ".", server)) * 1024 + F$INTEGER (F$ELEMENT (1, ".", server))
$   answer = ""
$   tries = 0
$ try:
$   tries = tries + 1
$   OPEN/READ/WRITE/ERROR=no_link link 'node'::"0=ADDRESS"
$   WRITE/ERROR=no_answer link "REQUEST ''hw'"
$   READ/ERROR=no_answer link answer
$   CLOSE link
$   GOTO answered
$ no_answer:
$   CLOSE/NOLOG link
$ no_link:
$   IF tries .GE. 12 THEN GOTO answered
$   WAIT 00:00:05
$   GOTO try
$ answered:
$   address = F$ELEMENT (1, " ", answer)
$   IF F$ELEMENT (0, " ", answer) .NES. "OK" .OR. F$LOCATE (".", address) .EQ. F$LENGTH (address)
$   THEN
$       IF answer .EQS. "" THEN answer = "no answer"
$       CALL note "''server': ''answer'; staying on ''oldaddr'"
$       EXIT
$   ENDIF
$   given = F$ELEMENT (2, " ", answer)
$   IF given .NES. " " THEN name = given
$   IF name .EQS. "" THEN name = F$FAO ("N!XW", F$INTEGER (F$ELEMENT (0, ".", address)) * 1024 -
        + F$INTEGER (F$ELEMENT (1, ".", address)))
$   IF address .EQS. oldaddr
$   THEN
$       CALL note "''address' (''name') is still this system's"
$       EXIT
$   ENDIF
$!
$   MCR NCP DEFINE EXECUTOR ADDRESS 'address'
$!  The old address is an ordinary node now, and still has the name.  There
$!  may be no such entry, so what NCP says of it is not shown.
$   DEFINE/USER_MODE SYS$OUTPUT NL:
$   DEFINE/USER_MODE SYS$ERROR NL:
$   MCR NCP PURGE NODE 'oldaddr' ALL
$   MCR NCP DEFINE NODE 'address' NAME 'name'
$   CALL note "''address' (''name') in place of ''oldaddr'; restarting DECnet on it"
$   MCR NCP SET EXECUTOR STATE OFF
$   tries = 0
$ down:
$   tries = tries + 1
$   WAIT 00:00:02
$   IF F$GETDVI ("_NET0", "MNT") .AND. tries .LT. 30 THEN GOTO down
$   @SYS$MANAGER:STARTNET
$   EXIT
$!
$! The value of the first line of NCP's output with key in it.
$ find:
$   value = ""
$   OPEN/READ/ERROR=find_done ncp 'tmp'
$ find_loop:
$   READ/END_OF_FILE=find_close ncp line
$   IF F$LOCATE (key, line) .EQ. F$LENGTH (line) THEN GOTO find_loop
$   value = F$EDIT (F$ELEMENT (1, "=", line), "TRIM,COMPRESS")
$ find_close:
$   CLOSE ncp
$   DELETE/NOLOG/NOCONFIRM 'tmp';*
$ find_done:
$   RETURN
$!
$ note: SUBROUTINE
$   line = F$TIME () + " " + P1
$   WRITE SYS$OUTPUT "GETADDR: ", P1
$   OPEN/APPEND/ERROR=n_new lg SYS$MANAGER:GETADDR.LOG
$   GOTO n_write
$ n_new:
$   OPEN/WRITE lg SYS$MANAGER:GETADDR.LOG
$ n_write:
$   WRITE lg line
$   CLOSE lg
$   EXIT
$ ENDSUBROUTINE
