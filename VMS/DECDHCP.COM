$! DECDHCP.COM -- give this system its DECnet address from a cppdecnet
$! node's DECDHCP, with nothing else to do:
$!
$!     $ @DECDHCP server-address token [name]
$!     $ @DECDHCP 29.150 4-9F3A6C21B0D4E8F2
$!
$! The token comes from the cppdecnet node's web configuration pages
$! (Config, DECDHCP, select the pool).  The name defaults to this system's
$! DECnet name, or its SCS node name if it has none.
$!
$! What it does:
$!
$!   1. Finds this system's hardware address with NCP, and remembers its
$!      present address.
$!   2. Gives it a temporary address in area 63, at random, and reboots.
$!      DECDHCP answers only a system on such an address.
$!   3. At the next boot (a line it adds to SYS$MANAGER:SYSTARTUP_VMS.COM,
$!      once), it asks the server for an address.  Given one, it defines
$!      it as this system's, with its name, and reboots onto it.  If it is
$!      refused, or cannot reach the server, it puts the old address back
$!      and reboots onto that.
$!
$! What happened is logged in SYS$MANAGER:DECDHCP.LOG.  Run from SYSTEM,
$! or an account with the privileges NCP DEFINE and SHUTDOWN need.  On a
$! system already in area 63 it skips step 2 and asks straight away.
$!
$! Tested on OpenVMS VAX V6.2 (VAXXY, under SIMH).
$!
$   SET NOON
$   state = "SYS$MANAGER:DECDHCP.DAT"
$   log   = "SYS$MANAGER:DECDHCP.LOG"
$   IF P1 .EQS. "RESUME" THEN GOTO resume
$!
$! ---------------------------------------------------------- step 1
$   server = F$EDIT (P1, "TRIM")
$   token  = F$EDIT (P2, "UPCASE,TRIM")
$   name   = F$EDIT (P3, "UPCASE,TRIM")
$   IF server .EQS. "" .OR. token .EQS. "" .OR. F$LOCATE (".", server) .EQ. F$LENGTH (server)
$   THEN
$       WRITE SYS$OUTPUT "Usage: @DECDHCP server-address token [name]"
$       WRITE SYS$OUTPUT "       @DECDHCP 29.150 4-9F3A6C21B0D4E8F2"
$       EXIT
$   ENDIF
$   IF .NOT. F$PRIVILEGE ("SYSPRV,OPER,CMKRNL")
$   THEN
$       WRITE SYS$OUTPUT "DECDHCP needs SYSPRV, OPER and CMKRNL: run it from SYSTEM."
$       EXIT
$   ENDIF
$   GOSUB find_hwaddr
$   IF hw .EQS. ""
$   THEN
$       WRITE SYS$OUTPUT "NCP shows no hardware address for this system's Ethernet line."
$       EXIT
$   ENDIF
$   GOSUB find_executor
$   IF name .EQS. "" THEN name = exename
$   IF name .EQS. "" THEN name = F$EDIT (F$GETSYI ("SCSNODE"), "TRIM,UPCASE")
$   WRITE SYS$OUTPUT "This system is ''hw', to be named ''name'."
$   IF oldaddr .NES. "" THEN WRITE SYS$OUTPUT "Its address now is ''oldaddr'."
$!
$   OPEN/WRITE st 'state'
$   WRITE st server
$   WRITE st token
$   WRITE st name
$   WRITE st hw
$   WRITE st oldaddr
$   CLOSE st
$   GOSUB add_hook
$!
$   IF F$ELEMENT (0, ".", nowaddr) .EQS. "63"
$   THEN
$       WRITE SYS$OUTPUT "Already on a bootstrap address (''nowaddr'): asking now."
$       GOTO ask
$   ENDIF
$!
$! ---------------------------------------------------------- step 2
$!  A temporary address, 63.1 to 63.1023, from the clock.
$   t = F$TIME ()
$   x = F$INTEGER (F$EXTRACT (15, 2, t)) * 6000 + F$INTEGER (F$EXTRACT (18, 2, t)) * 100 -
      + F$INTEGER (F$EXTRACT (21, 2, t))
$   n = x - (x / 1023) * 1023 + 1
$   MCR NCP DEFINE EXECUTOR ADDRESS 63.'n'
$   CALL note "''name' (''hw') going to 63.''n' to ask ''server' for an address"
$   WRITE SYS$OUTPUT "Rebooting on 63.''n'.  It asks ''server' at the next boot, then"
$   WRITE SYS$OUTPUT "reboots again onto the address it is given."
$   @SYS$SYSTEM:SHUTDOWN 0 "DECDHCP: to a bootstrap address" NO NO SOON YES NONE
$   EXIT
$!
$! ---------------------------------------------------------- step 3
$ resume:
$   IF F$SEARCH (state) .EQS. "" THEN EXIT
$   OPEN/READ st 'state'
$   READ st server
$   READ st token
$   READ st name
$   READ st hw
$   READ st oldaddr
$   CLOSE st
$ ask:
$   node = F$INTEGER (F$ELEMENT (0, ".", server)) * 1024 + F$INTEGER (F$ELEMENT (1, ".", server))
$   answer = ""
$   tries = 0
$ try:
$   tries = tries + 1
$   OPEN/READ/WRITE/ERROR=no_link link 'node'::"0=DECDHCP"
$   WRITE/ERROR=no_answer link "REQUEST ''name' ''token' ''hw'"
$   READ/ERROR=no_answer link answer
$   CLOSE link
$   GOTO answered
$ no_answer:
$   CLOSE/NOLOG link
$ no_link:
$   IF tries .GE. 30 THEN GOTO answered
$   WAIT 00:00:10
$   GOTO try
$ answered:
$   IF answer .EQS. "" THEN answer = "ERR no answer from ''server' after ''tries' tries"
$   CALL note "''server' answered: ''answer'"
$   DELETE/NOLOG/NOCONFIRM 'state';*
$   IF F$ELEMENT (0, " ", answer) .EQS. "OK"
$   THEN
$       address = F$ELEMENT (1, " ", answer)
$       MCR NCP DEFINE EXECUTOR ADDRESS 'address'
$       MCR NCP DEFINE NODE 'address' NAME 'name'
$       CALL note "now ''address' (''name'); rebooting onto it"
$       @SYS$SYSTEM:SHUTDOWN 0 "DECDHCP: onto ''address'" NO NO SOON YES NONE
$       EXIT
$   ENDIF
$   IF oldaddr .NES. ""
$   THEN
$       MCR NCP DEFINE EXECUTOR ADDRESS 'oldaddr'
$       CALL note "back to ''oldaddr'; rebooting onto it"
$       @SYS$SYSTEM:SHUTDOWN 0 "DECDHCP: back to ''oldaddr'" NO NO SOON YES NONE
$   ENDIF
$   EXIT
$!
$! ---------------------------------------------------------- helpers
$!
$! The first line's hardware address, from NCP, into hw.
$ find_hwaddr:
$   hw = ""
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
$!
$! The executor: its address now (nowaddr), its permanent one (oldaddr),
$! and its name (exename), from "Executor node = 29.157 (VAXXY)".
$ find_executor:
$   tmp = "SYS$SCRATCH:DECDHCP_NCP.TMP"
$   DEFINE/USER_MODE SYS$OUTPUT 'tmp'
$   MCR NCP SHOW EXECUTOR
$   GOSUB fe_read
$   nowaddr = addr
$   exename = nm
$   DEFINE/USER_MODE SYS$OUTPUT 'tmp'
$   MCR NCP LIST EXECUTOR
$   GOSUB fe_read
$   oldaddr = addr
$   RETURN
$ fe_read:
$   addr = ""
$   nm = ""
$   OPEN/READ/ERROR=fe_done ncp 'tmp'
$ fe_loop:
$   READ/END_OF_FILE=fe_close ncp line
$   IF F$LOCATE ("Executor node", line) .EQ. F$LENGTH (line) THEN GOTO fe_loop
$   rest = F$EDIT (F$ELEMENT (1, "=", line), "TRIM,COMPRESS")
$   addr = F$ELEMENT (0, " ", rest)
$   nm = F$ELEMENT (1, " ", rest) - "(" - ")"
$   IF nm .EQS. " " THEN nm = ""
$ fe_close:
$   CLOSE ncp
$   DELETE/NOLOG/NOCONFIRM 'tmp';*
$ fe_done:
$   RETURN
$!
$! Make the site startup run this again at boot, while there is a request
$! in hand: one line before its last EXIT, added once.
$ add_hook:
$   startup = F$SEARCH ("SYS$MANAGER:SYSTARTUP_VMS.COM")
$   IF startup .EQS. "" THEN startup = F$SEARCH ("SYS$MANAGER:SYSTARTUP_V5.COM")
$   IF startup .EQS. ""
$   THEN
$       WRITE SYS$OUTPUT "No SYSTARTUP_VMS.COM to resume from: run @DECDHCP RESUME after the reboot."
$       RETURN
$   ENDIF
$   hook = "$ IF F$SEARCH(""SYS$MANAGER:DECDHCP.DAT"") .NES. """" THEN @SYS$MANAGER:DECDHCP RESUME"
$   exits = 0
$   OPEN/READ su 'startup'
$ ah_count:
$   READ/END_OF_FILE=ah_counted su line
$   IF F$LOCATE ("DECDHCP RESUME", line) .LT. F$LENGTH (line)
$   THEN
$       CLOSE su
$       RETURN
$   ENDIF
$   IF F$EDIT (line, "COLLAPSE,UPCASE") .EQS. "$EXIT" THEN exits = exits + 1
$   GOTO ah_count
$ ah_counted:
$   CLOSE su
$   newname = F$PARSE (startup,,, "DEVICE") + F$PARSE (startup,,, "DIRECTORY") -
            + F$PARSE (startup,,, "NAME") + F$PARSE (startup,,, "TYPE")
$   OPEN/READ su 'startup'
$   OPEN/WRITE nu 'newname'
$   seen = 0
$ ah_copy:
$   READ/END_OF_FILE=ah_end su line
$   IF F$EDIT (line, "COLLAPSE,UPCASE") .EQS. "$EXIT"
$   THEN
$       seen = seen + 1
$       IF seen .EQ. exits THEN WRITE nu hook
$   ENDIF
$   WRITE nu line
$   GOTO ah_copy
$ ah_end:
$   IF exits .EQ. 0 THEN WRITE nu hook
$   CLOSE su
$   CLOSE nu
$   WRITE SYS$OUTPUT "Added a line to ''newname' to carry on after the reboot."
$   RETURN
$!
$! A line in the log, and on the terminal (the console, at startup).
$ note: SUBROUTINE
$   line = F$TIME () + " " + P1
$   WRITE SYS$OUTPUT "DECDHCP: ", P1
$   OPEN/APPEND/ERROR=n_new lg SYS$MANAGER:DECDHCP.LOG
$   GOTO n_write
$ n_new:
$   OPEN/WRITE lg SYS$MANAGER:DECDHCP.LOG
$ n_write:
$   WRITE lg line
$   CLOSE lg
$   EXIT
$ ENDSUBROUTINE
