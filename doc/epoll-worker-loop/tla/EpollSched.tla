---------------------------- MODULE EpollSched ----------------------------
(***************************************************************************)
(* One session of a worker thread in epoll mode (PR #6939).                *)
(*                                                                         *)
(* Models the implicit state machine spread over                           *)
(*   lib/Base_Thread_Epoll.cpp   epoll_touched_pass, epoll_timers,         *)
(*                               epoll_sweep, epoll_ready_next,            *)
(*                               epoll_touch_all, epoll_state_build        *)
(*   include/Worker_Epoll_State.h  mark_ready / touch / enqueue_ready      *)
(*   lib/MySQL_Thread.cpp        run_epoll (order of the phases)           *)
(*                                                                         *)
(* A session is READY, TOUCHED, ACTIVE or PARKED, has at most one key in   *)
(* the deadline heap, and a watermark below which deadlines are ignored.   *)
(* PARKED sessions are not swept: only an fd event or their heap key can   *)
(* wake them.  The model checks that every pending deadline is covered     *)
(* when the thread blocks in epoll_wait().                                 *)
(*                                                                         *)
(* Time unit: one tick.  wait_timeout T: a session idle for more than T    *)
(* is closed (sess_time/1000 > wait_timeout), so its deadline is           *)
(* last + T + 1.                                                           *)
(***************************************************************************)
EXTENDS Naturals, TLC

CONSTANTS
  C0,          \* time at which the thread enters epoll mode
  MaxTime,     \* horizon
  SW,          \* maintenance interval (1 s in the code)
  Timeouts,    \* values wait_timeout can take
  QT, PT,      \* query timeout and pause lengths
  MaxChanges,  \* how many times an admin changes wait_timeout
  EntryMargin, \* ticks left before the wait_timeout of an idle session when the thread enters epoll mode
  Jitter,      \* TRUE: curtime can advance by a tick between two samples
  AnyRelease,  \* TRUE: a session may drop its backend on any run (not only a swept one)
  FixRefresh,  \* TRUE: epoll_touch_all() also resets the watermark
  IdleFix,     \* "none": PR code; "bypass": idle deadline ignores the watermark;
               \* "idlewm": idle deadline has its own watermark, moved only by a timer fire
  StaleTrx,    \* TRUE: the maintenance check declines to kill (active_transactions > 0)
  FireFix      \* TRUE: a timer fire moves the idle watermark only if it found the session PARKED;
               \* FALSE: every fire moves it, also one that did not evaluate the idle deadline

VARIABLES
  now, pc, lastMaint, maint, pipe, wakeAt,
  Tg, Tw, dirty, nch,                       \* global value, worker copy, version changed
  open, status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf, toProc, killed,
  sockIn, beIn,                             \* unread bytes on the client / backend socket
  rdy, touched, active, heapKey, wm, wmI, lastFired, lfIdle,
  ev,                                       \* ghost: the `last` for which a fire evaluated the PARKED idle deadline
  fires,                                    \* ghost: timer fires since time last advanced
  v6                                        \* ghost: a deadline value fired twice (verifier V6)

sess  == <<open, status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf, toProc, killed>>
eng   == <<rdy, touched, active, heapKey, wm, wmI, lastFired, lfIdle, ev, v6, fires>>
conf  == <<Tg, Tw, dirty, nch>>
loop  == <<lastMaint, maint, pipe, wakeAt>>
socks == <<sockIn, beIn>>
vars  == <<now, pc, loop, conf, sess, socks, eng>>

Min(S) == CHOOSE x \in S : \A y \in S : x <= y
MaxT   == CHOOSE x \in Timeouts : \A y \in Timeouts : y <= x

IdleTime == IF status = "WCD" /\ now > last THEN now - last ELSE 0

\* Base_Thread::epoll_parked(), reduced to the inputs the model has.
Parked(r, tp) ==
  /\ status = "WCD" /\ ~killed /\ ~r
  /\ ~(pauseUntil > now) /\ tp = 0
  /\ ~hasBe /\ ~inBuf

-----------------------------------------------------------------------------
(* Entry into epoll mode: epoll_state_build() marks every session READY     *)
(* with to_process = 1 and watermark 0.  The poll loop has just run its     *)
(* maintenance check at C0, so no session is past its wait_timeout.         *)
Init ==
  /\ now = C0 /\ pc = "touched" /\ lastMaint = C0 /\ maint = FALSE
  /\ pipe = FALSE /\ wakeAt = 0
  /\ Tg \in Timeouts /\ Tw = Tg /\ dirty = FALSE /\ nch = 0
  /\ open = TRUE /\ killed = FALSE /\ inBuf = FALSE
  /\ sockIn = FALSE /\ beIn = FALSE
  /\ \/ /\ status = "WCD" /\ inflight = FALSE /\ waitUntil = 0 /\ pauseUntil = 0
        /\ hasBe \in BOOLEAN
        /\ last \in (C0 - Tw + EntryMargin)..C0
     \/ /\ status = "PROC" /\ inflight = TRUE /\ hasBe = TRUE /\ pauseUntil = 0
        /\ waitUntil \in {0} \cup ((C0 + 1)..(C0 + QT))
        /\ last = C0
     \/ /\ status = "PROC" /\ inflight = FALSE /\ hasBe = FALSE /\ waitUntil = 0
        /\ pauseUntil \in (C0 + 1)..(C0 + PT)
        /\ last = C0
  /\ rdy = TRUE /\ touched = TRUE /\ toProc = 1
  /\ active = FALSE /\ heapKey = 0 /\ wm = 0 /\ wmI = 0 /\ ev = 99 /\ lastFired = 0 /\ lfIdle = FALSE /\ v6 = FALSE /\ fires = 0

-----------------------------------------------------------------------------
(* (2) TOUCHED pass, then epoll_compute_ttw()                               *)
TouchedPass ==
  /\ pc = "touched"
  /\ IF open /\ touched
     THEN LET tp     == IF rdy THEN toProc ELSE 0           \* (g)
              rdy2   == rdy \/ killed                        \* (d)
              parked == Parked(rdy2, tp)                     \* (f)
              idleD  == last + Tw + 1
              timed  == {c \in ((IF inflight /\ waitUntil # 0 THEN {waitUntil} ELSE {})
                                \cup (IF pauseUntil # 0 THEN {pauseUntil} ELSE {})) : c > wm}
              idle   == IF ~parked THEN {}
                        ELSE IF IdleFix = "bypass" THEN {idleD}
                        ELSE IF IdleFix = "idlewm" THEN {c \in {idleD} : c > wmI}
                        ELSE {c \in {idleD} : c > wm}
              cands  == timed \cup idle
          IN /\ toProc' = tp /\ rdy' = rdy2 /\ touched' = FALSE
             /\ active' = ~parked
             /\ heapKey' = IF cands = {} THEN heapKey
                           ELSE IF heapKey = 0 \/ Min(cands) < heapKey THEN Min(cands)
                           ELSE heapKey                       \* update_if_earlier()
     ELSE UNCHANGED <<toProc, rdy, touched, active, heapKey>>
  /\ wakeAt' = IF rdy' THEN now
               ELSE Min({lastMaint + SW + 1} \cup (IF heapKey' # 0 THEN {heapKey'} ELSE {}))
  /\ pc' = "wait"
  /\ UNCHANGED <<now, lastMaint, maint, pipe, conf, socks, wm, wmI, ev, lastFired, lfIdle, v6, fires,
                 open, status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf, killed>>

(* While the thread waits: time passes and the outside world acts.          *)
Tick ==
  /\ pc = "wait" /\ now < wakeAt /\ ~(sockIn \/ beIn \/ pipe)
  /\ now' = now + 1 /\ fires' = 0
  /\ UNCHANGED <<pc, loop, conf, sess, socks, rdy, touched, active, heapKey, wm, wmI, ev, lastFired, lfIdle, v6>>

ClientSend ==
  /\ pc = "wait" /\ open /\ status = "WCD" /\ ~sockIn /\ ~inBuf
  /\ sockIn' = TRUE
  /\ UNCHANGED <<now, pc, loop, conf, sess, beIn, eng>>

BackendReply ==
  /\ pc = "wait" /\ open /\ inflight /\ ~beIn
  /\ beIn' = TRUE
  /\ UNCHANGED <<now, pc, loop, conf, sess, sockIn, eng>>

ChangeTimeout ==          \* SET mysql-wait_timeout; LOAD MYSQL VARIABLES TO RUNTIME
  /\ pc = "wait" /\ nch < MaxChanges
  /\ \E t \in Timeouts \ {Tg} : Tg' = t
  /\ dirty' = TRUE /\ nch' = nch + 1
  /\ UNCHANGED <<now, pc, loop, Tw, sess, socks, eng>>

AdminKill ==              \* kill_session(): pipe byte, then mark_ready() under the mutex
  /\ pc = "wait" /\ open /\ ~killed
  /\ killed' = TRUE /\ rdy' = TRUE /\ touched' = TRUE /\ pipe' = TRUE
  /\ UNCHANGED <<now, pc, lastMaint, maint, wakeAt, conf, socks,
                 open, status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf, toProc,
                 active, heapKey, wm, wmI, ev, lastFired, lfIdle, v6, fires>>

WaitReturn ==
  /\ pc = "wait" /\ (now >= wakeAt \/ sockIn \/ beIn \/ pipe)
  /\ \E j \in (IF Jitter THEN {0, 1} ELSE {0}) :
       /\ now' = now + j /\ fires' = (IF j = 1 THEN 0 ELSE fires)
       /\ maint' = (now' > lastMaint + SW)
       /\ lastMaint' = IF maint' THEN now' ELSE lastMaint
  /\ pc' = "refresh"
  /\ UNCHANGED <<pipe, wakeAt, conf, sess, socks, rdy, touched, active, heapKey, wm, wmI, ev, lastFired, lfIdle, v6>>

(* refresh_variables() + epoll_touch_all()                                  *)
Refresh ==
  /\ pc = "refresh" /\ pc' = "dispatch"
  /\ IF dirty
     THEN /\ Tw' = Tg /\ dirty' = FALSE
          /\ IF open
             THEN /\ heapKey' = 0 /\ touched' = TRUE
                  /\ IF FixRefresh THEN wm' = 0 /\ wmI' = 0 /\ ev' = 99 /\ lastFired' = 0 /\ lfIdle' = FALSE
                                   ELSE UNCHANGED <<wm, wmI, ev, lastFired, lfIdle>>
             ELSE UNCHANGED <<heapKey, touched, wm, wmI, ev, lastFired, lfIdle>>
     ELSE UNCHANGED <<Tw, dirty, heapKey, touched, wm, wmI, ev, lastFired, lfIdle>>
  /\ UNCHANGED <<now, loop, Tg, nch, sess, socks, rdy, active, v6, fires>>

(* (3) dispatch of the reported entries                                     *)
Dispatch ==
  /\ pc = "dispatch" /\ pc' = "timers" /\ pipe' = FALSE
  /\ IF open /\ (sockIn \/ beIn)
     THEN /\ toProc' = 1 /\ rdy' = TRUE /\ touched' = TRUE
          /\ IF sockIn THEN sockIn' = FALSE /\ inBuf' = TRUE /\ last' = now
                       ELSE UNCHANGED <<sockIn, inBuf, last>>
     ELSE UNCHANGED <<toProc, rdy, touched, sockIn, inBuf, last>>
  /\ UNCHANGED <<now, lastMaint, maint, wakeAt, conf, beIn,
                 open, status, hasBe, inflight, waitUntil, pauseUntil, killed,
                 active, heapKey, wm, wmI, ev, lastFired, lfIdle, v6, fires>>

(* (4) epoll_timers()                                                       *)
Timers ==
  /\ pc = "timers" /\ pc' = (IF maint THEN "sweep" ELSE "ready")
  /\ IF open /\ heapKey # 0 /\ heapKey <= now
     THEN LET dueT  == \/ (waitUntil # 0 /\ inflight /\ now >= waitUntil)
                       \/ (pauseUntil # 0 /\ now >= pauseUntil)
              idleX == ~active /\ IdleTime > Tw       \* PARKED idle deadline
              due   == dueT \/ idleX
          \* V6: a value fires once. Not a repeat: it fired while ACTIVE, which did not
          \* evaluate the idle deadline, and fires again now that the session is PARKED.
          IN /\ v6' = (v6 \/ (lastFired = heapKey /\ (lfIdle \/ active)))
             /\ lastFired' = heapKey /\ lfIdle' = ~active /\ wm' = now /\ heapKey' = 0
             /\ wmI' = (IF active /\ FireFix THEN wmI ELSE now)
             /\ ev' = (IF active THEN ev ELSE last)
             /\ fires' = fires + 1
             /\ killed' = (killed \/ (idleX /\ ~StaleTrx))
             /\ toProc' = IF due THEN 1 ELSE toProc
             /\ rdy' = (rdy \/ due)
             /\ touched' = TRUE
     ELSE UNCHANGED <<v6, lastFired, lfIdle, wm, wmI, ev, fires, heapKey, killed, toProc, rdy, touched>>
  /\ UNCHANGED <<now, loop, conf, socks, active,
                 open, status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf>>

(* (5) epoll_sweep(): ACTIVE sessions only                                  *)
Sweep ==
  /\ pc = "sweep" /\ pc' = "ready"
  /\ IF open /\ active
     THEN /\ killed' = (killed \/ (IdleTime > Tw /\ ~StaleTrx))
          /\ toProc' = 1 /\ rdy' = TRUE /\ touched' = TRUE
     ELSE UNCHANGED <<killed, toProc, rdy, touched>>
  /\ UNCHANGED <<now, loop, conf, socks, active, heapKey, wm, wmI, ev, lastFired, lfIdle, v6, fires,
                 open, status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf>>

-----------------------------------------------------------------------------
(* The session handler.  Each disjunct names the code path it stands for.   *)
ToBackend ==
  /\ status' = "PROC" /\ hasBe' = TRUE /\ inflight' = TRUE /\ beIn' = FALSE
  /\ waitUntil' \in {0, now + QT}
  /\ UNCHANGED <<last, killed>>

Handler ==
  IF status = "WCD" /\ inBuf
  THEN /\ inBuf' = FALSE /\ pauseUntil' = 0
       /\ \/ /\ last' = now                                 \* answered by the proxy
             /\ UNCHANGED <<status, hasBe, inflight, waitUntil, beIn, killed>>
          \/ ToBackend                                      \* query sent to a backend
  ELSE IF status = "WCD" /\ ~inBuf /\ hasBe
  THEN /\ \/ UNCHANGED hasBe                                \* nothing to do
          \/ (AnyRelease \/ maint) /\ hasBe' = FALSE        \* multiplexing re-enabled
       /\ UNCHANGED <<status, inflight, waitUntil, pauseUntil, last, inBuf, beIn, killed>>
  ELSE IF status = "PROC" /\ inflight /\ beIn
  THEN /\ beIn' = FALSE /\ inflight' = FALSE /\ waitUntil' = 0  \* result to the client
       /\ status' = "WCD" /\ last' = now /\ hasBe' \in BOOLEAN
       /\ UNCHANGED <<pauseUntil, inBuf, killed>>
  ELSE IF status = "PROC" /\ inflight /\ waitUntil # 0 /\ now >= waitUntil
  THEN /\ inflight' = FALSE /\ waitUntil' = 0 /\ hasBe' = FALSE  \* query timeout
       /\ status' = "WCD" /\ last' = now
       /\ UNCHANGED <<pauseUntil, inBuf, beIn, killed>>
  ELSE IF status = "PROC" /\ ~inflight
  THEN /\ pauseUntil' = 0 /\ inBuf' = inBuf                  \* a pause ended
       /\ \/ ToBackend
          \/ /\ status' = "WCD" /\ last' = now /\ hasBe' = FALSE   \* error to the client
             /\ UNCHANGED <<inflight, waitUntil, beIn, killed>>
  ELSE UNCHANGED <<status, hasBe, inflight, waitUntil, pauseUntil, last, inBuf, beIn, killed>>

\* The handler may also decide to pause the session (connect retry delay, throttling).
Pause ==
  /\ status = "WCD" /\ inBuf
  /\ inBuf' = FALSE /\ status' = "PROC" /\ pauseUntil' = now + PT
  /\ UNCHANGED <<hasBe, inflight, waitUntil, last, beIn, killed>>

Close ==
  /\ open' = FALSE /\ status' = "WCD" /\ hasBe' = FALSE /\ inflight' = FALSE
  /\ waitUntil' = 0 /\ pauseUntil' = 0 /\ last' = 0 /\ inBuf' = FALSE /\ toProc' = 0
  /\ killed' = FALSE /\ sockIn' = FALSE /\ beIn' = FALSE
  /\ rdy' = FALSE /\ touched' = FALSE /\ active' = FALSE /\ heapKey' = 0
  /\ wm' = 0 /\ wmI' = 0 /\ ev' = 99 /\ lastFired' = 0 /\ lfIdle' = FALSE /\ fires' = 0

(* (6) READY pass: epoll_ready_next() and the per-session body              *)
Ready ==
  /\ pc = "ready" /\ pc' = "touched"
  /\ IF open /\ rdy
     THEN IF killed
          THEN Close /\ UNCHANGED v6
          ELSE /\ rdy' = FALSE /\ wm' = now /\ touched' = TRUE
               /\ UNCHANGED <<open, toProc, sockIn, active, heapKey, wmI, ev, lastFired, lfIdle, v6, fires>>
               /\ IF toProc = 1 /\ pauseUntil <= now
                  THEN Handler \/ Pause
                  ELSE UNCHANGED <<status, hasBe, inflight, waitUntil, pauseUntil, last,
                                   inBuf, beIn, killed>>
     ELSE UNCHANGED <<sess, socks, eng>>
  /\ UNCHANGED <<now, loop, conf>>

Next == TouchedPass \/ Tick \/ ClientSend \/ BackendReply \/ ChangeTimeout \/ AdminKill
        \/ WaitReturn \/ Refresh \/ Dispatch \/ Timers \/ Sweep \/ Ready

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
Horizon == now <= MaxTime

AtWait == pc = "wait" /\ open

\* The thread wakes no later than deadline D (or at once if D has passed).
Covered(D) == rdy \/ (heapKey # 0 /\ (heapKey <= D \/ heapKey <= now))

\* A PARKED session is not swept: its wait_timeout needs a heap key.
IdleCovered  == AtWait /\ Parked(rdy, toProc) /\ ~StaleTrx => Covered(last + Tw + 1)
\* The same without the exception for a declined close: a PARKED session whose idle deadline
\* no fire has evaluated for its current `last` still has that deadline ahead of it.
IdleEvaluated == AtWait /\ Parked(rdy, toProc) /\ ev # last => Covered(last + Tw + 1)
PauseCovered == AtWait /\ pauseUntil # 0 => Covered(pauseUntil)
QueryCovered == AtWait /\ inflight /\ waitUntil # 0 => Covered(waitUntil)
\* A session that is not PARKED must be on the ACTIVE list, which the sweep visits.
SweepCovers  == AtWait /\ ~Parked(rdy, toProc) => (active \/ rdy)
\* Input already read from the client is not left without a wake-up.
InputCovered == AtWait /\ inBuf => (rdy \/ pauseUntil # 0)
\* Verifier V6 of the DEBUG build.
FireOnce     == ~v6
\* End to end: no client stays idle much longer than the largest wait_timeout.
IdleBound    == open /\ status = "WCD" /\ ~hasBe /\ ~StaleTrx => now - last <= MaxT + SW + 3
\* The timers do not fire again and again without time passing (a busy loop).
NoSpin       == fires <= 2
=============================================================================
