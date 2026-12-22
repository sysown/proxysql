------------------------------ MODULE EpollNet ------------------------------
(***************************************************************************)
(* Network activity of one session in epoll mode (PR #6939): a client      *)
(* stream and a backend stream, the kernel socket buffers, the user-space  *)
(* queues, and the event masks.                                            *)
(*                                                                         *)
(*   lib/Base_Thread.cpp        configure_pollout,                         *)
(*                              set_backend_to_be_skipped_if_frontend_is_slow *)
(*   lib/mysql_data_stream.cpp  set_pollout, remove_pollout                *)
(*   lib/MySQL_Thread.cpp       run_epoll, process_data_on_data_stream     *)
(*   lib/MySQL_Session.cpp      handler (deferred client packets, #5930)   *)
(*   lib/Base_Thread_Epoll.cpp  epoll_touched_pass (masks of TOUCHED       *)
(*                              sessions only), epoll_timers               *)
(*   lib/Worker_Reactor.cpp     set_want (widen now), filter_event         *)
(*                              (narrow on the first unwanted event)       *)
(*                                                                         *)
(* poll() mode recomputes the mask of every stream in every iteration.     *)
(* epoll mode recomputes the masks of a session only when it was touched,  *)
(* and the kernel is level triggered.  The model has no maintenance sweep  *)
(* on purpose: a wake-up that only the sweep would deliver is a violation. *)
(***************************************************************************)
EXTENDS Naturals, TLC

CONSTANTS
  MaxTime,
  MaxReq,      \* requests the client sends in a run
  QMax,        \* capacity of each queue in the model
  Thresh,      \* client output at which the backend is not read (frontend slow)
  PT,          \* length of a throttle pause
  Throttle,    \* TRUE: writing to the client can pause the session
  Variant      \* "pr" | "no_touch_on_event" | "event_stream_only" | "no_pause_timer"

VARIABLES
  now, pc, tWait,
  status, sent, cIn, psIn, cOut, cW, bIn, bLeft, pauseUntil,
  cWant, bWant, cKern, bKern,         \* published masks, kernel masks
  cRev, bRev,                         \* revents of this iteration
  rdy, touched, toProc, heapKey, wm

vars == <<now, pc, tWait, status, sent, cIn, psIn, cOut, cW, bIn, bLeft, pauseUntil,
          cWant, bWant, cKern, bKern, cRev, bRev, rdy, touched, toProc, heapKey, wm>>

Min(a, b) == IF a < b THEN a ELSE b
paused    == pauseUntil > now

\* MySQL_Session::client_pkts_must_be_deferred(): a command is in flight.
Deferring == status = "PROC" /\ psIn > 0

\* configure_pollout() for the client stream.
FreshC ==
  IF paused THEN {}                                             \* remove_pollout()
  ELSE (IF Deferring \/ cOut >= Thresh THEN {} ELSE {"IN"})     \* set_pollout()
       \cup (IF cOut > 0 THEN {"OUT"} ELSE {})
\* configure_pollout() for the backend stream.
FreshB ==
  IF paused /\ Throttle THEN {}
  ELSE IF cOut >= Thresh THEN {}                                \* frontend is slow
  ELSE {"IN"}

\* What the kernel reports for each socket (level triggered).
KevC == ((IF cIn > 0 THEN {"IN"} ELSE {}) \cup (IF cW THEN {"OUT"} ELSE {})) \cap cKern
KevB == (IF bIn > 0 THEN {"IN"} ELSE {}) \cap bKern

-----------------------------------------------------------------------------
Init ==
  /\ now = 0 /\ pc = "touched" /\ tWait = 0
  /\ status = "WCD" /\ sent = 0 /\ cIn = 0 /\ psIn = 0 /\ cOut = 0 /\ cW = TRUE
  /\ bIn = 0 /\ bLeft = 0 /\ pauseUntil = 0
  /\ cWant = {} /\ bWant = {} /\ cKern = {} /\ bKern = {}
  /\ cRev = {} /\ bRev = {}
  /\ rdy = FALSE /\ touched = TRUE /\ toProc = 0 /\ heapKey = 0 /\ wm = 0

(* (2) TOUCHED pass: masks and deadline of a touched session.               *)
TouchedPass ==
  /\ pc = "touched" /\ pc' = "wait" /\ tWait' = now
  /\ IF touched
     THEN LET fc == IF Variant = "event_stream_only" /\ cRev = {} /\ bRev # {} THEN cWant ELSE FreshC
              fb == IF Variant = "event_stream_only" /\ bRev = {} /\ cRev # {} THEN bWant ELSE FreshB
              k  == IF Variant = "no_pause_timer" THEN 0
                    ELSE IF pauseUntil # 0 /\ pauseUntil > wm THEN pauseUntil ELSE 0
          IN /\ toProc' = IF rdy THEN toProc ELSE 0
             /\ cWant' = fc /\ bWant' = fb
             /\ cKern' = IF fc \subseteq cKern THEN cKern ELSE fc       \* set_want(): MOD only to widen
             /\ bKern' = IF fb \subseteq bKern THEN bKern ELSE fb
             /\ heapKey' = IF k = 0 THEN heapKey
                           ELSE IF heapKey = 0 \/ k < heapKey THEN k ELSE heapKey
             /\ touched' = FALSE
     ELSE UNCHANGED <<toProc, cWant, bWant, cKern, bKern, heapKey, touched>>
  /\ cRev' = {} /\ bRev' = {}
  /\ UNCHANGED <<now, status, sent, cIn, psIn, cOut, cW, bIn, bLeft, pauseUntil, rdy, wm>>

Quiet == KevC = {} /\ KevB = {} /\ ~rdy /\ ~(heapKey # 0 /\ heapKey <= now)

Tick ==
  /\ pc = "wait" /\ Quiet /\ now < MaxTime
  /\ now' = now + 1
  /\ UNCHANGED <<pc, tWait, status, sent, cIn, psIn, cOut, cW, bIn, bLeft, pauseUntil,
                 cWant, bWant, cKern, bKern, cRev, bRev, rdy, touched, toProc, heapKey, wm>>

ClientSend ==
  /\ pc = "wait" /\ sent < MaxReq /\ cIn < QMax
  /\ cIn' = cIn + 1 /\ sent' = sent + 1
  /\ UNCHANGED <<now, pc, tWait, status, psIn, cOut, cW, bIn, bLeft, pauseUntil,
                 cWant, bWant, cKern, bKern, cRev, bRev, rdy, touched, toProc, heapKey, wm>>

ClientReads ==            \* the client drains its socket: ours becomes writable again
  /\ pc = "wait" /\ ~cW
  /\ cW' = TRUE
  /\ UNCHANGED <<now, pc, tWait, status, sent, cIn, psIn, cOut, bIn, bLeft, pauseUntil,
                 cWant, bWant, cKern, bKern, cRev, bRev, rdy, touched, toProc, heapKey, wm>>

BackendChunk ==
  /\ pc = "wait" /\ status = "PROC" /\ bLeft > 0 /\ bIn < QMax
  /\ bIn' = bIn + 1 /\ bLeft' = bLeft - 1
  /\ UNCHANGED <<now, pc, tWait, status, sent, cIn, psIn, cOut, cW, pauseUntil,
                 cWant, bWant, cKern, bKern, cRev, bRev, rdy, touched, toProc, heapKey, wm>>

(* epoll_wait() returns; resolve + filter_event() for both streams.          *)
WaitReturn ==
  /\ pc = "wait" /\ ~Quiet
  /\ cRev' = KevC \cap cWant /\ bRev' = KevB \cap bWant
  /\ cKern' = IF ~(KevC \subseteq cWant) THEN cWant ELSE cKern       \* lazy narrowing
  /\ bKern' = IF ~(KevB \subseteq bWant) THEN bWant ELSE bKern
  /\ pc' = "dispatch"
  /\ UNCHANGED <<now, tWait, status, sent, cIn, psIn, cOut, cW, bIn, bLeft, pauseUntil,
                 cWant, bWant, rdy, touched, toProc, heapKey, wm>>

(* (3) dispatch: process_data_on_data_stream() then mark_ready().            *)
Dispatch ==
  /\ pc = "dispatch" /\ pc' = "timers"
  /\ LET moved == IF "IN" \in cRev THEN Min(cIn, QMax - psIn) ELSE 0
     IN /\ cIn' = cIn - moved /\ psIn' = psIn + moved
        /\ IF "OUT" \in cRev /\ cOut > 0
           THEN \E k \in 1..cOut, full \in BOOLEAN :
                  /\ cOut' = cOut - k
                  /\ cW' = (IF k < cOut THEN FALSE ELSE ~full)       \* a short write fills the socket
           ELSE UNCHANGED <<cOut, cW>>
  /\ IF cRev # {} \/ bRev # {}
     THEN /\ toProc' = 1 /\ rdy' = TRUE
          /\ touched' = (IF Variant = "no_touch_on_event" THEN touched ELSE TRUE)
     ELSE UNCHANGED <<toProc, rdy, touched>>
  /\ UNCHANGED <<now, tWait, status, sent, bIn, bLeft, pauseUntil,
                 cWant, bWant, cKern, bKern, cRev, bRev, heapKey, wm>>

(* (4) epoll_timers()                                                        *)
Timers ==
  /\ pc = "timers" /\ pc' = "ready"
  /\ IF heapKey # 0 /\ heapKey <= now
     THEN /\ heapKey' = 0 /\ wm' = now /\ touched' = TRUE
          /\ IF pauseUntil # 0 /\ now >= pauseUntil
             THEN toProc' = 1 /\ rdy' = TRUE
             ELSE UNCHANGED <<toProc, rdy>>
     ELSE UNCHANGED <<heapKey, wm, touched, toProc, rdy>>
  /\ UNCHANGED <<now, tWait, status, sent, cIn, psIn, cOut, cW, bIn, bLeft, pauseUntil,
                 cWant, bWant, cKern, bKern, cRev, bRev>>

(* (6) READY pass: the session handler.                                      *)
\* Result data read from the backend goes to the client queue.
AfterBackend(st, bi, co) ==
  IF st = "PROC" /\ "IN" \in bRev
  THEN LET m == Min(bi, QMax - co) IN
       [st |-> IF bi - m = 0 /\ bLeft = 0 THEN "WCD" ELSE "PROC", bi |-> bi - m, co |-> co + m]
  ELSE [st |-> st, bi |-> bi, co |-> co]

Ready ==
  /\ pc = "ready" /\ pc' = "touched"
  /\ IF rdy
     THEN /\ rdy' = FALSE /\ wm' = now /\ touched' = TRUE
          /\ IF toProc = 1 /\ pauseUntil <= now
             THEN LET a == AfterBackend(status, bIn, cOut) IN
                  \E nb \in 1..2, k \in 0..QMax, full \in BOOLEAN, pause \in BOOLEAN :
                    \* handler(): a deferred or new client packet starts the next command
                    LET start == a.st = "WCD" /\ psIn > 0
                        st2   == IF start THEN "PROC" ELSE a.st
                        \* writeout(): try to send to the client at once
                        w     == IF cW THEN Min(k, a.co) ELSE 0
                        co2   == a.co - w
                    IN /\ (cW /\ a.co > 0 => k >= 1)
                       /\ (~(cW /\ a.co > 0) => k = 0 /\ ~full)
                       /\ (pause => Throttle /\ w > 0)
                       /\ (~start => nb = 1)
                       /\ status' = st2
                       /\ psIn' = IF start THEN psIn - 1 ELSE psIn
                       /\ bLeft' = IF start THEN nb ELSE bLeft
                       /\ bIn' = a.bi /\ cOut' = co2
                       /\ cW' = IF w = 0 THEN cW ELSE IF w < a.co THEN FALSE ELSE ~full
                       /\ pauseUntil' = IF pause THEN now + PT ELSE 0
             ELSE UNCHANGED <<status, psIn, bLeft, bIn, cOut, cW, pauseUntil>>
     ELSE UNCHANGED <<rdy, wm, touched, status, psIn, bLeft, bIn, cOut, cW, pauseUntil>>
  /\ UNCHANGED <<now, tWait, sent, cIn, cWant, bWant, cKern, bKern, cRev, bRev, toProc, heapKey>>

Next == TouchedPass \/ Tick \/ ClientSend \/ ClientReads \/ BackendChunk \/ WaitReturn
        \/ Dispatch \/ Timers \/ Ready

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
AtWait == pc = "wait"

\* V1 of the DEBUG verifier, at every wait instead of sampled: the published mask is
\* what a full scan (the poll loop) would compute.
MaskFresh == (AtWait /\ now = tWait) => (cWant = FreshC /\ bWant = FreshB)

\* The kernel is asked for at least what is wanted.
KernelCovers == AtWait => (cWant \subseteq cKern /\ bWant \subseteq bKern)

\* Something the poll loop would act on in its next iteration ...
Work ==
  \/ cIn > 0 /\ "IN" \in FreshC                        \* a request to read
  \/ cOut > 0 /\ cW /\ "OUT" \in FreshC                \* output the client can take
  \/ bIn > 0 /\ "IN" \in FreshB                        \* result data to read
  \/ pauseUntil # 0 /\ pauseUntil <= now               \* a pause that ended
\* ... wakes the thread at once here too.
Wakes ==
  \/ rdy
  \/ KevC \cap cWant # {} \/ KevB \cap bWant # {}
  \/ heapKey # 0 /\ heapKey <= now
NoStall == AtWait /\ Work => Wakes

\* A client packet that can be executed is not left waiting for an event.
NoStrandedPacket == AtWait /\ status = "WCD" /\ psIn > 0 /\ ~paused => rdy

\* A pause in the future has a timer.
PauseHasTimer == AtWait /\ paused => (heapKey # 0 /\ heapKey <= pauseUntil)
=============================================================================
