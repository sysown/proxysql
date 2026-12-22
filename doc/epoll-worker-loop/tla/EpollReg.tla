----------------------------- MODULE EpollReg -----------------------------
(***************************************************************************)
(* The fd registration machine of one worker thread in epoll mode          *)
(* (PR #6939): poll array entries, reactor slots and the kernel interest   *)
(* list.                                                                   *)
(*                                                                         *)
(*   lib/ProxySQL_Poll.cpp   add, remove_index_fast, update_fd_at_index,   *)
(*                           epoll_attach / install / flush_attach /       *)
(*                           detach / connect_step / publish /             *)
(*                           wait_ready / ready_index                      *)
(*   lib/Worker_Reactor.cpp  reserve, install, set_want, remove, forget,   *)
(*                           handover, resolve, filter_event               *)
(*                                                                         *)
(* The kernel keys a registration by (open file, fd number), reports the   *)
(* token stored with it, and drops it when the file is closed.  The code   *)
(* addresses the kernel by fd NUMBER only.  Numbers are reused, by this    *)
(* thread and by others, and the client libraries close and reopen the     *)
(* socket of a connecting backend on their own.                            *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, Sequences, TLC

CONSTANTS
  NFd,          \* fd numbers 1..NFd
  NSlot,        \* reactor slots
  MaxLen,       \* entries of the poll array
  MaxFiles,     \* sockets this thread opens in a run
  MaxGen,       \* bound on slot generations
  HookMode,     \* "always": PR code; "onchange": hook only when the number changed; "never"
  AllowGap,     \* TRUE: a socket may be closed while its entry stays in the array
  AllowFork,    \* TRUE: a forked child can keep closed sockets open for a while
  OtherThreads  \* TRUE: other threads take and release fd numbers

VARIABLES ft, nfile, forked, phase, R, misdeliv

vars == <<ft, nfile, forked, phase, R, misdeliv>>

ALIEN  == MaxFiles + 1                    \* a file of another thread
Masks  == SUBSET {"IN", "OUT"}
NoSlot == [live |-> FALSE, inst |-> FALSE, gen |-> 0, fd |-> 0, owner |-> 0, want |-> {}, kern |-> {}]
Dead(sl) == [NoSlot EXCEPT !.gen = sl.gen]
Len_   == Len(R.ent)

RegAt(k, f, n) == \E r \in k : r.file = f /\ r.fd = n

-----------------------------------------------------------------------------
(* Worker_Reactor / ProxySQL_Poll operations, as functions of the state.    *)

\* epoll_attach(): reserve a slot; the ADD waits for the flush.
Reserve(Q, idx, s) ==
  LET n == Q.ent[idx].fd IN
  IF n = 0 THEN Q
  ELSE IF Q.fdSlot[n] # 0 THEN [Q EXCEPT !.abort = "fdslot"]
  ELSE LET g == Q.slots[s].gen + 1 IN
       [Q EXCEPT !.slots[s] = [live |-> TRUE, inst |-> FALSE, gen |-> g, fd |-> n,
                               owner |-> idx, want |-> Q.ent[idx].ev, kern |-> {}],
                 !.fdSlot[n] = s, !.ent[idx].es = s, !.pend = @ \cup {<<g, s>>}]

\* epoll_detach(): DEL by fd number (ENOENT and EBADF ignored), free the slot.
Detach(Q, f, idx) ==
  LET s == Q.ent[idx].es IN
  IF Q.ent[idx].bad THEN [Q EXCEPT !.ent[idx].bad = FALSE]
  ELSE IF s = 0 THEN Q
  ELSE LET n == Q.slots[s].fd IN
       IF Q.fdSlot[n] # s THEN [Q EXCEPT !.abort = "detach"]
       ELSE [Q EXCEPT !.kreg = IF Q.slots[s].inst /\ f[n] # 0
                               THEN {r \in @ : ~(r.file = f[n] /\ r.fd = n)} ELSE @,
                      !.slots[s] = Dead(@), !.fdSlot[n] = 0, !.ent[idx].es = 0]

\* remove_index_fast() after its detach: the last entry moves into the hole.
SwapRemove(Q, idx) ==
  LET len == Len(Q.ent)
      e1  == IF idx = len THEN Q.ent ELSE [Q.ent EXCEPT ![idx] = Q.ent[len]]
      sl  == IF idx # len /\ Q.ent[len].es # 0
             THEN [Q.slots EXCEPT ![Q.ent[len].es].owner = idx] ELSE Q.slots
  IN [Q EXCEPT !.ent = SubSeq(e1, 1, len - 1), !.slots = sl]

\* epoll_flush_attach(): the deferred ADDs.
Flush(Q, f) ==
  LET P      == {s \in 1..NSlot : Q.slots[s].live /\ ~Q.slots[s].inst /\ <<Q.slots[s].gen, s>> \in Q.pend}
      Res(s) == LET n == Q.slots[s].fd IN
                IF f[n] = 0 THEN "EBADF" ELSE IF RegAt(Q.kreg, f[n], n) THEN "EEXIST" ELSE "OK"
      okS    == {s \in P : Res(s) = "OK"}
      exS    == {s \in P : Res(s) = "EEXIST"}
      badS   == {s \in P : Res(s) = "EBADF"}
  IN [Q EXCEPT
       !.kreg   = @ \cup {[file |-> f[Q.slots[s].fd], fd |-> Q.slots[s].fd,
                           tok |-> <<Q.slots[s].gen, s>>, mask |-> Q.slots[s].want] : s \in okS},
       !.slots  = [s \in 1..NSlot |->
                     IF s \in okS THEN [Q.slots[s] EXCEPT !.inst = TRUE, !.kern = Q.slots[s].want]
                     ELSE IF s \in exS \cup badS THEN Dead(Q.slots[s]) ELSE Q.slots[s]],
       !.fdSlot = [n \in 1..NFd |-> IF Q.fdSlot[n] \in exS \cup badS THEN 0 ELSE Q.fdSlot[n]],
       !.ent    = [i \in 1..Len(Q.ent) |->
                     IF Q.ent[i].es \in badS THEN [Q.ent[i] EXCEPT !.es = 0, !.bad = TRUE]
                     ELSE IF Q.ent[i].es \in exS THEN [Q.ent[i] EXCEPT !.es = 0]
                     ELSE Q.ent[i]],
       !.pend   = {},
       !.abort  = IF exS # {} THEN "eexist" ELSE @]

\* epoll_publish() -> set_want(): widening needs a MOD now, narrowing is lazy.
SetWant(Q, f, idx, ev) ==
  LET s  == Q.ent[idx].es
      Q1 == [Q EXCEPT !.ent[idx].ev = ev]
  IN IF s = 0 THEN Q1
     ELSE LET sl == Q.slots[s]
              n  == sl.fd
          IN IF sl.inst /\ ~(ev \subseteq sl.kern)
             THEN IF f[n] # 0 /\ RegAt(Q.kreg, f[n], n)
                  THEN [Q1 EXCEPT !.kreg = {IF r.file = f[n] /\ r.fd = n
                                            THEN [r EXCEPT !.mask = ev, !.tok = <<sl.gen, s>>]
                                            ELSE r : r \in @},
                                  !.slots[s].kern = ev, !.slots[s].want = ev]
                  ELSE Q1                                   \* MOD failed: want is not updated
             ELSE [Q1 EXCEPT !.slots[s].want = ev]

\* epoll_wait_ready(): resolve the token, filter_event() (narrowing MOD), queue.
ProcEv(Q, f, e) ==
  IF e.bits = {} THEN Q
  ELSE LET s  == e.reg.tok[2]
           sl == Q.slots[s]
       IN IF ~(sl.live /\ sl.gen = e.reg.tok[1]) THEN Q          \* stale token: dropped
          ELSE LET n    == sl.fd
                   pass == sl.want \cup {"HUP"}
                   Q1   == IF ~(e.bits \subseteq pass) /\ sl.kern # sl.want /\ f[n] # 0
                              /\ RegAt(Q.kreg, f[n], n)
                           THEN [Q EXCEPT !.kreg = {IF r.file = f[n] /\ r.fd = n
                                                    THEN [r EXCEPT !.mask = sl.want, !.tok = <<sl.gen, s>>]
                                                    ELSE r : r \in @},
                                          !.slots[s].kern = sl.want]
                           ELSE Q
                   d    == e.bits \cap pass
               IN IF d = {} THEN Q1
                  ELSE [Q1 EXCEPT !.ready = @ \cup {[tok |-> e.reg.tok, bits |-> d, src |-> e.reg.file]}]

-----------------------------------------------------------------------------
(* The process and the kernel.                                              *)

\* close(): the number becomes free (v = 0) or is taken at once by another thread.
CloseFt(f, file, v) == [n \in 1..NFd |-> IF f[n] = file THEN v ELSE f[n]]
\* The registrations of a closed file go away unless a child still holds the file.
CloseK(k, file) == IF file \in forked THEN k ELSE {r \in k : r.file # file}
AfterClose == IF OtherThreads THEN {0, ALIEN} ELSE {0}

Init ==
  /\ ft = [n \in 1..NFd |-> 0] /\ nfile = 0 /\ forked = {} /\ phase = "run" /\ misdeliv = FALSE
  /\ R = [ent |-> <<>>, slots |-> [s \in 1..NSlot |-> NoSlot], fdSlot |-> [n \in 1..NFd |-> 0],
          pend |-> {}, kreg |-> {}, ready |-> {}, abort |-> "none"]

\* accept() or a new backend socket, then ProxySQL_Poll::add().
NewStream ==
  /\ phase = "run" /\ Len_ < MaxLen /\ nfile < MaxFiles
  /\ \E n \in 1..NFd, ev \in Masks, s \in 1..NSlot :
       /\ ft[n] = 0 /\ ~R.slots[s].live
       /\ ft' = [ft EXCEPT ![n] = nfile + 1]
       /\ R' = Reserve([R EXCEPT !.ent = Append(@, [file |-> nfile + 1, fd |-> n, ev |-> ev,
                                                    es |-> 0, bad |-> FALSE])], Len_ + 1, s)
  /\ nfile' = nfile + 1
  /\ UNCHANGED <<forked, phase, misdeliv>>

\* A stream goes away: remove_index_fast() then close().
RemoveThenClose(idx) ==
  /\ phase = "run"
  /\ R' = SwapRemove(Detach(R, ft, idx), idx)
  /\ \E v \in AfterClose :
       /\ ft' = IF R.ent[idx].file = 0 THEN ft ELSE CloseFt(ft, R.ent[idx].file, v)
  /\ UNCHANGED <<nfile, forked, phase, misdeliv>>

\* A backend goes away: the library closes the socket, then the entry is removed,
\* with nothing in between (mysql_close() then unplug_backend()).
CloseThenRemove(idx) ==
  /\ phase = "run" /\ R.ent[idx].file # 0
  /\ \E v \in AfterClose :
       LET f1 == CloseFt(ft, R.ent[idx].file, v)
           Q1 == [R EXCEPT !.kreg = CloseK(@, R.ent[idx].file)]
       IN /\ ft' = f1
          /\ R' = SwapRemove(Detach(Q1, f1, idx), idx)
  /\ UNCHANGED <<nfile, forked, phase, misdeliv>>

\* NOT allowed by the design: the socket is closed and the entry stays for a while.
GapClose(idx) ==
  /\ AllowGap /\ phase = "run" /\ R.ent[idx].file # 0
  /\ \E v \in AfterClose : ft' = CloseFt(ft, R.ent[idx].file, v)
  /\ R' = [R EXCEPT !.kreg = CloseK(@, R.ent[idx].file), !.ent[idx].file = 0]
  /\ UNCHANGED <<nfile, forked, phase, misdeliv>>

\* A connect step: the client library may close its socket and open one for the next
\* address (same number or another), or end with no socket.  Then the hook:
\* sync_connecting_fd() / PgSQL_Session.cpp:1815 -> epoll_connect_step() or
\* update_fd_at_index().
ConnectStep(idx) ==
  /\ phase = "run"
  /\ \E v \in AfterClose, n2 \in 0..NFd, s \in 1..NSlot, change \in BOOLEAN :
       LET old  == R.ent[idx].file
           f1   == IF change /\ old # 0 THEN CloseFt(ft, old, v) ELSE ft
           open == change /\ n2 # 0                       \* the library opened a new socket
           f2   == IF open THEN [f1 EXCEPT ![n2] = nfile + 1] ELSE f1
           newf == IF open THEN nfile + 1 ELSE IF change THEN 0 ELSE old
           \* what the hook is given: the library's socket now (mysql_get_socket(), PQsocket())
           newn == IF open THEN n2 ELSE IF change \/ old = 0 THEN 0 ELSE R.ent[idx].fd
           Q1   == [R EXCEPT !.kreg = IF change /\ old # 0 THEN CloseK(@, old) ELSE @,
                             !.ent[idx].file = newf]
           hook == \/ HookMode = "always"
                   \/ HookMode = "onchange" /\ newn # R.ent[idx].fd
           Q2   == Detach(Q1, f2, idx)
           Q3   == IF newn = 0 THEN Q2 ELSE Reserve([Q2 EXCEPT !.ent[idx].fd = newn], idx, s)
       IN /\ (open => f1[n2] = 0 /\ nfile < MaxFiles)
          /\ (~change => n2 = 0 /\ v = 0)
          /\ (hook /\ newn # 0 => ~Q2.slots[s].live)
          /\ ft' = f2
          /\ nfile' = IF open THEN nfile + 1 ELSE nfile
          /\ R' = IF hook THEN Q3 ELSE Q1
  /\ UNCHANGED <<forked, phase, misdeliv>>

\* configure_pollout() + epoll_publish()
Publish(idx) ==
  /\ phase = "run"
  /\ \E ev \in Masks : ev # R.ent[idx].ev /\ R' = SetWant(R, ft, idx, ev)
  /\ UNCHANGED <<ft, nfile, forked, phase, misdeliv>>

\* epoll_wait_ready(), first half: flush the attaches, block.
FlushAndWait ==
  /\ phase = "run" /\ R.ready = {}
  /\ R' = Flush(R, ft) /\ phase' = "wait"
  /\ UNCHANGED <<ft, nfile, forked, misdeliv>>

\* epoll_wait_ready(), second half: the kernel returns a batch (here: up to two).
Collect ==
  /\ phase = "wait"
  /\ LET Evs  == UNION {{[reg |-> r, bits |-> b] : b \in (SUBSET (r.mask \cup {"HUP"})) \ {{}}} : r \in R.kreg}
         None == [reg |-> [file |-> 0, fd |-> 0, tok |-> <<0, 1>>, mask |-> {}], bits |-> {}]
     IN \E e1 \in Evs \cup {None}, e2 \in Evs \cup {None} :
          /\ (e1 # None /\ e2 # None => e1.reg # e2.reg)
          /\ R' = ProcEv(ProcEv(R, ft, e1), ft, e2)
  /\ phase' = "run"
  /\ UNCHANGED <<ft, nfile, forked, misdeliv>>

\* The dispatch loop: epoll_ready_index() then process_data_on_data_stream().
Deliver ==
  /\ phase = "run"
  /\ \E r \in R.ready :
       LET s   == r.tok[2]
           sl  == R.slots[s]
           hit == sl.live /\ sl.gen = r.tok[1] /\ sl.owner \in 1..Len_ /\ R.ent[sl.owner].es = s
       IN /\ misdeliv' = (misdeliv \/ (hit /\ R.ent[sl.owner].file # r.src))
          /\ R' = [R EXCEPT !.ready = @ \ {r}]
  /\ UNCHANGED <<ft, nfile, forked, phase>>

Fork ==
  /\ AllowFork /\ forked = {}
  /\ forked' = {ft[n] : n \in {m \in 1..NFd : ft[m] \in 1..MaxFiles}}
  /\ UNCHANGED <<ft, nfile, phase, R, misdeliv>>

ChildCloses ==
  /\ forked # {}
  /\ forked' = {}
  /\ R' = [R EXCEPT !.kreg = {r \in @ : \E n \in 1..NFd : ft[n] = r.file}]
  /\ UNCHANGED <<ft, nfile, phase, misdeliv>>

OtherTake    == OtherThreads /\ \E n \in 1..NFd : ft[n] = 0 /\ ft' = [ft EXCEPT ![n] = ALIEN]
                /\ UNCHANGED <<nfile, forked, phase, R, misdeliv>>
OtherRelease == \E n \in 1..NFd : ft[n] = ALIEN /\ ft' = [ft EXCEPT ![n] = 0]
                /\ UNCHANGED <<nfile, forked, phase, R, misdeliv>>

Next ==
  /\ R.abort = "none"
  /\ \/ NewStream \/ FlushAndWait \/ Collect \/ Deliver \/ Fork \/ ChildCloses
     \/ OtherTake \/ OtherRelease
     \/ \E idx \in 1..Len_ : RemoveThenClose(idx) \/ CloseThenRemove(idx) \/ GapClose(idx)
                             \/ ConnectStep(idx) \/ Publish(idx)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
Bound == \A s \in 1..NSlot : R.slots[s].gen <= MaxGen

Tok(s) == <<R.slots[s].gen, s>>
Open(file) == \E n \in 1..NFd : ft[n] = file

\* The process never stops itself on a "bookkeeping bug".
NoAbort == R.abort = "none"

\* An event reaches only the stream that owns the socket it came from.
NoMisdelivery == ~misdeliv

\* When the thread blocks, every entry with a socket and a non-empty mask is in the
\* kernel's list, under this entry's token, with at least the wanted bits.
Watched ==
  phase = "wait" =>
    \A i \in 1..Len_ :
      LET e == R.ent[i] IN
      (e.file # 0 /\ e.ev # {} /\ ~e.bad) =>
        /\ e.es # 0 /\ R.slots[e.es].live /\ R.slots[e.es].owner = i
        /\ \E r \in R.kreg : r.file = e.file /\ r.tok = Tok(e.es) /\ e.ev \subseteq r.mask

\* A hang-up of the socket is seen even when nothing is wanted from it.
WatchedForHup ==
  phase = "wait" =>
    \A i \in 1..Len_ :
      LET e == R.ent[i] IN
      (e.file # 0 /\ ~e.bad) => (e.es # 0 /\ \E r \in R.kreg : r.file = e.file /\ r.tok = Tok(e.es))

\* fd guard, slots and entries agree.
Consistent ==
  /\ \A n \in 1..NFd : R.fdSlot[n] # 0 => R.slots[R.fdSlot[n]].live /\ R.slots[R.fdSlot[n]].fd = n
  /\ \A s \in 1..NSlot : R.slots[s].live =>
        /\ R.fdSlot[R.slots[s].fd] = s
        /\ R.slots[s].owner \in 1..Len_ /\ R.ent[R.slots[s].owner].es = s
  /\ \A i \in 1..Len_ : R.ent[i].es # 0 => R.slots[R.ent[i].es].live /\ R.slots[R.ent[i].es].owner = i

\* The mask the reactor believes the kernel has is the mask the kernel has.
KernelMaskKnown ==
  \A s \in 1..NSlot : (R.slots[s].live /\ R.slots[s].inst) =>
    /\ R.slots[s].want \subseteq R.slots[s].kern
    /\ \A r \in R.kreg : r.tok = Tok(s) => r.mask = R.slots[s].kern

\* No registration of a socket this process still has open is left without a slot
\* (it could never be removed and would wake the thread for ever).
NoOrphan ==
  \A r \in R.kreg : Open(r.file) => R.slots[r.tok[2]].live /\ R.slots[r.tok[2]].gen = r.tok[1]

\* No socket of another thread is ever registered here.
NoForeign == \A r \in R.kreg : r.file # ALIEN
=============================================================================
