# TLA+ models of the epoll worker loop

Three models of the state machines that the epoll engine spreads over several files. Each
names the functions it stands for in its header. They are checked with TLC:

```bash
java -cp tla2tools.jar tlc2.TLC -deadlock -config EpollSched.cfg EpollSched.tla
```

`-deadlock` turns the deadlock check off: every model stops at a bound (time, sockets opened).

| Model | What it is | Configurations |
|-------|------------|----------------|
| `EpollSched` | One session: READY, TOUCHED, ACTIVE, PARKED, the deadline heap, the two watermarks, timers, the maintenance sweep, a changed `wait_timeout`, the switch from poll mode. | `EpollSched.cfg`, `EpollSched-stale.cfg` (the maintenance check declines to close the session) |
| `EpollReg` | Poll array entries, reactor slots and tokens, the fd guard, deferred `ADD`, lazy narrowing, swap-removal, and a kernel that keys registrations by (open file, fd number): fd numbers reused by this thread and by others, client libraries that replace the socket of a connecting backend, a forked child that keeps a closed socket open. | `EpollReg.cfg`, `EpollReg-threads.cfg`, `EpollReg-fork.cfg` |
| `EpollNet` | The data path of one session: kernel buffers of the client and backend sockets, the user-space queues, the event masks of `configure_pollout()`, backpressure, deferred client packets, throttle pauses, and a result fetch that pauses with data already read. It has no maintenance sweep, so a wake-up that only the sweep would deliver is a violation. | `EpollNet.cfg` |

These configurations pass. Five more are expected to fail, and show what a rule is for:

| Configuration | Violation | Meaning |
|---------------|-----------|---------|
| `EpollSched-before.cfg` | `IdleCovered` | The idle deadline of a PARKED session compared with the watermark of the READY pass: a session that runs after its idle deadline (first pass after the switch to epoll mode, lowered `wait_timeout`) and parks afterwards is never closed. Hence `idle_watermark` (DESIGN.md §7). |
| `EpollSched-bypass.cfg` | `FireOnce` | The idle deadline with no watermark at all: it fires in every iteration when the maintenance check declines to close the session. |
| `EpollSched-anyfire.cfg` | `IdleEvaluated` | Every timer fire moves `idle_watermark`, also one that found the session ACTIVE and so did not evaluate the idle deadline: a key left in the heap fires while the session holds a backend, the session then parks with the same last activity, and its idle deadline is excluded. Hence only a fire that found the session PARKED moves it, and V6 accepts a value that fired while ACTIVE firing once more when PARKED. |
| `EpollNet-noresume.cfg` | `FetchResumes` | No rule for a result fetch that stopped on its per-run limit: what the connection read and did not process is in user space, the client has taken all its output, and no event or deadline brings the session back. Hence TOUCHED step 3h (`EPS_FETCH_PAUSED`). |
| `EpollReg-gap.cfg` | `NoAbort` | A socket closed while its entry stays in the poll array: the next socket of this thread with the same number stops the process at `epoll_attach()`. Every owner must remove the entry before another socket can be attached. |

`EpollReg` also has `HookMode`: with `"never"` instead of `"always"`, the socket a client
library opened for the next address of a backend is not watched; with `"onchange"` it is
missed only when it got the fd number of the socket it replaces. This is why
`epoll_connect_step()` runs after every connect step.

The models bound time, queue sizes and the number of sockets; they show that the rules hold
for every interleaving within those bounds, not that the C++ code follows the rules. The
DEBUG verifier (`Base_Thread::epoll_verify()`) checks the same invariants on the running code.
