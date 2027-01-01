# openkal-linux: design notes

How this package is built and why: the details the README points to.

## Observable process units

The process interface provides the OpenKal 0.24 declared-unit operations.
References bind the original process-group identity to its birth, boot and
PID namespace. Retirement checks the live continuation before and after
membership migration; ambiguity reports `unknown`. No process registry is
installed.

## A unit that keeps its programs

A process group is left by `setsid`. A kept unit is therefore a control group (`src/unit.cpp`),
which no ordinary operation leaves. It is made in one of two places:

- beneath a scope that the user's service manager gives. The started image asks for it before it
  is replaced, over the manager's own socket (`StartTransientUnit`, `Delegate`), so neither an
  administrator nor a message bus takes part;
- beneath the program's own group, where that was handed to it, as in a container.

| Operation | What the kernel does |
|---|---|
| list | `cgroup.procs` of the group and of those beneath it |
| pause, resume | `cgroup.freeze`; the answer comes when the kernel says that all have stopped |
| end | `cgroup.kill` |
| use | `cpu.stat`; `memory.current` without the file cache, and what was moved to swap |
| memory limit | supervised as for every unit; where the group has the controller also `memory.max`, no swap, and `memory.oom.group` |
| carry in a message | the descriptor of its directory |

A process group is formed beside it, so the terminal's foreground and its signals are as before.
Where neither place exists, `KAL_PROCESS_PROP_KEEP_UNIT` is not claimed.

## What a started program is shown

Names, confinement, a network of its own and the start of images are arranged in a user namespace
(`src/view.cpp`). Three images take part:

| Image | What it does |
|---|---|
| the first | makes the namespaces, arranges the names, then ends |
| the reaper | is number 1 of the new process space; it holds no memory and no descriptor of the caller's |
| the program | is made by the first image as the caller's child (`CLONE_PARENT`) |

The program is thus awaited, ended and measured as any other child, and no program stands between it
and its starter. A directory granted is found again by its name and checked by its number, because the
kernel copies a tree of files into a new space by name only; one that has changed meanwhile refuses
the start.

**A list of program formats** belongs to a user namespace from Linux 6.7. Its entries last as long as it
is mounted, at `/proc/sys/fs/binfmt_misc`. A machine's first program makes the one of the machine. The
loader named there is this program, where a note of its file (`OPENKAL`, type 7) says that it is a loader.

**The helper.** Ubuntu since 23.10 lets no ordinary program use a namespace it makes, unless a rule of
AppArmor names the program. `/usr/local/libexec/openkal-start` is such a program. It has no privilege
of the system's, and what it starts is held to a second rule that takes the use of the namespace away
again. Any program for which this implementation is the whole environment is the helper when it is
started under that name (`src/prepare.cpp`), so what is installed is the loader the user already has.
Its order is data in a file held by a descriptor; it is checked before it is used.

### Where the kernel gives no namespace

Android lets no application make a namespace, and lets it start no file of its own. The feature `linux-programs`
(`src/linux/`) is for a loader there, on x86_64 and aarch64. Such a loader maps a program itself, as the kernel would
have, and answers those of the program's calls that carry a name.

| Step | How |
|---|---|
| a call comes to the loader | a filter (`seccomp`) turns it into `SIGSYS`; it holds for all the program starts |
| the loader's own calls pass | the filter reads the place of the instruction, and the loader lies at one no program has: `0x550000000000`, on aarch64 `0x400000000` |
| the name becomes one outside | from a list that all programs of the start share, in a file of no name |
| a place that asks again | is replaced by a jump: a copy of its page is changed, made executable and moved over the original |
| a file that is met again | is copied with its places replaced, and the copy is mapped by every program of the start |
| a start | is this loader once more, by the descriptor of its own file |

A place costs a program three signals at most, and in a file that is often met none. Two kinds of files are replaced once for all the
programs of a start: what lays programs out, when it was met three times, and a library, a long one later. What a library's
places jump to lies within the library where there is room, as in files for aarch64, and behind it where there is none: its loader maps
the whole of it first, and gets so much more. It is taken away with the library. On x86_64 a place is known by the number that is
put into `%eax` before the call, also where a compiler has put other arguments between the two.

**A grant has its rights by every name.** One directory may be given twice, the second time to be read alone, and the kernel tells
where a program is and what a descriptor is of by the name outside. The loader keeps by which grant each was found, across a
copy of a descriptor, a `fork` and the start of another program in the place of this one. As with mounts, a grant that is
given later lies over an earlier one, a start within a start passes on no right its caller has not, the place of a grant is
neither removed nor moved (`EBUSY`), and what may only be read has no second name elsewhere (`EXDEV`).
`tests/linux/programs/rights.expected` is what real mounts answer.

**What may wait is asked on the program's own stack**, after the loader has left its own: a signal's handler runs where the program
expects it, as a collector of memory does that looks through the stacks of threads. Where the program handles a signal
that may come at any time, all are held while the loader answers.

| What is otherwise than on a kernel that gives namespaces | |
|---|---|
| a thread that is ended (`pthread_cancel`) while it opens a pipe, connects or sends to a name | ends, and its clean-ups are not run; at `read`, `accept` and the other waits they are |
| `recvmsg` | says who sent a message by the socket's name outside; `recvfrom`, `accept`, `getsockname` and `getpeername` say it by the program's |
| calls that came later: `openat2`, `open_tree`, `getxattrat`, `io_uring` | are answered as on a kernel without them |
| `/proc/<process>/exe` of a program in another such start | leads nowhere |

**The loader is no boundary.** A program shares its memory with what answers it, so without more only names are claimed:
`KAL_PROCESS_PROP_GRANT_NAMES`, `KAL_PROCESS_PROP_GRANT_ROOT` and `KAL_PROCESS_PROP_STARTS_IMAGES`. The way is taken where a
namespace and the helper are both refused; the caller asks and is answered as before.

**Memory shared by a name** is a file in `/dev/shm`. Where the system has no such directory, as Android, it is `dev/shm` of the
top that is given, if there is one.

**What the system does not tell** (`src/linux/untold.h`). Android refuses an application the list of the network's links, and the
files of `/proc` that say since when the system runs and how busy it is. A server that prints its addresses, `ps` and a runtime
that counts processors ask for them. Where the system refuses, and only there, the loader answers with what it is told in other
ways: the links that have an address, without that of the hardware, and `stat`, `uptime`, `loadavg` and `version`. How a
terminal is set it lets an application ask in the first way alone (`TCGETS`), and a C library asks in the later one since glibc 2.42
(`TCGETS2`): without an answer `tty` says there is none. What the
processors did is not known, and said to be nothing.

**An image in such a start** is run by its loader, which is this program: nothing is mapped, and what the loader asks by a name
is answered in place (`src/sys.h`, `sys`). Another copy of a loader, as one that was installed, lies at the place this one has. It is
known by its note (openkal, clause 12.4, type 7), and this one does what it was asked to.

#### A boundary where there is no namespace

From Linux 6.2 the kernel holds such a start to its grants, and `KAL_PROCESS_PROP_CONFINE`,
`KAL_PROCESS_PROP_CONFINE_PROGRAMS` and `KAL_PROCESS_PROP_OWN_NETWORK` are stated (`src/linux/held.h`). Android lets an
application ask for it from release 16 on, where its kernel has Landlock; the common kernel 6.12 does.

| Part | What it does |
|---|---|
| Landlock | what is opened, made, moved, started and removed lies beneath a grant, with its rights |
| a filter | refuses what Landlock does not know: to connect, to signal another program, to change a file's attributes, by its name or by a descriptor that may only read, sockets that send to an address without a connection, and what is shared by a number instead of a file |
| the guard | a process of the start that is held to nothing, and does for a program what concerns the start alone |

The guard is asked over a socket every program of the start has, and by the kernel about a signal, which the program
then sends itself. It looks at the thing, not at what is said of it: a name is opened and counts as what the kernel
says was opened, a socket is the one handed over, who asks is told by the kernel. A program that asks it past the loader is
answered as any other. It ends with the last program that could ask.

A network of its own is the loopback's: a program reaches the ports programs of its start listen at. The kernel has one table of
ports for all, so a port somebody else has is taken, and somebody else may reach one of the start's.

| What a held program does not have here, and has with namespaces | |
|---|---|
| a local socket for messages (`SOCK_DGRAM` with a name) | the kernel could not say to whom it sends; `EACCES`, as `syslog` finds it |
| messages over the internet in a network of its own | the same |
| the list of all processes | it has everybody's; the program's own and its children's records are there |
| a part that is only read, within a directory that is written | is refused: the kernel gives a file what any directory above it was given |
| a grant over a part of a directory that is written, where that part holds files | is refused, for the same reason; of a directory that is only read, the part is not given |
| a boundary within a boundary | is refused; a start with names of its own is not |
| the times and the size of a file outside, asked past the loader by a name that is guessed | are told; Landlock does not know of the question |

`tests/linux/programs/held.py` tries 67 ways out, each past the loader as well, once from a start that is held to nothing, where
they succeed. To be held costs a start 0.1 ms and a build nothing that is measured.

What a consumer has to do: declare the feature with `standalone`, and link the program at that place. The linker's flags are those of
`tools/linux-programs.sh`; `--no-relax` is among them because lld before 19 shortens an address above 4 GiB to its lower half.

The cost (`tests/linux/cost.sh`): on a computer of 2022 (x86_64) a build of some hundred small programs takes 8 % longer, and a
program's start 0.1 ms. In GitHub's machines, which differ among each other by half, both are more. What is left of a start has no one cause: a file
more to open, some twenty calls by which the program is mapped, and as many pages that are touched once more.

## What a program reads of the network

A C library above openkal reads the name servers, the hosts and the roots it trusts from files under `/etc`. A system may keep none
there: Android answers names by a service, and tells an application alone which servers the network gave. Whoever starts a program
there writes `resolv.conf`, `hosts` and `ssl/cert.pem` into a directory, as openkal-windows does by itself, and names it in
`KAL_ETC`. It is found as `/etc` by the program and by those it starts, Linux programs too; a start with grants says itself what
`/etc` is.

## Contexts that wait for one thing

Readiness is reported to every context that waits for one thing, and what is there is had by one of them. A bounded operation
(clause 6.6) is therefore a wait for the report and a transfer that does not wait, for as long as one finds nothing and the
bound is not over. `O_NONBLOCK` is not set: it belongs to the open file, which other holders share.

| Descriptor | The transfer that does not wait |
|---|---|
| a socket | `MSG_DONTWAIT` |
| a pipe of `pipe(2)`, an eventfd | `preadv2`, `pwritev2` with `RWF_NOWAIT` |
| a named pipe; any pipe before the kernel takes `RWF_NOWAIT` | `splice` with `SPLICE_F_NONBLOCK`, through a pipe made for the call |
| a terminal | the same terminal opened once more, without waiting, by `/proc/self/fd` |
| a listener | made with `O_NONBLOCK`: it is this module's alone |
| a file of a volume | the ordinary call |

**What is not held.**

- A file of a volume waits for its device, its server or its FUSE program. No report of readiness covers that wait and no flag
  of a transfer shortens it.
- A terminal's master side, a terminal that cannot be opened again (no `/proc`, another user's, held for one opener), other
  character devices, and an eventfd on a kernel without `RWF_NOWAIT`: the contexts of this program take turns to look again and
  transfer. A context that transfers without a bound, or another program that holds the same end, can still take what was seen.
- A message received upon a connection that another program receives upon as well: its size is looked at and it is taken by two
  calls.

## A directory whose changes are kept apart

An overlay is mounted in a user namespace of its own (`src/apart.cpp`). The handle is a detached copy of
that mount, and two descriptors keep the namespaces the original is in. A handle opened beneath it is
recognised by the number of its mount.

The overlay is mounted `volatile`. Without that the kernel writes the whole volume to the device when
one is released, which took seconds beside a build; with it a directory is made in 3 to 10 ms and
released in less than 1 ms. Such a directory therefore does not claim `KAL_FS_PROP_DURABLE_FLUSH`.

A directory of what lies below is renamed only by copying it: the kernel records a rename where a privileged
program mounted the overlay, and answers `EXDEV` elsewhere. `kal_fs_rename` says `kal_err_not_supported`, as
between two volumes, and a program that opens files by itself meets the same answer as on another volume.

**A program started in one has no name for it, unless its start gives one.** The detached copy is attached
nowhere, so no name leads to it from a program's root: `getcwd` answers `(unreachable)`, which a C library
reports as `ENOENT`, and `kal_fs_preopen(0)` as `"."`. Attaching it takes a user and a mount namespace of the
started program's own, and in these a program that is another person's when it runs (`sudo`, `ping`) is not.
A start therefore does it where it is asked to: with `KAL_SPAWN_GRANT_NAMES` the directory is found at the name
of its grant, and that name is what `getcwd` answers.

## Why it does not use a C library

Version 0.4 of this implementation was written upon the C library of the host,
and that is a correct implementation of openkal. It is not a correct
implementation for every program above openkal, and the case where it fails is
the case the specification cares most about.

A C library ported onto openkal defines `write`, `malloc` and `open`. So does
the host's. Two definitions of one name cannot both be reached from one program,
so an implementation that calls the host's calls the ported one instead — and
the ported one calls openkal, which calls the implementation, which calls it
again. The recursion is unbounded and neither side reads as though anything is
wrong.

The remedy is not a linking arrangement. It is that an implementation which
sits beneath a C library must not depend upon one. This implementation contains
the kernel's calling convention and no reference to any C library symbol, and
CI asserts that by examining the undefined symbols of the objects it produces.

A second consequence is less obvious and equally binding. A structure passed to
the kernel has the kernel's layout, which is not the layout of the same-named
structure in any particular C library: musl's `struct stat` and glibc's differ,
and an implementation compiled against one and linked with the other would read
the wrong fields. The kernel's own layouts are therefore declared in `src/sys.h`.

The specification says an implementation may be built upon a C library, beneath
one, or without one. This is the first implementation that demonstrates the
second and third.

## Interfaces provided

Every interface of `SURFACE.txt`, `openkal.secret` among them from 0.27.4.
`openkal.prof` and `openkal.debug` are a loader's (clause 12.3) and are provided
to a program of this environment from 0.24 (openkal 0.23). `tools/check-surface.sh --complete` in the specification package
compares the exported names against `SURFACE.txt`.

## The stack a started context is given

Where this implementation creates a context (the `standalone` arrangement) it
maps the stack itself: 8 MiB unless more is asked for, which is the size the
host's own C library gives a thread, and a 256 KiB inaccessible guard beneath
it. The mapping is committed as it is touched, so the size costs address space
rather than memory. The guard is larger than one page because a frame of 69,008
bytes was measured in the C library above at `-O0`, and a frame larger than the
guard steps over it.

`kal_task_start_sized` (openkal 0.16) gives at least the size asked for and
never less than the default, so a C library that asks for its own smaller
default on every thread does not shrink what each one had. A request larger than
the address space is `kal_err_no_memory`. Where the program carries a runtime of
its own, the request is passed to that runtime.

## The region a context stands on

`kal_task_stack` reports the stack of the calling context, and this
implementation answers it from two different sources because the two
arrangements are told apart by who chose the stack.

Where this implementation creates the context it also allocates the region, so
the pair is recorded when the context begins and returned as it stands. That is
exact and costs nothing.

The context the program was started on has no such record, and its region is
measured. `RLIMIT_STACK` alone is not the answer: the limit is a policy and the
floor the kernel enforces is `mapping_end - RLIMIT_STACK`, where the mapping's
end is not the address the program's first instruction sees --- the kernel
places the arguments at the top of the mapping and moves the mapping's start
down by a random shift. A region computed from a stack pointer alone therefore
begins below the real floor, and below the real floor is where this system puts
the program's own libraries.

So the mapping is found by asking the kernel which pages are mapped, and the
floor is the higher of the two bounds the kernel itself applies: the limit
above, and one guard gap above the nearest mapping below, because the kernel
refuses to grow the stack to within `stack_guard_gap` of another mapping.

The gap is a kernel global this implementation cannot read, and the default of
256 pages is what is applied. A kernel booted with a larger gap stops the stack
above the base reported here, which is the direction a caller must not be wrong
in; a kernel booted with a smaller one is reported a region smaller than it
could have, which is the harmless direction.

Both bounds were measured rather than derived, on 6.8.0: a descending write
stopped at exactly `mapping_end - RLIMIT_STACK`, with one page below it
unwritable and one page above it writable; and with a page mapped by the test
itself inside the reservation, the same write stopped at exactly that page's end
plus 256 pages.

A program that carries a runtime of its own answers from that runtime instead
(`pthread_getattr_np`), because in that arrangement the runtime is what owns the
stacks and is what a program above openkal would ask for itself.

## Conformance

The suite lives in the specification package and is the same suite every
implementation runs. That it is the same suite is the point: a conformance suite
that differed between implementations would be testing implementations rather
than the specification.

```bash
git clone https://github.com/openkal-org/openkal .spec
bash .spec/tools/run-conformance.sh openkal-linux . full,optional
```

The suite's `secret` feature writes into the store it is given only when
`OPENKAL_CONFORMANCE_SECRET=1`, because a store is a user's own. A store of the
run's own --- a private bus and a scratch gnome-keyring (Debian and Ubuntu:
`dbus-daemon`, `gnome-keyring`) --- is what CI gives it:

```bash
eval "$(bash tools/scratch-secret-service.sh start /tmp/okl-secret)"
bash .spec/tools/run-conformance.sh openkal-linux . full,optional,secret
bash tools/scratch-secret-service.sh stop /tmp/okl-secret
```

This package's own `tests/` are additional, and examine the operations version
0.5 added rather than repeating what the shared suite already observes.

## The `standalone` feature

Whether this implementation is the whole of the program's environment.

openkal says nothing about what else a program contains, and there are two
arrangements. Ordinarily a program already carries a runtime of its own; that
runtime has already received control from the environment and already creates
execution contexts, and this implementation borrows both. That is the default.

Sometimes there is no such runtime — because the program supplies one itself, or
because it has none. Then nothing in the program has received control and
nothing creates contexts, and this implementation does both:

| | |
| --- | --- |
| the program entry | `_start`, which finds what the kernel left on the stack, establishes the thread pointer, and hands control to whatever the program calls its beginning |
| thread-local storage | a block per execution context, built from the program's own `PT_TLS` segment, installed through the register the processor reserves |
| execution contexts | `clone` directly |

The feature is a statement about the program, not a smaller or faster variant of
this implementation, and the consumer that knows which arrangement holds is the
one that declares it. `openkal-musl` declares it, because a program above a C
library carries no other runtime by construction.

## Points of interest for other implementations

**Allocation is not built upon a C library's allocator.** Clause 7.3 requires
that where the environment already provides an allocator, this one be built upon
it. The environment here is the kernel, and the kernel provides mappings rather
than an allocator, so `src/memory.cpp` supplies one. The hazard the clause names
is two claimants upon one region on a system whose heap grows by extending a
single region — that is, `brk`. Nothing here uses `brk`, so a program containing
both this allocator and a C library's has two allocators drawing on disjoint
mappings, and neither can shorten the other's.

**The working directory is reported under its own name.** `kal_fs_preopen(0)`
reports the absolute path rather than `"."`. A C library above openkal must both
resolve an absolute path and report one, and a name of `"."` leaves it able to
do only the first — which version 0.4 did, and which is why `getcwd` could not
have worked above it.

**A started program receives the three streams and its grants, and nothing
else.** Clause 7.13. Every source is first moved above the positions being
filled, so that placing one cannot overwrite another; everything above the
grants is then marked to close on replacement, including what the calling
program itself inherited (`close_range`, from Linux 5.11; `/proc/self/fd` or the
descriptor limit before it). The program is started by its name beneath the
directory it was asked for in, whose descriptor closes, and is told
`/dev/fd/<n>/<name>` as the name it was found by (`AT_EXECFN`). A program that needs
an interpreter --- a `#!` script, or a `binfmt_misc` binary --- is refused with
`ENOENT` before the point of no return, since the interpreter could not open that
name, and is started by its absolute name where that reaches the same file. Only
where it does not is the program started through a descriptor for its own file, which
it keeps; such a script observes `$0` as `/dev/fd/<n>`.

**Granted directories are named in the environment.** A grant arrives as a
descriptor at 3 and upward, and its name in the variable
`KAL_PREOPENS=<pid>{;<fd>,<len>,<name>}`, the arrangement of systemd's
`LISTEN_FDS` and `LISTEN_FDNAMES`. `<pid>` is written by the started process
itself, so a value inherited through a program that does not read it names no
one. A program started with grants enumerates exactly those directories, the
first of which is the directory it regards as the one it was started in; a
program started without them enumerates the working directory and `/`, as
before. A grant names directories to a program that confines itself to its
preopens; it does not confine a program that opens `/` on its own, which is the
environment's responsibility (clause 11, entry 6).

**Interruption is retried, not reported.** A caller cannot distinguish an
interrupted call from a genuine failure without knowledge of the platform, and
an implementation that reports it produces short transfers on any system that
delivers signals — a defect unlikely to appear during testing.

**Errors are translated through a table.** The kernel's values are mapped onto
the closed set the specification defines. Translation preserves the naturalness
requirement of clause 7.1; reconstructing a foreign namespace would not.

**Positioning is absent from `openkal.stream`, and its absence is confirmed
here.** Whether a stream can be repositioned is a property of the individual
descriptor: the same implementation succeeds for a regular file and fails for a
pipe. Had `openkal.stream` offered positioning, this implementation could
neither claim it honestly nor withhold it usefully.

**The compiler is not permitted to reach for a runtime the program may supply.**
The implementation is compiled without exceptions, without run-time type
information and without the stack protector, and the flags are attached to this package's own sources rather
than to the whole build: a module interface records the dialect it was compiled
under, so a translation unit compiled without exceptions cannot import one
compiled with them, and the conformance tests are consumers rather than parts of
the implementation. For the same reason the implementation includes the
specification's C headers rather than importing its modules.

The four names the compiler may emit calls to — `memcpy`, `memmove`, `memset`
and `memcmp` — are the exception a freestanding implementation is permitted to
require, and they cannot re-enter this implementation because they compute
rather than call.

## Architectures

`x86_64`, `aarch64`, `riscv64` and `i386`. Adding one is `src/sys.h`: a calling convention, a
table of system-call numbers, the kernel's `struct stat` (or `statx`), the
functions for the calls whose arguments the architecture lays out otherwise, and
the thread-pointer convention in `src/tls.h`.

## Verification

- `mcpp test` runs this package's own programs, one for each version or defect they came from. A case
  that needs what a machine does not have (a service manager, a network volume) is skipped and says so;
  CI provides each of them and counts a skip as a failure.
- The conformance suite runs three times in CI: with the system as Ubuntu ships it, where every view is
  refused; through the helper; and in a second compiler's build.
- `tests/linux/programs.sh` runs Linux programs in a system of files of their own beneath the lists of calls that Android 10
  to 17 allow: a shell and its tools, Python, git, a compiler with its sanitizers, Node, Bun, Go and Java, on both architectures.
- `tools/arch-check.sh` builds the standalone form for one architecture and runs it, under qemu where the
  machine is another.
