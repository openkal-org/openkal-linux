# openkal-linux: what each version changed

Newest first, as the README kept them before it was shortened; the README states the current release.

## What 0.28.22 adds

**Memory without a name can be sealed by whoever it is given to** (`KAL_OPEN_ANONYMOUS`, `MFD_ALLOW_SEALING`). A program hands a display the
memory its picture is in. A page of it that is taken away ends the display as it reads, so the display seals the memory against being
shortened before it maps it, and could not. Nothing is sealed here: a program gives its memory a length as before.

**Where a program was is known on AArch64 where return addresses are signed** (`pac-ret`, as in every image of openkal's platform). The
signature was left in the addresses of a report and of a sample, and no file or function was found at any of them but the first; it is taken
off. `tools/arch-check.sh aarch64` signs them, and is among the checks.

## What 0.28.21 adds (openkal 0.27.13, entry 91)

**Which instructions a program may use** (openkal 0.27.13, `kal_task_instructions`, `KAL_TASK_PROP_INSTRUCTIONS`), on 64-bit ARM: the value
of an identification register, which the kernel reads for a program with what it lets one use. The kernel says that it does (`HWCAP_CPUID`, Linux
4.11); on an older one nothing is claimed.

**What ended a program is kept for whoever started it** (`KAL_REPORTS`, a directory): the report of a fault, which its user reads on the
error stream, is written there as well, in `<number of the program>.report`. A program that ends itself (`kal_abort`) tells its user its message and
no more, as C has it of `abort`; there it is written with the frames it came by, so an exception nobody takes says where it was thrown. What
memory the program held, and the most it did, follows the frames there. A
directory that cannot be written to changes nothing. A stack that is used up is called that, where the report had named it an access to memory
that is not there.

**A context is interrupted under an emulator of a program alone** (qemu-user). It takes an arrangement for the highest signals and refuses to
send them, so `kal_task_interrupt` said that it could not; a signal that cannot be sent is passed over now, and the next lower one chosen.

## What 0.28.20 adds (openkal 0.27.12, entry 90)

**A function runs in another context** (`kal_task_interrupt`, `KAL_TASK_PROP_INTERRUPT`). It is a real-time signal to one thread, of which the
kernel keeps each: the highest from 63 down that nobody has arranged anything for, chosen at the first use. What it is to run lies in one of 64
places, whose number the signal carries; where all are taken the answer is `kal_err_again`. Nothing is held back while it runs, so a function
may leave without returning. In a process that is another's (clause 10.2) the signals are that program's, and the operation is refused.

## What 0.28.19 mends (openkal 0.27.10, entry 88)

**A request ends a copy of a program that took its requests over.** `kal_space_start` copied the handler that counts requests on the word of
`kal_process_stop_requested`, and not the contexts that wait upon it: a request to the copy changed a word nobody looked at. In the copy the
requests are the environment's again until it asks for the word itself, which is zero then; they wait while the copy is made, so that none is
lost, which is two calls more for a copy.

## What 0.28.18 adds

**A confined start has a name of its computer that is its own** (a UTS namespace). It is this computer's until whoever started the program
gives it another from outside, as with the network: enter the user namespace that owns it, then the namespace itself. The interface has no
word for it, for other systems have no such thing; a kernel without these namespaces starts the program as before.

## What 0.28.17 makes faster

**A Linux program that finds names of its own without a namespace costs a build 8 % instead of 11 %** (feature `linux-programs`).

- Every library that is often met has its calls replaced once for all the programs of a start, on x86_64 too. Only a library with room
  between its parts had, which those of x86_64 do not have, and so each program paid for a signal at each of their places: a
  compilation of one file some 100 times, and now 4 times.
- On x86_64 a call is replaced also where a compiler has put its other arguments between the call's number and the call, as the C library's
  loader has it where it opens a library.
- A place in memory is asked about once for a link that is read, and a name beneath a directory that is not there is not asked about again.

## What 0.28.16 mends (openkal 0.27.9, clause 6.6)

**Of several contexts that wait for one thing, each with a bound returns by it.** `kal_timeout_read`, `_write`, `_accept` and
`_recv_from` waited for a report and then made the ordinary call, which waits: a second reader that was told of the same byte
slept past its bound, without one. A transfer after a report no longer waits (`src/without_waiting.cpp`), and nothing of the
open file is changed to make it so. The [design notes](design.md#contexts-that-wait-for-one-thing) say how for each kind of
descriptor, and where a bound cannot be held.

- **A bounded write returns by its bound** with what had moved. It wrote the whole buffer once there was any room, however long
  that took.
- **A queue's wait keeps its own bound** where another context had what was reported (`kal_event_wait`).
- **A message of a connection is had whole** by one of several contexts that receive upon it. One could take another's size and
  handles for the next message's: of 20,000 messages received by four contexts, some 8,000 came out wrong.
- **A signal does not begin a bound again** (`kal_task_wait`, `kal_event_wait`), and `kal_timeout_read` is no longer over at
  the first one.
- A listener does not wait (`O_NONBLOCK`); `kal_conn_accept` waits for the report.

**A helper leaves its unit also where the unit of the program that goes on is out of its reach** (`kal_process_job_retire`, clause 7.18).
The group of a program in another session cannot be entered, and one whose leader is outside of a process space has no number inside. The
state was `unknown` then, for good: in such a space a builder waited for `empty` and ended the unit with its helper. The helper leaves for a
group of its own now.

## What 0.28.15 adds

**A program is held to its grants where there is no namespace** (feature `linux-programs`; openkal 0.27.8, clauses 7.27 and
7.28). Until here such a start had names alone. From Linux 6.2, on Android from release 16 where the kernel has Landlock,
`KAL_SPAWN_CONFINE` with names, `KAL_PROCESS_PROP_CONFINE_PROGRAMS` and a network of its own are offered, and the kernel is what
holds the program. The [design notes](design.md#a-boundary-where-there-is-no-namespace) say how, and what such a program does not have.
What it cannot do is tried in `tests/linux/programs/held.py`, as programs do it and past whoever finds them their names.

**A directory that may only be read takes no place in the table of what is kept of a tree** (`src/rights.cpp`). The table has 64, for
a record and for a tree that does not change; the 65th directory of a start that is only read was refused, or came without its rights.

**`KAL_CONN_PROP_DIRS_CONFINED`** is claimed where there is a namespace: a confined program uses a directory it is sent. Where Landlock holds it
nobody can let it.

**A machine's first program registers what starts other files** (`begins <bytes> <path>`, `src/first.cpp`): a file of the machine's that
begins with these bytes is started by the program at the path, as the kernel starts a script by what it names.

## What 0.28.14 adds and mends

**A call the system refuses by ending the program is answered as one it does not have** (`src/refused.cpp`). Android ends
an application at a call beside its release's list, and a program of this implementation ended at its first: `mseal` or
`mount_setattr`, which are asked of a kernel that may not have them. SIGSYS is handled from the first instruction on, and
the refused call answers `ENOSYS`, after which everything goes the way it goes on an older kernel. It is so for the calls of
this module; one of a C library or of the program goes to whoever had the signal before, or ends the program as it would
have. In the start of a program the signal is neither held nor given its default until the image is replaced. In another's
process nothing is installed (clause 10.2).

The lists of Android 10, 12, 14, 15, 16 and 17 are put on a process in this repository's tests (`tests/android_calls.h`), which
finds files and starts programs beneath each.

**Linux programs find names of their own where there is no namespace** (feature `linux-programs`, x86_64 and aarch64). A
loader with this feature maps a program itself and answers its calls that carry a name, so a start may grant names on Android.
Nothing is held to them, and confinement is not claimed there. The [design notes](design.md#where-the-kernel-gives-no-namespace)
say how it is done and what it costs. A program without the feature is as before. Where a program starts another copy of a loader,
the loader that is there does what it was asked to, for both lie at one place.

Where the system lets an application start none of its own files, as Android, the loader starts them, and the system's programs
too: a shell of the system's starts the files of a project then. A program held by the names of files (AppArmor) is not on such a
system: only what has no name is refused there.

Android refuses an application of x86_64 the calls a later one took the place of, `poll`, `fork`, `pipe` and `select` among them; an older
C library asks them, and the loader answers each by the later one. arm64 never had them.

What Android refuses to tell an application is answered from what it does tell: the links of the network, `/proc/stat`, `uptime`,
`loadavg` and `version`; how a terminal is set, which a newer C library asks in a way that is refused there; and memory shared by a name
lies in the root that is given.

A unit is found again by its reference on Android as well: that needed the start of the system's first program, which an application is not
shown there. The first process space of a boot is known by its number alone.

**A top of the program's own without a boundary** (openkal 0.27.7, `KAL_PROCESS_PROP_GRANT_ROOT`): another directory than the
caller's at `/`, without `KAL_SPAWN_CONFINE`. The program finds its grants, `/dev` and `/proc`.

**The files of the network may lie elsewhere than in `/etc`** (`KAL_ETC`): on a system that keeps no name server in a file, as
Android, whoever starts a program says which directory has them ([design notes](design.md#what-a-program-reads-of-the-network)).

**A library that is opened in a program that set a named value begins as it should.** `environ` is a copy in the program's memory then, and
what lay behind that was taken for what the kernel says of the program: an application of Android ended at its first question
(`okl::auxval`), for each of them is such a program. The vectors are taken only where they read as the kernel's, and the kernel is asked otherwise.

**A program begins with no signal held.** It had the mask of its caller, who had it of theirs: an application of Android holds
`SIGUSR1` in all it starts, and a shell there never heard its own trap. Nothing above this interface can hold a signal or
release one, so a mask that was passed on was nobody's choice.

Corrected: a unit listed one program too many for a moment, while a program in it found out how names are given
to others. The trial is of a group of its own now.

An image that finds names by its loader starts others in a copy of its memory. With the memory itself it was left the names of the
program it had started last, and two starts at once wrote over one another's (4 % more for a start there; elsewhere nothing changes).

## What 0.28.13 mends

Two operations that a program of 32 bits (`i686-linux`) was refused, and one of 64 bits had:

- Beneath a handle whose names lead nowhere (`KAL_DIR_NO_RESOLVE`, 0.28.12) no directory was opened, no node marked and no
  socket reached: `kal_err_invalid`. No link was followed. `openat2` refuses the flag for large files beside the one for a
  node that is opened for its name alone, which `openat` passes over.
- A directory whose changes are kept apart was not made (`kal_fs_dir_apart`, 0.28.7): the message that hands it over was
  longer than what it held.

The specification's conformance suite runs on `i686-linux-musl` in this repository's CI, in every kind of examination.

## What 0.28.12 adds

openkal 0.27.6, on Linux, and built over openkal 0.27.4 and 0.27.5 as well (`src/interface.h`):

- **Names that lead nowhere** (`KAL_DIR_NO_RESOLVE`): `openat2` with `RESOLVE_NO_SYMLINKS` (Linux 5.6), for an operation the
  kernel has no such form of upon the directory above the last part. A pipe, a socket or a device is not opened.
- **Who may use a file that replaces another** (`KAL_RENAME_KEEP_ACCESS`, `src/rename.cpp`): its owner and group, the nine
  bits of its mode, and its list of others (`system.posix_acl_access`).
- **Whether a node may be written** (`kal_fs_set_writable_at`): the owner's bit of its mode, and all three of a directory's;
  nobody's where it may not be.
- **Which names were changed** in a directory whose changes are kept apart (`kal_fs_apart_begin`): what the overlay wrote. A
  directory that was made is told by its lacking the note of where it comes from (`user.overlay.origin`), since not every
  kernel marks one as opaque. A mark this implementation does not know is `kal_err_not_supported`.
- **A directory's names, committed** (`kal_fs_flush_dir`, `KAL_FS_PROP_DURABLE_NAMES`): `fsync` of the directory, opened again
  for reading, since the handle a program holds is one the kernel does not flush. Stated for the formats whose files last;
  ext4, XFS, btrfs and F2FS are observed with their power taken (`tests/names_outlast_a_loss_of_power.cpp`).
- **A directory's names** (`kal_event_watch`): `inotify`, one for a queue. On a volume another computer or program keeps it is
  refused, since the kernel tells there of this computer's changes alone. That the directory itself was removed is told by the
  one it is in, where this user may read that one.
- **A bound upon connecting** (`kal_timeout_conn_open`): `SO_SNDTIMEO`.

A machine's first program (`src/first.cpp`) keeps the kernel's time at that of the machine's clock, also after the machine
was held or the computer under it slept.

Corrected: a program started without grants in a directory that no name leads to, as one whose changes are kept
apart, was told that its first directory is called `(unreachable)/`; it is told `.`, as of one that was removed.
How such a program is given a name is in the [design notes](design.md).

Corrected: a program that manages others holds more at once: 4,096 directories whose changes are kept apart (128 before),
4,096 kept units (256), and 4,096 units with a limit or a question about their use (64). One more was refused as a lack of
memory, or as a failure of the device where it came by a message. A row that was never used costs nothing
(`tests/many_are_held_at_once.cpp`).

Corrected: a program may have as many descriptors as its user may, up to 65,536, and not the 1,024 a shell begins it with; what
it starts is begun with those, since a program that calls `select` knows no number above (`src/env.cpp`). One more than there is
room for is `kal_err_no_memory`; it was a failure of the device.

A machine's first program (`src/first.cpp`) takes `disk <name> <path>`, an ext4 on the disk of that name, which at `/` is the
program's root and its user's; shows at
`/etc/resolv.conf` who answers for names, where the kernel was told by `ip=`; has the kernel run images by it, so that a shell there
starts one as any program; and gives its user the nodes of the machine's
screens, of what is typed, pointed and touched, and of its sound, beside those of its graphics cards.
- **A message to every host of a link** (`KAL_DGRAM_PROP_BROADCAST`): `SO_BROADCAST` is set when a datagram endpoint is opened.

## What 0.28.11 changes

This implementation is built over openkal 0.27.4 as well as over 0.27.5. A build holds one openkal, and a platform names
it for every package; 0.28.10 asked for 0.27.5, so a build program that uses this package beside a target of a platform
that names 0.27.4 held a second openkal, which mcpp up to 2026.12.24.1 refuses. What 0.27.5 added is answered over either
(`src/interface.h`).

## What 0.28.10 adds

A machine's first program gives the render nodes of its graphics cards, `/dev/dri/renderD*`, to the user the
machine's program runs as (`src/first.cpp`), as it does the console and the control port: in a machine there is
no device manager that would.

A confined program that shares its starter's terminal finds it at `/dev/console` (`src/view.cpp`): `ttyname`
and what asks by it (`tty`, `tmux`, `gpg`) had no name for it before.

A machine's first program takes a place at `/` for the root (`src/first.cpp`): the shared tree is what the
machine's programs find at `/`, with the kernel's file systems, `/dev`, `/run` and `/tmp` moved into it, and what
the machine gives and the loader at `/run/.first` and `/run/.okrun`. `/run` belongs to the machine's user.

What an administrator prepared (`src/prepare.cpp`) can be taken back: the helper of a start and the rule that
names it are removed, the rule from the kernel as well.

## What 0.28.9 adds (openkal 0.27.5)

A program of this system that uses a library written above openkal states so by defining
`openkal_process_lent` (openkal 0.27.5, clause 10.2), and the process stays as it arranged it (`src/lent.h`,
`KAL_PROCESS_PROP_LENT`). A program that states nothing is as before, and so is one that defines `openkal_process_own`:
the program's own word stands over that of what it is composed with.

- **Signals.** `SIGPIPE` and the faults keep the treatment they have. A write that nobody reads withholds the signal
  from its own context, and takes back the one it raised (`src/lent.cpp`): three calls more for each write.
- **Directories.** The first is the one the program works in and the second its root, whenever a name beneath them is
  used. Neither is held: a volume can be unmounted, and a `chroot` holds for the library too. What a starter granted
  is not taken over.
- **Named values** are those the program has when one is asked for.
- **Not claimed:** requests to end, samples and touches, the report of a fault.

Whether a lock would be granted is answered without taking it (`KAL_LOCK_ASK`, `KAL_FS_PROP_LOCK_ASK`), by the
kernel's own question (`F_OFD_GETLK`).

Corrected: a program bound to its starter's life ends with the image that started it and not before
(`src/bound.cpp`). The kernel binds it to the context that created it, so a program started by a context that then
ended went with that context. It is now created by a context made for it, a clone of the caller's that ends with the
program or with the image: 16 KiB and one entry of the kernel's for each. The first context of an image ends with the
image and needs none.

Corrected: an attenuation gives its place back when the last handle of its tree is released (`src/rights.cpp`). The
table has 64, and the 65th attenuation in the life of a program was refused with `kal_err_no_memory`.

Corrected: what is wrong with an endpoint is told apart (`src/sys.h`, `src/endpoint.h`), for a connection and a datagram
alike: one that is taken is `kal_err_exists`, a connection to where nothing listens `kal_err_not_found`, an address this
machine does not have `kal_err_invalid`, a family it does not have `kal_err_not_supported`. Each was `kal_err_io`; a name
in a directory was told apart already.

## What 0.28.8 corrects

A message that carries a stream is received by a program whose standard input is closed. The stream then has
the lowest free number, 0, and 0.28.7 took that word for "no room": `kal_conn_recv` answered
`kal_err_no_memory`, the message and its handles were lost, and a program that ends with its peer's channel
ended or stood (`src/channel.cpp`). xlings' supervisor of a sandbox session closes its input; whether the
number was free when the message came was a race.

## What 0.28.7 adds (openkal 0.27.4)

- **A unit that keeps its programs** (`src/unit.cpp`, clause 7.26): a control group, from the user's
  service manager or beneath the program's own. `kal_process_job_members`, `_pause`, `_resume`,
  `_reference` and `kal_process_name` are provided for every unit.
- **What a started program is shown** (`src/view.cpp`, clauses 7.27 to 7.29): `KAL_SPAWN_GRANT_NAMES`, with
  `KAL_SPAWN_CONFINE` a process space of its own, `KAL_SPAWN_OWN_NETWORK`, `KAL_SPAWN_STARTS_IMAGES`.
  A start may carry 64 grants instead of 16. One that is found at its name already is left as it is, `/` too.
- **The helper** (`src/prepare.cpp`), for systems that let no ordinary program use a namespace it makes.
- **A directory whose changes are kept apart** (`src/apart.cpp`, clause 7.30), and `KAL_FS_PROP_DURABLE_FLUSH`.
- **When a file's entry last changed** (`kal_node_info::changed_ns`).
- **A machine's first program** (`src/first.cpp`). A program for which this implementation is the whole
  environment, started as process 1 under the name `init` where no `/proc` is mounted, is the first program
  of a machine: it moves to a root in memory, mounts what a Linux has, raises the loopback, and takes what it
  is to start from the shared tree of the tag `first`, a file `first` of lines (`place`, `memory`, `as`, `in`,
  `with`, `run`; the head of `src/first.cpp` states them). The program runs on the machine's control port
  where it has one, else its console, as the user named, in a control group of that user's where units are
  kept; an ok image is run by this program, which is its loader. What is left is reaped, the end is said on
  the console (`first: exit <n>` or `first: signal <n>`) and the machine is powered off. Started any other
  way the program is what it was.
- **A first program's units** (`src/unit.cpp`) are made in the group above the program's own,
  `openkal.program`, so that they have the controllers handed down.
- **A send through a queue** (`src/event.cpp`, clause 7.24): tried when it is submitted, then at each report
  until the peer has room.
- `KAL_PROCESS_PROP_TERMINATE_ASKS` (clause 7.31) is claimed: the request is the signal it was.

Corrected:

- A directory with fewer rights keeps them when it is sent in a message, and is refused beside the bytes of
  a stream; it arrived with all of them.
- A program started in `/` is supplied one directory; it was supplied two of one name.
- A rename that needs a copy (`EXDEV`: another volume, or a directory of what lies below in one whose
  changes are kept apart) is `kal_err_not_supported`; it was reported as a failure of the device.
- A message whose handles find no room, received through a queue, no longer waits for the queue's own lock.
- A program is told its own name (`AT_EXECFN`), `/dev/fd/<n>/<name>`; it was told `/dev/fd/<n>`. One that is several
  programs in one compares the last part with the name it is called by: every coreutils program of Ubuntu 26.04
  ended with "Requested utility `21' does not match executable name" (openxlings/xlings#788).

The suite of openkal 0.27.4 with `full,optional,secret,foreground,event,unit,apart,send`: 607 held, 0 did not
hold (Linux 6.8).

## What 0.28.6 adds (openkal 0.27.2)

**A started program off the network, and a unit's processor time** (`src/process.cpp`, clause 7.25).

- `KAL_SPAWN_NO_NETWORK` installs a seccomp filter in the started image before `execve` (after
  `no_new_privs`), inherited by every program it starts: `socket` is refused with `EACCES` for every
  family but `AF_UNIX` (a named connection) and `AF_NETLINK`, so IPv4 and IPv6 of every kind, the
  loopback included, and the families beneath or beside them (packet, vsock) are refused;
  `io_uring_setup` is refused with `EPERM` (a ring makes sockets without the call) and i386's
  `socketcall` with `EACCES`. The companion gate (i386 on x86_64, arm on aarch64, riscv32 on riscv64)
  is filtered by its own numbers, x32 through the native one; a program entering by any other gate
  is ended. `KAL_PROCESS_PROP_NO_NETWORK` is claimed where `SECCOMP_GET_ACTION_AVAIL` answers for
  both actions; elsewhere the flag is `kal_err_not_supported`.
- `kal_job_usage::cpu_ns` (`KAL_PROCESS_PROP_JOB_CPU`): the kernel accounts no process group, so the
  time is each member's own and its collected children's (`/proc/<pid>/stat` 14 to 17), and the last
  time seen of a member collected outside the unit (the program started here, collected at
  `kal_close`, is seen once more as it is), from the unit's first usage or limit; it never
  decreases.
- `KAL_JOB_LIMIT_PROCESSOR`: supervised beside the memory ceiling, looked at again after the time
  left over twice the processors (10 to 500 ms), the whole unit ended with `KAL_TERMINATED_LIMIT`.

The suite of openkal 0.27.2 with `full,optional`: 472 held, 0 did not hold.

## What 0.28.5 changes (openkal 0.27.1)

**A network or cluster volume makes links and second names** (`src/fs.cpp`, `volume_props`). The
formats 0.28.4 added --- NFS, Ceph, Lustre, GPFS, GFS2, OCFS2, eCryptfs --- now also claim
`KAL_FS_PROP_LINKS`, `KAL_FS_PROP_MAKE_LINKS` and `KAL_FS_PROP_HARD_LINKS`, which the kernel performs
there: `kal_fs_hard_link` answered `kal_err_not_supported` on NFS, where `linkat` makes the name, so
a program above this implementation that publishes by a second name (an image's C library's `link`)
was refused where the same program built for Linux was not. Measured on the NFSv3 export of CI
(`a_network_volume_makes_links_and_second_names`).

## What 0.28.4 changes (openkal 0.27.1)

**A network or cluster volume records whether a node may be started** (`src/fs.cpp`,
`volume_props`). The volume's properties are read from the format the kernel reports, and a format
outside the table was given the conservative set, which does not claim `KAL_FS_PROP_EXECUTABLE`:
on NFS `kal_fs_set_executable_at` answered `kal_err_not_supported`, the enquiry left the property
out, and a program copied onto the volume through a library that keeps the property (mcpplibs.os
0.4.19 `copy_file`) was refused at its start. NFS, Ceph, Lustre, GPFS, GFS2, OCFS2 and eCryptfs
keep the node's mode where it is stored, and now claim the property; their other answers are the
conservative set's, as before. Measured on an NFSv3 export
(`tests/a_network_volume_records_whether_a_node_may_be_started.cpp`, run in CI on a mount of the
runner).

## What 0.28.3 changes (openkal 0.27.1)

**The memory a program is told is what its control groups allow it** (`src/memory.cpp`,
`kal_memory_info`). The total was bounded by the `memory.max` of the program's own group, and what
can be given now by that limit less the group's whole use. The total is now the least limit of the
group and each ancestor: on the unified hierarchy `memory.max` and `memory.high` at every level, on
v1 the hierarchical limit; and what can be given now is that limit less what the group holds beyond
its inactive file cache, which the kernel takes back before it refuses the group, so a group that
has read a large tree is not told it has no room. The definition is the one mcpplibs.os 0.4.18 gives
natively and in an image (mcpp design 2026-12-21 §5.1). A machine whose groups set no limit is told
`MemTotal` and `MemAvailable`, as before.

## What 0.28.2 changes (openkal 0.27.1)

**A lock over the whole file excludes the programs that use `flock`** (`src/fs.cpp`). Linux keeps two
families of file lock, the record locks and `flock`, and neither excludes the other; `kal_fs_lock`
took the open-file record lock alone, so an openkal program and a program locking the same file by
`flock` both held it. A lock whose start and length are zero now takes the record lock and then
`flock`, both held by the open file description, and `kal_fs_unlock` over the whole file releases
both. A range is the record lock's alone, as before. When another program holds `flock`, the
record lock is given back and the call answers `kal_err_again`; a volume or a confinement where
`flock` cannot be taken keeps the record lock alone.

## What 0.28.1 adds (openkal 0.27.1)

**`openkal.event`** (`src/event.cpp`): many sources in one wait, over epoll, an eventfd and a
program's pidfd. The operation the caller submitted --- a read into its buffer, a write, a receive, an
accept, the wait for a program's end --- is performed inside the caller's own `kal_event_wait` once
epoll reports its descriptor, so nothing watches between two waits; a write moves what the
descriptor has room for at each report (at most `PIPE_BUF` bytes on a pipe, a socket's with
`MSG_DONTWAIT`) and completes once, with the whole buffer or the condition that stopped it. A regular file, which epoll refuses, is performed at submission. Every resource is
stated: pipes, both shapes of connection, files, terminals, and a program's end where the kernel
gives its descriptor (Linux 5.3). Releasing a source (`kal_close`) completes what is submitted upon it
with `kal_err_closed`.

## What 0.28.0 changes (openkal 0.27)

openkal 0.27 converges the surface (its `docs/model.md` is the model, `docs/migration/0.27.md` the
names), and this implementation follows it: what it provided behaves as before under the new names, and what is
new is stated here.

- **One release and one stream view** (`src/handle.cpp`): `kal_close` and `kal_stream_of` dispatch on
  the handle's kind to the unit of its interface. An owned stream (`KAL_KIND_STREAM_OWNED`) is a pipe's
  end or a stream received; a borrowed one is never closed.
- **One enquiry of properties** (`src/version.cpp`): `kal_props(KAL_IFACE_*)` answers what each
  interface's own enquiry did.
- **`openkal.conn`** (`src/conn.cpp`): one transport whose shape is the socket's own, so nothing is
  kept beside the descriptor. A stream is a TCP socket or an `AF_UNIX` stream socket; the message shapes
  are the `SOCK_SEQPACKET` pair of 0.27.5's channel; the stream with handles
  (`KAL_CONN_HANDLES`) is the `AF_UNIX` stream socket with `SCM_RIGHTS` beside the bytes, a received
  descriptor arriving as a file --- the convention a display server's protocol uses. A connection reached at a
  name binds at `/proc/self/fd/<dir>/<name>` as before.
- **A file with no name** (`KAL_OPEN_ANONYMOUS`): `memfd_create`, read, written and mapped like any file.
- **The pipe** is `kal_process_pipe`, and `KAL_PROCESS_PROP_PIPE`.

The sections below use the names of the openkal each version was written against.

## What 0.27.6 adds (openkal 0.26.4)

`KAL_TERM_PASS_OUTPUT`: what a program writes reaches the display as written. The kernel's
processing of output (`OPOST`) is off while the position is set, and every flag it governs
(`ONLCR` among them) is kept for when it is on again; the mode word reports it from the same
flag. A session that relays the terminal its command runs on needs it: a program drawing the
whole screen moves the cursor down with a lone line feed, which `ONLCR` turned into a move to the
next line's start. The terminal suite observes the byte through a pseudo terminal.

## What 0.27.5 adds (openkal 0.26.3)

**A unit in the terminal's foreground.** `KAL_SPAWN_FOREGROUND` makes the started
program, in the process group that is its unit, set the terminal's foreground group
to its own before it replaces itself --- where the caller's group holds the
foreground, and with every signal held, so the step is not stopped by `SIGTTOU`.
`kal_process_job_foreground` gives the foreground to a unit (`TIOCSPGRP`, with
`SIGTTOU` held) where the caller's group holds it, and takes it back where the
group holding it has no member left (`kill(-group, 0)` is `ESRCH`); nothing is
kept between the two (clause 7.20). Observed on a pseudo-terminal that leads a
session the test makes (`tests/openkal_0_27.cpp`).

**A program without a controlling terminal.** `KAL_SPAWN_NO_TERMINAL` makes the
started program call `setsid` instead of `setpgid`: it leads a session of its own,
whose group is the new unit when one is asked for, and `/dev/tty` cannot be opened
in it. A terminal among its streams (`TCGETS` answers on it), a foreground beside it
and a unit that exists are refused before anything is started (clause 7.21).

**A channel that carries handles** (`openkal.channel`, clause 7.22). A pair of
local sockets that keeps message boundaries (`SOCK_SEQPACKET`), and the kernel's
transfer of descriptors (`SCM_RIGHTS`, installed close-on-exec): a message is one
packet, received whole or not at all. Each packet begins with its handle count and
each handle's kind, so a stream comes back as a stream and a directory as a
directory; a message that does not fit is measured with a peek (`MSG_TRUNC`) that
asks for no descriptors, and stays. An endpoint placed where a stream goes is taken
back by the started program as the channel it is (`kal_channel_adopt` checks the
socket's type). `KAL_PROCESS_PROP_UNIT_HELD` is not claimed: a unit is a process
group, which a member may leave with `setsid` or `setpgid`. Observed across a start
in `tests/openkal_0_27.cpp`. **Reached by a name** (`kal_channel_listen_at`,
`kal_channel_accept`, `kal_channel_connect_at`): a listening socket of the same kind,
bound where `kal_net_listen_at` binds its own (`/proc/self/fd/<dir>/<name>`), so a
connector's packets wait in its queue until it is accepted, and a connection never
accepted is reset when the listener closes. The suite holds 449 observations with
every feature.

**The tables of attenuated directories take no bytes of a program.** The table of
handles (4,096 entries of 32 bytes) and the table of roots (64 of 168 bytes) began
with members initialised to -1 (no descriptor, no root, no record), so the compiler
placed both, 141,824 bytes, in `.data`: every program that links the attenuation
carried them in its file and loaded them, whether it attenuated a directory or
not. A free entry and a free root are now all zero bytes, an entry known to be in
use by its `used` flag and a root by `live` as before, and each is given its values
where it is made (`new_entry`, `new_root`): both tables lie in `.bss`. Measured
with omui's smallest terminal application, which links them through mcpplibs.os:
141,824 bytes fewer loaded (from `.data` to `.bss`), its behaviour the same.

## What 0.27.4 adds (openkal 0.26.2)

**`openkal.secret`, through the Secret Service.** A secret a program keeps for its
user goes where the user's other secrets are: the collection the alias `default`
names (`login`, unlocked when the user logs in) of whatever answers to
`org.freedesktop.secrets` on the session bus --- gnome-keyring, KWallet's
service, KeePassXC. The client is this package's own (`src/secret.cpp`): a
socket to the bus named by `DBUS_SESSION_BUS_ADDRESS` (a path or an abstract
name), or the user bus at `$XDG_RUNTIME_DIR/bus`; the bus's EXTERNAL
authentication; and the eleven calls the API needs, marshalled by hand, because a
C library's D-Bus client is not reachable from beneath the C library and a
loader that is one static program has none to load. A secret is found by the
attributes `service` and `username`, which are the ones gh's and Python's
keyring libraries and libsecret's `secret-tool` use for the same pair.

| The session | `kal_secret_open` |
| --- | --- |
| no bus, or one reached only by another transport | `kal_err_not_found` |
| a bus with nothing answering to `org.freedesktop.secrets` | `kal_err_not_found` |
| a service with no default collection (making one asks for a password) | `kal_err_again` |
| the default collection locked | `kal_err_again` |
| a reply not within five seconds | `kal_err_again` |

Nothing waits for a person: a prompt the service hands back --- to unlock, to
confirm a creation or a deletion --- is dismissed, never shown, and the operation
is `kal_err_again`. The session's encryption is `plain`: the bus is this user's
own socket, and a party able to read it can open the unlocked collection itself.
Sixteen stores may be open at once; each holds its connection and session, and
the bytes of a secret are overwritten when an operation returns.

`tests/secret_store.cpp` makes each of those sessions with a private bus that
activates nothing and a scratch gnome-keyring, and compares the attributes with
libsecret's `secret-tool` in both directions. `tools/scratch-secret-service.sh`
gives the conformance suite a store of its own (below).

## What 0.27.3 changes

**A start that states no preference leaves the environment as it was given**
(openkal 0.26.1, clause 7.17). A start removed every `KAL_RESOURCES` variable the
caller gave and wrote this process's own preference where it was not balanced, so
a program of the environment that is not an openkal program --- a compiler, a
shell --- received a variable its caller had not written, and a caller that
composed an environment could not start a program with the default. The variable
is now written only for a start that states a preference; a caller that passes its
own environment on passes its preference with it. The suite of 0.26.1 observes
both starts.

## What 0.27.2 fixes

**The riscv64 record of a signal's action is 32 bytes.** The kernel's record is
24 bytes (handler, flags, mask). qemu's user-mode translator (8.2, and 7.2) lays it
out with a restorer before the mask: it writes 32 bytes for the action it returns
and reads the mask at the fourth word. The eight bytes after a 24-byte record were
overwritten, measured as a started image whose reset of the signals' actions
returned to its first signal on every query and never reached the replacement.
The record carries a fourth word, the size musl gives it; no action this
implementation installs states a mask, so the kernel and the translator read the
same one.

**An ended program's record is read only where it was written.** The usage of an
ended program not yet collected is the fifth argument of `waitid`, which Linux
writes whole when it reports the program. qemu's user-mode translator (8.2) takes
the call without the argument, and the zeros it left were read as a program with
no processor time and a peak of nothing. The peak is preset to a value the kernel
never writes, so a record that was not written is known as such. The program is
then not yet collected, and its entry answers what the entry keeps: the processor
time through the program's clock and the page faults from `/proc/<pid>/stat`, as
for a running program. Its peak is in the record alone, and is reported as
unavailable (`KAL_PINFO_MEMORY` absent), not as zero.

`tests/arch/runs.cpp` checks that a queried action leaves the word after its record
intact, starts a program and reads its status, and reads its peak only as stated.

## What 0.27.1 adds

**riscv64.** The kernel's riscv64 gate (`ecall`, the number in `a7`, the arguments in
`a0` to `a5`) beside aarch64's, over the one table of numbers both take from the
kernel's architecture-independent header; riscv64 has no `renameat`, and a rename
that replaces is `renameat2` without flags there (`okl::renameat`). The thread pointer
is `tp`, the storage beginning at it (variant I without a gap); `_start` sets the
global pointer before anything else; `clone` is the generic order. Its kernel's
records: the `O_DIRECTORY` and `O_NOFOLLOW` of the architecture-independent header,
which x86_64 and i386 take as well, and a handler's record without a restorer (the
kernel returns through its vDSO's `__vdso_rt_sigreturn`), which every unit builds
through `okl::handler_action`; the clock is the vDSO's `__vdso_clock_gettime`. A
sample and a fault report read the context's `pc`, `sp` and `s0`, and the frame chain
from the two words below each frame pointer. Published instructions are made visible
to the instruction path through `riscv_flush_icache`, the maintenance the kernel
offers as a call of its own (`kal_exec_publish`, `kal_exec_publish_part`).

**A frame chain without `process_vm_readv`.** A kernel built without
CROSS_MEMORY_ATTACH, and qemu's user-mode translator (measured with 8.2.2), answer
ENOSYS, and every sample and fault report then ended at its first frame. The words
of a frame pass through a pipe of the read's own instead, whose write answers EFAULT
for an address that cannot be read.

`tools/arch-check.sh` (formerly `tools/word32-check.sh`) builds the implementation
standalone for i386 and riscv64 and runs `tests/arch/runs.cpp`, i386 on the x86_64
machine and riscv64 under `qemu-riscv64`: a file past four gibibytes, a node's kind
and size, a directory made, opened and listed, a rename into it, a task with its own
thread-local storage, the clock, the processor time, a sample holding the frames
above the work, and published instructions run.

## What 0.27 changes (openkal 0.26)

**A start is bounded by the kernel alone** (clause 7.6). An argument vector or an
environment of more than 512 entries was refused and reported as
`kal_err_no_memory`; the constant guarded no buffer, since both vectors are
allocated at their measured size. It is removed: the kernel bounds bytes, a quarter
of the stack limit in all and 128 KiB for one string, and its refusal (`E2BIG`) is
reported as `kal_err_no_space`, where it was `kal_err_io`.
`tests/a_start_is_bounded_by_the_kernel_alone.cpp` starts a shell with 2,000
arguments, with 2,000 variables, and with a string of 200 KiB.

**A unit's reference names its process space exactly** (clause 7.18). A reference
held the text of `/proc/self/ns/pid`, and the kernel gives the number of a
namespace that has ended to a later one (measured: four namespaces made one after
another bore one number), so a reference from one was answered in the next from a
process group that had nothing to do with it. The reference (`L3`) adds the start
of the space's first program. A reference of another boot is `empty`, and so is
one whose number a program of another start now holds: a number is given again
only once no program holds it as its group. A reference of another space of this
boot is refused by `kal_process_job_open` with `kal_err_not_supported`, as is one
in the earlier form (`L2`), which does not say which space it was made in.
`KAL_PROCESS_PROP_JOB_OBSERVE` is claimed only where the boot's name, the space
and the caller's start can be read. `tests/a_unit_reference_names_its_boot_and_space.cpp`.

## What 0.26.3 corrects

**The processor time on i386.** The program's processor time and the monotonic
clock read for an observation were read from the sixty-four bit `clock_gettime`
into records of two words, so the seconds were taken as the fraction and the
fraction was lost; both read `okl::ktimespec`, the record that call writes.
`tests/word32/runs.cpp` measures the processor time of 50 ms of work.

**The specification by its minor version.** The manifest declares `openkal =
"^0.25.0"`: an implementation written against a patch release conforms to every
later patch of that minor version (openkal clause 8), and a consumer that names
one resolves with it.

## What 0.26.2 adds

**i386** (openkal 0.25.1, clause 5.5). The kernel's i386 gate (`int $0x80`, the sixth
argument in `ebp`) and its own table of numbers; where a call has a sixty-four bit
time form that form is used (`clock_gettime64`, `ppoll_time64`, `futex_time64`,
`utimensat_time64`, `clock_nanosleep_time64`), and the status of a node comes from
`statx`, so no answer ends in 2038. The calls whose arguments differ between
architectures --- a position in two words (`_llseek`, `mmap2`, `pread64`,
`ftruncate64`), `statfs64`, `O_LARGEFILE` --- are functions of `src/sys.h` that every
caller uses on every architecture. The thread pointer is a segment set by
`set_thread_area` and given to a new context by `clone`. A handle is a thirty-two
bit word there: seventeen bits of descriptor and fifteen of generation; a program's
handle carries its number and its kind, and an opened program's descriptor.
The kernel's records whose layout follows the word are read at the word's offsets:
`waitid`'s `siginfo_t` (its union at twelve, not sixteen), the signal set
(sixty-four bits, `rt_sigprocmask` refused four bytes), and a handler is installed
with `SA_SIGINFO` so the kernel builds the frame `rt_sigreturn` leaves.
`tools/word32-check.sh` builds the implementation standalone for i386 and runs
`tests/word32/runs.cpp`: a file past four gibibytes, a task with its own
thread-local storage, a sleep through the sixty-four bit clock. Measured locally
with the family built for `i686-linux-musl` (openkal-musl and openkal-llvm-runtime
for i386): the specification's conformance suite, `full,optional`, 408 held and
none did not, the five not observed being x86_64's five.

Also: one record of `rt_sigaction` (the mask is the kernel's sixty-four bit set; it
was declared three times with an `unsigned long` mask) and one return from a
handler (it was written twice).

## What 0.26.1 corrects

**A handle is retired before its descriptor is closed.** A connection, a listener
and a datagram socket were closed first and retired second. The kernel gives a
closed number to the next open in any context, so a file opened by another context
between the two took the number with the generation the socket's handle still had,
and the retire then made the file's handle stale: its stream was answered as zero,
which is standard input, its reads returned nothing of the file, and its descriptor
was never closed (#53; measured there at about 150 files a second on four
processors, and 94 in 3.4 million opens by this package's test). Every release is
now one function, which retires and then closes.

**One release closes.** The generation is advanced by a compare-and-exchange from
the value the handle carries, so a second release of the same word, in the same
context or another, closes nothing. It is read and advanced through the atomic
operations.

**A released handle's stream is no stream.** `kal_fs_stream` and `kal_net_stream`
answer a handle that names no live descriptor with a word no descriptor has, and a
transfer upon it reports `kal_err_invalid`. They answered zero.

## What 0.26 adds (openkal 0.25)

**A second name for a file** (`kal_fs_hard_link`) is `linkat` with no flags, so a
final link receives the name itself. `KAL_FS_PROP_HARD_LINKS` is claimed on the
formats whose names the kernel keeps and that store several names for one node
(ext2/3/4, btrfs, xfs, f2fs, tmpfs, overlay, bcachefs, zfs, ntfs, hfsplus), and not
on FAT, exFAT, read-only formats or a format this implementation does not know. A
directory is refused with `kal_err_is_directory` before the call, because the
kernel's own answer (`EPERM`) names a permission; two volumes are refused by the
kernel with `EXDEV`, which is reported as `kal_err_not_supported`.

**The requests to end are counted.** The handler adds one to the stop word for each
request, and one where the count would wrap to zero, in a single compare-and-exchange,
so two handlers that interrupt one another each count.

## What 0.24 adds (openkal 0.23)

**A region at an address.** `kal_exec_alloc_at` maps the region with
`MAP_FIXED_NOREPLACE`, which refuses rather than replaces what is there; a kernel
before 4.17 reads the flag as a hint, so a mapping placed elsewhere is released
and the request refused. `KAL_EXEC_PROP_PLACE` is claimed.

**A part sealed, a part read in.** `kal_exec_seal_part` is `mprotect` to read
only, and `mseal` for `KAL_EXEC_SEAL_FOREVER` where the kernel has it (6.10;
`KAL_EXEC_PROP_SEAL_FOREVER` is claimed by asking it once). `KAL_EXEC_MAP_PREFETCH`
is `MAP_POPULATE`; `KAL_EXEC_MAP_BTI` is `PROT_BTI` on arm64, claimed where the
kernel accepts it.

**A handle with less** (`kal_fs_dir_attenuate`): a table indexed by descriptor,
consulted by every operation of `openkal.fs` that takes a directory and empty in
a program that attenuates nothing. A read-only handle refuses every change; one
that states nothing changes answers absence from a listing it has read, within
a budget the resource preference sets; a recorded one appends `<kind><name>\0`
to its record in batches, and `e\0` at `kal_exit` or the C library's
destructors. A grant carries its rights in `KAL_GRANT_RIGHTS`, and its record
as a descriptor after the grants.

**Confinement** (`KAL_SPAWN_CONFINE`, `KAL_PROCESS_PROP_CONFINE`): Landlock ABI 3
or later, set in the started image before it is replaced. Earlier ABIs cannot
restrict file truncation, so confinement is not claimed and a request is
refused before starting a program. The grants are the rules, by their rights; the program's own file,
`/proc` and `/dev/null` are added, and `PR_SET_NO_NEW_PRIVS` is set.

## What 0.24.1 fixes

Confinement requires Landlock ABI 3, which can restrict both `truncate(2)` and
`open(2)` with `O_RDONLY | O_TRUNC`. ABI 1 and 2 restrict opening a file for
writing but cannot prevent these changes to a file in a read-only grant.
The ABI cache uses atomic accesses when several threads first query process
properties or start a program concurrently. The regression test opens an
existing granted file for reading, attempts both raw truncation operations,
and checks that its length remains unchanged.

**Observation.** A fault is reported on an alternate stack from
`/proc/self/maps` and the ELF symbol tables, and the program is then ended as
the kernel ends it. Samples are `ITIMER_PROF` and `SIGPROF` into a ring a
handler writes without a lock. Touches: a part recorded is made readable and
not executable, and the handler makes each page executable again at its first
execution and records it; a fault that is not a touch is reported, or passed
to the program's own handler. `kal_process_info` reports minor and major
faults (`getrusage`, `/proc/<pid>/stat`). `kal_memory_info` is `MemAvailable`
within the cgroup's `memory.max`; economy sets `PR_SET_THP_DISABLE`.

## What 0.23 adds (openkal 0.22)

**The null device at a position.** `KAL_SPAWN_NULL_IN`, `KAL_SPAWN_NULL_OUT` and
`KAL_SPAWN_NULL_ERR` place `/dev/null` at the started program's standard input,
output or error; `KAL_PROCESS_PROP_NULL_STREAMS` is claimed. The device is opened
in the started image before it is replaced, so the caller holds no descriptor for
it. A flag beside a stream at the same position is `kal_err_invalid`.

## What 0.22 adds (openkal 0.21)

**Instructions from a file.** `kal_exec_map_part` maps the file's pages over part
of a region (`mmap` with `MAP_FIXED`, private), read, or read and executed;
`KAL_EXEC_PROP_FILE` is claimed. A volume mounted without execution reports
`kal_err_not_supported`.

**An ended program's processor time.** `kal_process_info` reports `cpu_ns` of a
started program that has ended from the same record as its peak memory
(`waitid(WNOWAIT)`'s usage), until `kal_process_close` collects it.

**A program is started without copying this one.** `kal_process_spawn` starts the
program with `clone(CLONE_VM | CLONE_VFORK)` on a stack of its own, as a C
library's `posix_spawn` does, and every request is held until it is replaced; the
started image sets each handled request to its default before it takes the
caller's mask. A copy of the address space (`clone` with `SIGCHLD` alone) copied
the page tables of the whole program and made each page it wrote afterwards fault
again: 1.4 ms in the kernel and about 1 900 faults for each worker a language
server started.

**An enquiry and an open read the name once.** `kal_fs_info` and `kal_fs_open`
check the name and terminate it for the kernel in one pass, the volume each
enquiry asks about is read without a lock (a sequence read before and after the
slots), and the answer is written straight into the caller's structure: what an
enquiry costs beyond the kernel's own fell from 28 ns to 19 ns.

**A chunk of `kal_alloc` is carved as it is used.** A free list threaded through
each 1 MiB chunk when it was mapped made the whole chunk resident; six classes in
use made 6 MiB resident in every program. A block is now carved when it is
handed out. An alignment wider than 4096 bytes is mapped, as a block of a class
is aligned only to its size or to the page.

## What 0.21 adds (openkal 0.20)

**Transfers at an offset.** `kal_fs_read_at` and `kal_fs_write_at` are the
kernel's `pread64` and `pwrite64`: one call each, and the file's position is
neither used nor moved. A write at an offset to a file opened for appending lands
at the end, which is this kernel's answer and one the specification names.

**Regions.** `openkal.region` is provided. With the kernel's default treatment of
memory (`vm.overcommit_memory` 0 or 1) a reservation is a mapping usable at once
(`MAP_NORESERVE`), `kal_region_commit` makes no call, returning the backing is
`madvise(MADV_DONTNEED)` and discarding is `madvise(MADV_FREE)`;
`KAL_REGION_PROP_OVERCOMMIT` is claimed. Where the kernel charges memory when it
is mapped (`vm.overcommit_memory` 2), a reservation is inaccessible and uncharged,
backing is `mprotect`, and returning it is a fresh inaccessible mapping over the
part; the property is not claimed. The mode is read once from /proc.

**The clock without a system call.** `kal_time_monotonic` and `kal_time_wall`
call the `clock_gettime` the kernel places in every program (the vDSO, found
through `AT_SYSINFO_EHDR`), and the system call remains where there is none.

**A volume is asked once.** Whether a file may be started is a property of its
volume as well as of its node (`KAL_INFO_EXECUTABLE`), and the volume's answer
(`fstatfs`) is kept by the device number the node reports: a `stat` that wants the
field makes one system call, not two. Eight volumes are kept.

**What a program and a unit use.** `kal_process_info` reports `KAL_PINFO_MEMORY`:
`VmRSS` and `VmHWM` of /proc/<pid>/status for a running program, and for a
started program that has ended its peak from the record the kernel keeps until it
is collected. `kal_process_wait` therefore waits without collecting
(`waitid(WNOWAIT)`) and `kal_process_close` collects: a caller that waits and
never releases the handle leaves the program in the kernel's table until it ends
itself, which the handle's ownership (clause 6.7) already asked it not to do.
`kal_timeout_wait_process` waits on the program's descriptor (`pidfd_open`, 5.3
and later) instead of polling.

A unit is a process group, and its use is the sum over the entries of /proc
whose group is the unit's --- every program in it, including those its members
started. Every visible program's group is queried; resident memory is read for
matching programs. If the group query is refused, the same /proc record supplies
both membership and memory. Nothing is retained between observations.
`KAL_PROCESS_PROP_JOB_USAGE` is claimed.

**A limit on a unit is supervised.** `kal_process_job_limit` starts, with the
first limit, a context that observes the limited units and ends a unit with
SIGKILL when it sees its use over the limit: every 500 ms while the use is below
half the limit, 200 ms below four fifths, 100 ms above. The longest interval is
therefore 500 ms. A program a limit ended is reported by `kal_process_wait` with
`KAL_TERMINATED_LIMIT`. `KAL_PROCESS_PROP_JOB_LIMIT_SUPERVISED` is claimed and
`KAL_PROCESS_PROP_JOB_LIMIT_HARD` is not: the kernel's own ceiling is a control
group, a program may make one only where the hierarchy was delegated to it, and
whether it was is the service manager's record rather than the kernel's --- on an
ordinary desktop the program's own slice is writable and is not delegated. A
program that holds a delegation and wants the kernel's ceiling uses it directly.
