// What the program asks by a name, asked outside (program.h).
//
// The kernel is asked with a name in which it follows no link but by what `find' went through. Whether the last part is a
// link is asked together with the thing itself where the call has a way to say `not through a link'.
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "numbers.h"
#include "direct.h"
#include "ready.h"
#include "untold.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }
const char* name_in(okl_long x) { return reinterpret_cast<const char*>(x); }

constexpr okl_long kNoFollow = 0x100, kEmptyName = 0x1000, kFollow = 0x400;    // AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH, AT_SYMLINK_FOLLOW
constexpr unsigned kKind = 0170000, kLink = 0120000, kPlain = 0100000;
constexpr int      kUnix = 1;
constexpr ksigset  kThis = ksigset{1} << 30;    // SIGSYS

bool readable(okl_long x) { return x < 0 || x >= 4096; }

okl_long as_it_is(okl_long n, const okl_long* x) { return ask(n, x[0], x[1], x[2], x[3], x[4], x[5]); }

// `x[at]' is a name beneath the descriptor `x[beneath]'; -1: beneath where the program is.
[[gnu::noinline]] okl_long with(okl_long n, okl_long* x, int beneath, int at, last how, bool writes) {
    if (!readable(x[at])) return -e_fault;
    place p;
    if (const okl_long r = find(beneath < 0 ? at_fdcwd : x[beneath], name_in(x[at]), how, p); failed(r)) return r;
    if (writes && p.read_only) return -e_rofs;
    if (beneath >= 0) x[beneath] = at_fdcwd;
    x[at] = as(p.at);
    return as_it_is(n, x);
}
bool empty(okl_long name) { return readable(name) && *name_in(name) == 0; }
bool is(const char* outside, unsigned kind) {
    kstat st{};
    return !failed(kfstatat(at_fdcwd, outside, &st, kNoFollow)) && (st.mode & kKind) == kind;
}

[[gnu::noinline]] okl_long open_(okl_long directory, okl_long name, okl_long flags, okl_long mode) {
    if (!readable(name)) return -e_fault;
    constexpr okl_long create = 0100, cut = 01000, path = 010000000, writes = 3;
    place p;
    const bool follows = (flags & o_nofollow) == 0;
    // Asked with `not a link' at once; what is one is gone through then.
    const bool at_once = follows && (flags & path) == 0;
    okl_long r = find(directory, name_in(name), at_once || !follows ? last::kept : last::followed, p);
    if (failed(r)) return r;
    for (bool again = false;; again = true) {
        okl_long asked = flags;
        if (p.read_only) {
            if ((flags & path) == 0 && ((flags & writes) != 0 || (flags & cut) != 0)) return -e_rofs;
            asked &= ~create;
        }
        if (at_once && !again) asked |= o_nofollow;
        r = kopenat(at_fdcwd, as(p.at), asked, mode);
        if (at_once && !again && (r == -e_loop || r == -e_notdir) && is(p.at, kLink)) {
            if (const okl_long e = find(directory, name_in(name), last::followed, p); failed(e)) return e;
            continue;
        }
        if (r == -e_acces && (flags & (writes | path)) == 0) return untold_file(p.at, flags);
        return r == -e_noent && p.read_only && (flags & create) != 0 ? -e_rofs : r;
    }
}

[[gnu::noinline]] okl_long stat_(okl_long directory, okl_long name, okl_long into, okl_long flags) {
    if ((flags & kEmptyName) != 0 && (name == 0 || empty(name))) return ask(c_newfstatat, directory, name, into, flags);
    if (!readable(name)) return -e_fault;
    place p;
    if (const okl_long r = find(directory, name_in(name), last::kept, p); failed(r)) return r;
    const okl_long r = ask(c_newfstatat, at_fdcwd, as(p.at), into, flags | kNoFollow);
    if (failed(r) || (flags & kNoFollow) != 0) return r;
    unsigned mode;
#if defined(__x86_64__)
    copy(&mode, reinterpret_cast<const char*>(into) + 24, sizeof mode);
#else
    copy(&mode, reinterpret_cast<const char*>(into) + 16, sizeof mode);
#endif
    if ((mode & kKind) != kLink) return r;
    if (const okl_long e = find(directory, name_in(name), last::followed, p); failed(e)) return e;
    return ask(c_newfstatat, at_fdcwd, as(p.at), into, flags);
}

// What a link of `/proc' says of this process is told in the program's names.
[[gnu::noinline]] okl_long readlink_(okl_long directory, okl_long name, okl_long into, okl_long room) {
    if (empty(name)) return ask(c_readlinkat, directory, name, into, room);
    if (!readable(name)) return -e_fault;
    place p;
    if (const okl_long r = find(directory, name_in(name), last::kept, p); failed(r)) return r;
    static constexpr char proc[] = "/proc/";
    for (int i = 0; i < 6; ++i) if (p.at[i] != proc[i]) return ask(c_readlinkat, at_fdcwd, as(p.at), into, room);
    char outside[kName], inside[kName];
    const okl_long r = ask(c_readlinkat, at_fdcwd, as(p.at), as(outside), sizeof outside - 1);
    if (failed(r) || outside[0] != '/') { if (!failed(r)) copy(reinterpret_cast<char*>(into), outside, static_cast<okl_uptr>(r < room ? r : room)); return failed(r) ? r : r < room ? r : room; }
    outside[r] = 0;
    const char* said = outside;
    char mine[kName];
    const okl_long m = ask(c_readlinkat, at_fdcwd, as("/proc/self/exe"), as(mine), sizeof mine - 1);
    if (m > 0) mine[m] = 0;
    const char* const end = p.at + p.n;
    if (m > 0 && p.n > 4 && equal(end - 4, "/exe") && equal(mine, outside)) said = own_name();
    else if (!failed(told(outside, inside, sizeof inside))) said = inside;
    const okl_uptr k = length(said), given = static_cast<okl_uptr>(room) < k ? static_cast<okl_uptr>(room) : k;
    copy(reinterpret_cast<char*>(into), said, given);
    return static_cast<okl_long>(given);
}

[[gnu::noinline]] okl_long two(okl_long n, okl_long from, okl_long a, okl_long to, okl_long b, okl_long flags, last how, bool moves) {
    if (!readable(a) || !readable(b)) return -e_fault;
    place p, q;
    if (const okl_long r = find(from, name_in(a), how, p); failed(r)) return r;
    if (const okl_long r = find(to, name_in(b), last::kept, q); failed(r)) return r;
    if (q.read_only || (moves && p.read_only)) return -e_rofs;
    // A directory or a link that is moved: what was no link may be one now.
    const bool plain = moves && is(p.at, kPlain);
    const okl_long r = ask(n, at_fdcwd, as(p.at), at_fdcwd, as(q.at), flags);
    if (!failed(r) && moves && !plain) changed();
    return r;
}

// A socket's name is one of a file. One that is too long outside is reached by its directory's descriptor.
[[gnu::noinline]] okl_long with_socket(okl_long n, okl_long* x, int at, bool made) {
    struct { unsigned short family; char path[108]; } a;
    const auto* const s = reinterpret_cast<const decltype(a)*>(x[at]);
    const okl_long size = x[at + 1];
    if (n != c_connect && s != nullptr && readable(x[at]) && size >= 12 && s->family == kNetlink) return made ? netlink_bind(x) : netlink_send(x);
    if (s == nullptr || !readable(x[at]) || size <= 2 || s->family != kUnix || s->path[0] == 0) return as_it_is(n, x);
    char name[109];
    const okl_uptr k = static_cast<okl_uptr>(size) - 2 < 108 ? static_cast<okl_uptr>(size) - 2 : 108;
    copy(name, s->path, k);
    name[k] = 0;
    place p;
    if (const okl_long r = find(at_fdcwd, name, made ? last::kept : last::followed, p); failed(r)) return r;
    if (made && p.read_only) return -e_rofs;
    a.family = kUnix;
    text t(a.path, sizeof a.path);
    okl_long directory = -1;
    if (p.n < sizeof a.path) t << p.at;
    else {
        char* leaf = p.at + p.n;
        while (leaf[-1] != '/') --leaf;
        leaf[-1] = 0;
        directory = kopenat(at_fdcwd, as(leaf - 1 == p.at ? "/" : p.at), o_path | o_directory | o_cloexec);
        if (failed(directory)) return directory;
        t << "/proc/self/fd/" << static_cast<okl_u64>(directory) << "/" << leaf;
        if (!t.ok) { ask(nr_close, directory); return -e_nametoolong; }
    }
    x[at] = as(&a);
    x[at + 1] = static_cast<okl_long>(3 + t.n);
    const okl_long r = as_it_is(n, x);
    if (directory >= 0) ask(nr_close, directory);
    return r;
}

// The signals the program holds: the one that brings its calls here is none of them, whatever it asks.
okl_long held_signals(okl_long* x, const interrupted* by) {
    if (x[3] != 8) return -e_inval;
    if (by == nullptr) {
        if (x[1] == 0) return as_it_is(c_rt_sigprocmask, x);
        ksigset set;
        copy(&set, reinterpret_cast<const void*>(x[1]), sizeof set);
        set &= ~kThis;
        return ask(c_rt_sigprocmask, x[0], as(&set), x[2], x[3]);
    }
    ksigset* const mask = by->held;
    const ksigset was = *mask;
    if (x[1] != 0) {
        ksigset set;
        copy(&set, reinterpret_cast<const void*>(x[1]), sizeof set);
        set &= ~kThis;
        switch (x[0]) {
            case 0: *mask = was | set; break;
            case 1: *mask = was & ~set; break;
            case 2: *mask = set; break;
            default: return -e_inval;
        }
    }
    if (x[2] != 0) copy(reinterpret_cast<void*>(x[2]), &was, sizeof was);
    return 0;
}
// The stack the program has for its signals. By a signal the kernel is told as that ends.
okl_long own_stack(okl_long* x, const interrupted* by) {
    constexpr int on = 1, off = 2;    // SS_ONSTACK, SS_DISABLE
#if defined(__x86_64__)
    constexpr okl_uptr least = 2048;
#else
    constexpr okl_uptr least = 5120;
#endif
    stack next{}, was{};
    if (x[0] != 0) {
        copy(&next, reinterpret_cast<const void*>(x[0]), sizeof next);
        if ((next.flags & off) == 0) signal_stack(reinterpret_cast<okl_uptr>(next.at), next.bytes, true);
    }
    if (by == nullptr) {
        if (const okl_long r = ask(c_sigaltstack, x[0] != 0 ? as(&next) : 0, as(&was)); failed(r)) return r;
    } else {
        was = *by->signals;
        // A program begins without one, and with the flags of the program before: the kernel, asked, goes by the size.
        if (was.bytes == 0) was.flags = off;
        const auto from = reinterpret_cast<okl_uptr>(was.at);
        const bool there = (was.flags & off) == 0 && by->at > from && by->at <= from + was.bytes;
        if (x[0] != 0) {
            if (there) return -e_perm;
            if ((next.flags & off) != 0) next.at = nullptr, next.bytes = 0;
            else if (next.bytes < least) return -e_nomem;
            *by->signals = next;
        }
        was.flags = (was.flags & off) != 0 ? off : there ? on : 0;
    }
    if (x[0] != 0 && (next.flags & off) != 0 && (was.flags & off) == 0) signal_stack(reinterpret_cast<okl_uptr>(was.at), was.bytes, false);
    if (x[1] != 0) copy(reinterpret_cast<void*>(x[1]), &was, sizeof was);
    return 0;
}
okl_long g_program_has[4];    // what the program said is to be done at SIGSYS: kept for it, and not done
okl_long at_a_signal(okl_long* x) {
    if (x[0] == 31) {
        okl_long was[4];
        copy(was, g_program_has, sizeof was);
        if (x[1] != 0) copy(g_program_has, reinterpret_cast<const void*>(x[1]), sizeof g_program_has);
        if (x[2] != 0) copy(reinterpret_cast<void*>(x[2]), was, sizeof was);
        return 0;
    }
    if (x[1] == 0) return as_it_is(c_rt_sigaction, x);
    k_sigaction a;
    copy(&a, reinterpret_cast<const void*>(x[1]), sizeof a);
    a.mask &= ~kThis;
    x[1] = as(&a);
    return as_it_is(c_rt_sigaction, x);
}
// Those that hold other signals while they wait: `x[at]' is the set.
okl_long waits_with(okl_long n, okl_long* x, int at) {
    if (x[at] == 0) return as_it_is(n, x);
    ksigset set;
    copy(&set, reinterpret_cast<const void*>(x[at]), sizeof set);
    set &= ~kThis;
    x[at] = as(&set);
    return as_it_is(n, x);
}

okl_long to_who_one_is(okl_long n, const okl_long* x) {
    const bool group = n == c_setgid || n == c_setregid || n == c_setresgid;
    const int  count = n == c_setresuid || n == c_setresgid ? 3 : n == c_setuid || n == c_setgid ? 1 : 2;
    const unsigned me = static_cast<unsigned>(ask(group ? nr_getgid : nr_getuid));
    for (int i = 0; i < count; ++i) if (static_cast<unsigned>(x[i]) != me && static_cast<unsigned>(x[i]) != ~0u) return -e_perm;
    return 0;
}

[[gnu::noinline]] okl_long where_one_is(okl_long into, okl_long room) {
    char outside[kName];
    const okl_long r = ask(c_getcwd, as(outside), sizeof outside);
    if (failed(r)) return r;
    const okl_long k = told(outside, reinterpret_cast<char*>(into), static_cast<okl_uptr>(room));
    return failed(k) ? k : k + 1;
}
[[gnu::noinline]] okl_long start_at(okl_long* x) {
    char* const* const argv = reinterpret_cast<char* const*>(x[2]);
    char* const* const envp = reinterpret_cast<char* const*>(x[3]);
    char name[kName];
    if (!empty(x[1])) {
        const char* const by = name_in(x[1]);
        if ((x[4] & kNoFollow) != 0) {
            place p;
            kstat st{};
            if (const okl_long r = find(x[0], by, last::kept, p); failed(r)) return r;
            if (!failed(kfstatat(at_fdcwd, p.at, &st, kNoFollow)) && (st.mode & 0170000) == 0120000) return -e_loop;
        }
        if (by[0] == '/' || static_cast<int>(x[0]) == at_fdcwd) return start(by, argv, envp);
        // Beneath a descriptor: by the name that has here, and this one as it was written. A script is told it, and one file that is several
        // programs reads there which it is to be.
        place p;
        p.found = name;
        if (const okl_long r = find(x[0], ".", last::followed, p); failed(r)) return r;
        const okl_uptr n = length(name), more = length(by);
        if (n + 1 + more >= sizeof name) return -e_nametoolong;
        if (n > 1) name[n] = '/';
        copy(name + (n > 1 ? n + 1 : n), by, more + 1);
        return start(name, argv, envp);
    }
    // Of a descriptor alone: by the name its file has, or, where it has none here, by the descriptor's, which this image opens before it is
    // another one.
    char link[32], outside[kName];
    text t(link, sizeof link);
    t << "/proc/self/fd/" << static_cast<okl_u64>(static_cast<unsigned>(x[0]));
    const okl_long r = ask(c_readlinkat, at_fdcwd, as(link), as(outside), sizeof outside - 1);
    if (failed(r)) return -e_badf;
    outside[r] = 0;
    return start(failed(told(outside, name, sizeof name)) ? link : name, argv, envp);
}
[[gnu::noinline]] okl_long link_of_descriptor(okl_long* x) {
    place p;
    if (const okl_long r = find(x[2], name_in(x[3]), last::kept, p); failed(r)) return r;
    return p.read_only ? -e_rofs : ask(c_linkat, x[0], x[1], at_fdcwd, as(p.at), x[4]);
}

#if defined(__x86_64__)
// Those a later call took the place of, by that: Android refuses an application most of them, and an older C library asks them. No filter
// of this loader brings one of these here.
[[gnu::noinline]] okl_long by_the_later(okl_long n, const okl_long* x) {
    struct seconds { okl_long whole, millionths; } s{};
    ktimespec t{};
    switch (n) {
        case c_poll: {
            const int ms = static_cast<int>(x[2]);
            t.sec = ms / 1000, t.nsec = ms % 1000 * 1000000;
            return ask(c_ppoll, x[0], x[1], ms < 0 ? 0 : as(&t), 0, 0);
        }
        case c_select: {
            if (x[4] == 0) return ask(c_pselect6, x[0], x[1], x[2], x[3], 0, 0);
            if (!readable(x[4])) return -e_fault;
            copy(&s, reinterpret_cast<const void*>(x[4]), sizeof s);
            if (s.whole < 0 || s.millionths < 0) return -e_inval;
            t.sec = s.whole + s.millionths / 1000000, t.nsec = s.millionths % 1000000 * 1000;
            const okl_long r = ask(c_pselect6, x[0], x[1], x[2], x[3], as(&t), 0);
            s = { t.sec, t.nsec / 1000 };    // what was left of it is said, as Linux does
            copy(reinterpret_cast<void*>(x[4]), &s, sizeof s);
            return r;
        }
        case c_epoll_wait: return ask(c_epoll_pwait, x[0], x[1], x[2], x[3], 0, sizeof(ksigset));
        case c_pause: return ask(c_ppoll, 0, 0, 0, 0, 0);
        case c_pipe: return ask(nr_pipe2, x[0], 0);
        case c_eventfd: return ask(c_eventfd2, x[0], 0);
        case c_signalfd: return ask(c_signalfd4, x[0], x[1], x[2], 0);
        case c_epoll_create: return static_cast<int>(x[0]) <= 0 ? -e_inval : ask(c_epoll_create1, 0);
        case c_inotify_init: return ask(c_inotify_init1, 0);
        case c_getpgrp: return ask(c_getpgid, 0);
        case c_fork: return ask(nr_clone, 17 /* SIGCHLD */, 0, 0, 0, 0);
        case c_time: {
            ask(nr_clock_gettime, 0 /* CLOCK_REALTIME */, as(&t));
            if (x[0] != 0) { if (!readable(x[0])) return -e_fault; copy(reinterpret_cast<void*>(x[0]), &t.sec, sizeof t.sec); }
            return t.sec;
        }
        case c_alarm: {
            struct { seconds every, next; } set{ {}, { static_cast<okl_long>(static_cast<unsigned>(x[0])), 0 } }, was{};
            if (const okl_long r = ask(c_setitimer, 0 /* ITIMER_REAL */, as(&set), as(&was)); failed(r)) return r;
            return was.next.whole + ((was.next.whole == 0 && was.next.millionths != 0) || was.next.millionths >= 500000);
        }
        default: return -e_nosys;
    }
}
#endif

}  // namespace

okl_long answer(okl_long n, okl_long* x, const interrupted* by) {
    const int kept = shared().kept;
    const auto is_kept = [&](okl_long fd) { return static_cast<int>(fd) == kept || static_cast<int>(fd) == kept + 1; };
    switch (n) {
        case c_openat:   return open_(x[0], x[1], x[2], x[3]);
        case c_newfstatat: return stat_(x[0], x[1], x[2], x[3]);
        case c_statx:
            if ((x[2] & kEmptyName) != 0 && (x[1] == 0 || empty(x[1]))) return as_it_is(n, x);
            return with(n, x, 0, 1, (x[2] & kNoFollow) != 0 ? last::kept : last::followed, false);
        case c_faccessat: x[3] = 0; [[fallthrough]];
        case c_faccessat2:
            if ((x[3] & kEmptyName) != 0 && empty(x[1])) return as_it_is(n, x);
            return with(n, x, 0, 1, (x[3] & kNoFollow) != 0 ? last::kept : last::followed, false);
        case c_readlinkat: return readlink_(x[0], x[1], x[2], x[3]);
        case c_mkdirat: case c_mknodat: case c_unlinkat: return with(n, x, 0, 1, last::kept, true);
        case c_fchmodat:  x[3] = 0; return with(n, x, 0, 1, last::followed, true);
        case c_fchmodat2: return with(n, x, 0, 1, (x[3] & kNoFollow) != 0 ? last::kept : last::followed, true);
        case c_fchownat:
            if ((x[4] & kEmptyName) != 0 && empty(x[1])) return as_it_is(n, x);
            return with(n, x, 0, 1, (x[4] & kNoFollow) != 0 ? last::kept : last::followed, true);
        case c_utimensat:
            if (x[1] == 0) return as_it_is(n, x);
            return with(n, x, 0, 1, (x[3] & kNoFollow) != 0 ? last::kept : last::followed, true);
        case c_renameat:  return two(c_renameat2, x[0], x[1], x[2], x[3], 0, last::kept, true);
        case c_renameat2: return two(n, x[0], x[1], x[2], x[3], x[4], last::kept, true);
        case c_linkat:
            if ((x[4] & kEmptyName) != 0 && empty(x[1])) return link_of_descriptor(x);
            return two(n, x[0], x[1], x[2], x[3], 0, (x[4] & kFollow) != 0 ? last::followed : last::kept, false);
        case c_symlinkat: {
            if (!readable(x[2])) return -e_fault;
            const okl_long r = with(n, x, 1, 2, last::kept, true);
            if (!failed(r)) changed();
            return r;
        }
        case c_chdir: case c_statfs: return with(n, x, -1, 0, last::followed, false);
        case c_truncate: return with(n, x, -1, 0, last::followed, true);
        case c_getxattr: case c_listxattr: return with(n, x, -1, 0, last::followed, false);
        case c_lgetxattr: case c_llistxattr: return with(n, x, -1, 0, last::kept, false);
        case c_setxattr: case c_removexattr: return with(n, x, -1, 0, last::followed, true);
        case c_lsetxattr: case c_lremovexattr: return with(n, x, -1, 0, last::kept, true);
        case c_inotify_add_watch: return with(n, x, -1, 1, (x[2] & 0x02000000 /* IN_DONT_FOLLOW */) != 0 ? last::kept : last::followed, false);
        case c_getcwd: return where_one_is(x[0], x[1]);
        case c_execve: return start(name_in(x[0]), reinterpret_cast<char* const*>(x[1]), reinterpret_cast<char* const*>(x[2]));
        case c_execveat: return start_at(x);
        case c_connect: return with_socket(n, x, 1, false);
        case c_bind:    return with_socket(n, x, 1, true);
        case c_sendto:  return with_socket(n, x, 4, false);
        case c_getsockname: return socket_name(x);
        case c_mmap:     return mapped(x);       // these two of what lays programs out alone: no signal is raised at them
        case c_mprotect: return forbidden(x);
        case c_rt_sigaction:   return at_a_signal(x);
        case c_rt_sigprocmask: return held_signals(x, by);
        case c_sigaltstack:    return own_stack(x, by);
        case c_rt_sigsuspend:  return waits_with(n, x, 0);
        case c_ppoll:          return waits_with(n, x, 3);
        case c_epoll_pwait: case c_epoll_pwait2: return waits_with(n, x, 4);
        case c_pselect6: {
            if (x[5] == 0) return as_it_is(n, x);
            okl_long pair[2];
            copy(pair, reinterpret_cast<const void*>(x[5]), sizeof pair);
            ksigset set;
            if (pair[0] != 0) { copy(&set, reinterpret_cast<const void*>(pair[0]), sizeof set); set &= ~kThis; pair[0] = as(&set); }
            x[5] = as(pair);
            return as_it_is(n, x);
        }
        // The descriptors every program of the start finds the others' names by, and starts them.
        case c_close: return is_kept(x[0]) ? -e_badf : as_it_is(n, x);
        case c_dup3:  return is_kept(x[1]) ? -e_badf : as_it_is(n, x);
        case c_close_range: {
            const auto from = static_cast<unsigned>(x[0]), to = static_cast<unsigned>(x[1]), one = static_cast<unsigned>(kept);
            if (from > one + 1 || to < one) return as_it_is(n, x);
            okl_long r = 0;
            if (from < one) r = ask(n, from, one - 1, x[2]);
            if (!failed(r) && to > one + 1) r = ask(n, one + 2, to, x[2]);
            return r;
        }
        case c_setuid: case c_setgid: case c_setreuid: case c_setregid: case c_setresuid: case c_setresgid: return to_who_one_is(n, x);
#if defined(__x86_64__)
        case c_open:   return open_(at_fdcwd, x[0], x[1], x[2]);
        case c_creat:  return open_(at_fdcwd, x[0], 01101, x[1]);
        case c_stat:   return stat_(at_fdcwd, x[0], x[1], 0);
        case c_lstat:  return stat_(at_fdcwd, x[0], x[1], kNoFollow);
        case c_dup2:   return is_kept(x[1]) ? -e_badf : x[0] == x[1] ? (failed(ask(nr_fcntl, x[0], 1 /* F_GETFD */)) ? -e_badf : x[1]) : ask(nr_dup3, x[0], x[1], 0);
        case c_readlink: return readlink_(at_fdcwd, x[0], x[1], x[2]);
        case c_rename: return two(c_renameat2, at_fdcwd, x[0], at_fdcwd, x[1], 0, last::kept, true);
        case c_link:   return two(c_linkat, at_fdcwd, x[0], at_fdcwd, x[1], 0, last::kept, false);
        case c_access: { okl_long y[6] = { at_fdcwd, x[0], x[1] }; return with(c_faccessat, y, 0, 1, last::followed, false); }
        case c_mkdir:  { okl_long y[6] = { at_fdcwd, x[0], x[1] }; return with(c_mkdirat, y, 0, 1, last::kept, true); }
        case c_mknod:  { okl_long y[6] = { at_fdcwd, x[0], x[1], x[2] }; return with(c_mknodat, y, 0, 1, last::kept, true); }
        case c_rmdir:  { okl_long y[6] = { at_fdcwd, x[0], 0x200 /* AT_REMOVEDIR */ }; return with(c_unlinkat, y, 0, 1, last::kept, true); }
        case c_unlink: { okl_long y[6] = { at_fdcwd, x[0] }; return with(c_unlinkat, y, 0, 1, last::kept, true); }
        case c_chmod:  { okl_long y[6] = { at_fdcwd, x[0], x[1] }; return with(c_fchmodat, y, 0, 1, last::followed, true); }
        case c_chown: case c_lchown: { okl_long y[6] = { at_fdcwd, x[0], x[1], x[2], n == c_lchown ? kNoFollow : 0 }; return with(c_fchownat, y, 0, 1, n == c_lchown ? last::kept : last::followed, true); }
        case c_symlink: { okl_long y[6] = { x[0], at_fdcwd, x[1] }; return answer(c_symlinkat, y, by); }
        case c_utime: case c_utimes: case c_futimesat: {
            const okl_long directory = n == c_futimesat ? x[0] : at_fdcwd, name = n == c_futimesat ? x[1] : x[0], when = n == c_futimesat ? x[2] : x[1];
            okl_long t[4], y[6] = { directory, name, when == 0 ? 0 : as(t) };
            if (when != 0) {
                const auto* const w = reinterpret_cast<const okl_long*>(when);
                if (n == c_utime) t[0] = w[0], t[1] = 0, t[2] = w[1], t[3] = 0;
                else t[0] = w[0], t[1] = w[1] * 1000, t[2] = w[2], t[3] = w[3] * 1000;
            }
            return answer(c_utimensat, y, by);
        }
        case c_poll: case c_pipe: case c_select: case c_pause: case c_alarm: case c_fork: case c_getpgrp: case c_time: case c_epoll_create:
        case c_epoll_wait: case c_inotify_init: case c_signalfd: case c_eventfd: return by_the_later(n, x);
#endif
        default: break;
    }
    // What the system refuses by a signal, and what is not to be had here: `clone3' would forget who answers, and what
    // `openat2' and `io_uring' ask does not come here. Every C library has another way.
    return -e_nosys;
}

}  // namespace okl::lnx
#endif
