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
#include "held.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }
const char* name_in(okl_long x) { return reinterpret_cast<const char*>(x); }

constexpr okl_long kNoFollow = 0x100, kEmptyName = 0x1000, kFollow = 0x400;    // AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH, AT_SYMLINK_FOLLOW
constexpr okl_long kRemovesDirectory = 0x200;    // AT_REMOVEDIR
constexpr unsigned kKind = 0170000, kLink = 0120000, kPlain = 0100000, kFolder = 0040000, kDevice = 0020000, kPipe = 0010000;
constexpr int      kUnix = 1;
constexpr ksigset  kThis = ksigset{1} << 30;    // SIGSYS

okl_long as_it_is(okl_long n, const okl_long* x) { return ask(n, x[0], x[1], x[2], x[3], x[4], x[5]); }

// --- the program's memory ------------------------------------------------------------------
//
// THE KERNEL ANSWERS A PLACE THAT IS NOT THERE WITH EFAULT, and programs ask whether one is by that. So it is asked before anything is read
// or written there: with a thing to be waited for at no descriptor, which it reads first; to be written, with the signals that are held.

constexpr okl_uptr kPage = 4096;    // the smallest there is
bool there(okl_long at, okl_uptr n) {
    if (at >= 0 && at < static_cast<okl_long>(kPage)) return false;
    const okl_uptr from = static_cast<okl_uptr>(at), to = from + n;
    for (okl_uptr p = from; p < to; p = (p & ~(kPage - 1)) + kPage) if (!is_there(p)) return false;
    return true;
}
bool writable(okl_long at, okl_uptr n) {
    if (at >= 0 && at < static_cast<okl_long>(kPage)) return n == 0;
    if (n < sizeof(ksigset)) return there(at, n);
    const okl_uptr from = static_cast<okl_uptr>(at), last = from + n - sizeof(ksigset);
    for (okl_uptr p = from;; p = (p & ~(kPage - 1)) + kPage) {
        if (p > last) p = last;
        if (!is_there(p) || !is_there(p + sizeof(ksigset) - 1)) return false;
        ksigset was;    // what is there may still be read
        copy(&was, reinterpret_cast<const void*>(p), sizeof was);
        if (failed(ask(nr_rt_sigprocmask, 0, 0, static_cast<okl_long>(p), sizeof was))) return false;
        copy(reinterpret_cast<void*>(p), &was, sizeof was);
        if (p == last) return true;
    }
}
// A name, or a list that ends with nothing, as far as it goes.
template <class T> bool all_there(okl_long at) {
    const T* p = reinterpret_cast<const T*>(at);
    do {
        if (!there(as(p), sizeof(T))) return false;
        for (const okl_uptr page = reinterpret_cast<okl_uptr>(p) / kPage; reinterpret_cast<okl_uptr>(p) / kPage == page; ++p) if (*p == 0) return true;
    } while (true);
}
bool name_there(okl_long at) { return all_there<char>(at); }
bool list_there(okl_long at) { return at == 0 || all_there<okl_long>(at); }

// --- what may wait -------------------------------------------------------------------------

okl_long waits(okl_long n, const okl_long* x, interrupted* by) {
    if (by == nullptr) return as_it_is(n, x);
    by->waits = n;
    for (int i = 0; i < 6; ++i) by->x[i] = x[i];
    return 0;
}
// Where something is still to be done when it has waited, or this image becomes another: the program's signals come on this stack.
void let_signals(const interrupted* by) {
    if (by == nullptr || by->held == nullptr) return;
    const ksigset set = *by->held & ~kThis;
    ask(nr_rt_sigprocmask, 2 /* SIG_SETMASK */, as(&set), 0, sizeof set);
}

// --- names ---------------------------------------------------------------------------------

unsigned kind_of(const char* outside, okl_long how = kNoFollow) {    // 0: there is nothing
    kstat st{};
    return failed(kfstatat(at_fdcwd, outside, &st, how)) ? 0 : st.mode & kKind;
}
// Where a directory on the way is missing nothing is there, whatever is asked, and the kernel need not say it once more.
okl_long found(okl_long beneath, const char* name, last how, place& p) {
    p.nowhere = false;
    const okl_long r = find(beneath, name, how, p);
    return failed(r) || !p.nowhere ? r : -e_noent;
}
bool only_read(const place& p) { return p.read_only || leads_to_read_only(p.at); }

// What the kernel refuses a held program by a name (held.cpp).
constexpr bool changes_attributes(okl_long n) {
    return n == c_fchmodat || n == c_fchmodat2 || n == c_fchownat || n == c_utimensat || n == c_setxattr || n == c_lsetxattr || n == c_removexattr || n == c_lremovexattr;
}
// `x[at]' is a name beneath the descriptor `x[beneath]'; -1: beneath where the program is.
[[gnu::noinline]] okl_long with(okl_long n, okl_long* x, int beneath, int at, last how, bool writes) {
    if (!name_there(x[at])) return -e_fault;
    place p;
    if (const okl_long r = found(beneath < 0 ? at_fdcwd : x[beneath], name_in(x[at]), how, p); failed(r)) return r;
    // As the kernel says it of a mount: what has a directory laid over it is not taken away, and what is not there is that first.
    if (n == c_unlinkat && p.point == place::at_it && (x[2] & kRemovesDirectory) != 0) return -e_busy;
    if (writes && only_read(p)) {
        if (n == c_unlinkat) return -e_rofs;
        kstat st{};
        const okl_long r = kfstatat(at_fdcwd, p.at, &st, kNoFollow);
        if (how == last::itself) return failed(r) ? -e_rofs : -e_exist;
        return failed(r) ? r : -e_rofs;
    }
    if (shared().guarded == 2 && changes_attributes(n)) return guarded_change(n, p.at, x);
    if (beneath >= 0) x[beneath] = at_fdcwd;
    x[at] = as(p.at);
    const okl_long r = as_it_is(n, x);
    if (n == c_chdir && !failed(r)) is_here(p.by, p.at);
    return r;
}
// The same of a file this program has open, which may be of a grant that is only read.
okl_long of_descriptor(okl_long n, okl_long* x) {
    if (shared().guarded != 2) return as_it_is(n, x);
    const int fd = static_cast<int>(x[0]);
    if (fd < 0) return -e_badf;
    if (n == c_fsetxattr) return guarded_change(c_setxattr, "", x, fd);
    if (n == c_fremovexattr) return guarded_change(c_removexattr, "", x, fd);
    // As the forms with a name have it: what is asked for is their third.
    const okl_long y[6] = { fd, 0, n == c_fchmod || n == c_fchown ? x[1] : x[2], n == c_fchown ? x[2] : n == c_fchownat ? x[3] : 0, 0, 0 };
    return guarded_change(n == c_fchmod || n == c_fchmodat2 ? c_fchmodat : n == c_fchown ? c_fchownat : n, "", y, fd);
}
bool empty(okl_long name) { return there(name, 1) && *name_in(name) == 0; }
bool starts_with(const char* s, const char* with) {
    while (*with != 0 && *s == *with) ++s, ++with;
    return *with == 0;
}

[[gnu::noinline]] okl_long open_(okl_long directory, okl_long name, okl_long flags, okl_long mode, interrupted* by) {
    if (!name_there(name)) return -e_fault;
    constexpr okl_long create = 0100, only_new = 0200, cut = 01000, no_wait = 04000, path = 010000000, writes = 3;
    place p;
    const bool follows = (flags & o_nofollow) == 0;
    okl_long r = found(directory, name_in(name), follows && (flags & path) != 0 ? last::followed : last::kept, p);
    if (failed(r)) return r;
    if ((flags & path) != 0) {
        r = kopenat(at_fdcwd, as(p.at), flags, mode);
        is_of(r, p.by, p.at);
        return r;
    }
    // What is a link is gone through once that is known. The last of a name may be one of `/proc', which the kernel follows. Whether it is
    // something that may wait is looked at where a signal could end that.
    const bool changes = (flags & writes) != 0 || (flags & (cut | create)) != 0, may_end = by != nullptr && by->held != nullptr;
    for (bool again = false;; again = true) {
        const bool refused = changes && only_read(p);
        if (shared().guarded == 2 && starts_with(p.at, "/dev/pts/") && p.at[9] >= '0' && p.at[9] <= '9')
            if (const okl_long given = own_terminal(p.at, flags); given != -e_acces) return given;
        const unsigned kind = refused || may_end ? kind_of(p.at, again ? 0 : kNoFollow) : 0;
        if (follows && !again && kind == kLink) {
            if (const okl_long e = found(directory, name_in(name), last::followed, p); failed(e)) return e;
            continue;
        }
        okl_long asked = flags;
        const bool special = kind == kPipe || kind == kDevice;
        if (refused) {
            if (kind == 0) { kstat st{}; const okl_long e = kfstatat(at_fdcwd, p.at, &st, 0); return e == -e_noent && (flags & create) != 0 ? -e_rofs : failed(e) ? e : -e_again; }
            if ((flags & (create | only_new)) == (create | only_new)) return -e_exist;
            if (!special && ((flags & writes) != 0 || (flags & cut) != 0)) return -e_rofs;
            asked &= ~create;
        }
        if (follows && !again) asked |= o_nofollow;
        if (special && (flags & no_wait) == 0) {    // a terminal, or a pipe that has nobody at its other end
            okl_long x[6] = { at_fdcwd, as(p.at), again ? asked : asked & ~static_cast<okl_long>(o_nofollow), mode };
            if (by != nullptr) { copy(by->room, p.at, length(p.at) + 1); x[1] = as(by->room); }
            return waits(c_openat, x, by);
        }
        r = kopenat(at_fdcwd, as(p.at), asked, mode);
        if (follows && !again && (r == -e_loop || r == -e_notdir) && kind_of(p.at) == kLink) {
            if (const okl_long e = found(directory, name_in(name), last::followed, p); failed(e)) return e;
            continue;
        }
        if (r == -e_acces && shared().guarded == 2 && starts_with(p.at, "/proc/"))
            if (const okl_long given = guarded_proc(p.at, flags); given != -e_acces) return given;
        if (r == -e_acces && shared().guarded == 2 && (flags & writes) == 0 && kind_of(p.at, 0) == kFolder)
            if (const okl_long given = guarded_listing(p.at, flags); given != -e_acces) { is_of(given, p.by, p.at); return given; }
        if (r == -e_acces && (flags & writes) == 0) return untold_file(p.at, flags);
        is_of(r, p.by, p.at);
        return r;
    }
}
[[gnu::noinline]] okl_long go_to(okl_long descriptor) {
    const okl_long r = ask(c_fchdir, descriptor);
    if (!failed(r)) is_where(descriptor);
    return r;
}

// How a terminal is set, and other things of a descriptor.
[[gnu::noinline]] okl_long control(const okl_long* x) {
    if (!is_of_a_terminal(x[1])) return as_it_is(c_ioctl, x);
    terminal_set now;
    const bool asks = static_cast<unsigned>(x[1]) == kTerminal[0];
    if (asks ? !writable(x[2], sizeof now) : !there(x[2], sizeof now)) return -e_fault;
    if (!asks) copy(&now, reinterpret_cast<const void*>(x[2]), sizeof now);
    const okl_long r = terminal(x[0], x[1], now);
    if (asks && !failed(r)) copy(reinterpret_cast<void*>(x[2]), &now, sizeof now);
    return r;
}
// One more descriptor of the same.
okl_long once_more(okl_long n, const okl_long* x) {
    const okl_long r = as_it_is(n, x);
    if (!failed(r)) is_of_the_same(r, x[0]);
    return r;
}

[[gnu::noinline]] okl_long access_(okl_long n, okl_long* x, last how) {
    constexpr okl_long write = 2;
    if (!name_there(x[1])) return -e_fault;
    place p;
    if (const okl_long r = found(x[0], name_in(x[1]), how, p); failed(r)) return r;
    const okl_long r = ask(n, at_fdcwd, as(p.at), x[2], x[3]);
    if (failed(r) || (x[2] & write) == 0 || !only_read(p)) return r;
    const unsigned kind = kind_of(p.at);
    return kind == kPlain || kind == kFolder || kind == kLink ? -e_rofs : r;
}

[[gnu::noinline]] okl_long stat_(okl_long directory, okl_long name, okl_long into, okl_long flags) {
    if ((flags & kEmptyName) != 0 && (name == 0 || empty(name))) return ask(c_newfstatat, directory, name, into, flags);
    if (!name_there(name)) return -e_fault;
    place p;
    if (const okl_long r = found(directory, name_in(name), last::kept, p); failed(r)) return r;
    const okl_long r = ask(c_newfstatat, at_fdcwd, as(p.at), into, flags | kNoFollow);
    if (failed(r) || (flags & kNoFollow) != 0) return r;
    unsigned mode;
#if defined(__x86_64__)
    copy(&mode, reinterpret_cast<const char*>(into) + 24, sizeof mode);
#else
    copy(&mode, reinterpret_cast<const char*>(into) + 16, sizeof mode);
#endif
    if ((mode & kKind) != kLink) return r;
    if (const okl_long e = found(directory, name_in(name), last::followed, p); failed(e)) return e;
    return ask(c_newfstatat, at_fdcwd, as(p.at), into, flags);
}

// What a link of `/proc' says is told in the program's names.
[[gnu::noinline]] okl_long readlink_(okl_long directory, okl_long name, okl_long into, okl_long room) {
    if (!name_there(name)) return -e_fault;
    if (*name_in(name) == 0) return ask(c_readlinkat, directory, name, into, room);
    place p;
    if (const okl_long r = found(directory, name_in(name), last::kept, p); failed(r)) return r;
    static constexpr char proc[] = "/proc/";
    for (int i = 0; i < 6; ++i) if (p.at[i] != proc[i]) return ask(c_readlinkat, at_fdcwd, as(p.at), into, room);
    if (static_cast<int>(room) <= 0) return -e_inval;
    char outside[kName], inside[kName];
    const okl_long r = ask(c_readlinkat, at_fdcwd, as(p.at), as(outside), sizeof outside - 1);
    if (failed(r)) return r;
    outside[r] = 0;
    const char* said = outside;
    if (outside[0] == '/') {
        char mine[kName];
        const okl_long m = ask(c_readlinkat, at_fdcwd, as("/proc/self/exe"), as(mine), sizeof mine - 1);
        if (m > 0) mine[m] = 0;
        if (m > 0 && p.n > 4 && equal(p.at + p.n - 4, "/exe") && equal(mine, outside)) {
            okl_u64 number = 0;
            for (const char* s = p.at + 6; *s >= '0' && *s <= '9'; ++s) number = number * 10 + static_cast<okl_u64>(*s - '0');
            said = name_of(number);
            if (said == nullptr) return -e_noent;    // one of another start: what it runs is not known here
        } else if (!failed(told(outside, inside, sizeof inside, whose_link(p.at)))) said = inside;
    }
    const okl_uptr k = length(said), given = static_cast<okl_uptr>(static_cast<int>(room)) < k ? static_cast<okl_uptr>(static_cast<int>(room)) : k;
    if (!writable(into, given)) return -e_fault;
    copy(reinterpret_cast<char*>(into), said, given);
    return static_cast<okl_long>(given);
}

[[gnu::noinline]] okl_long two(okl_long n, okl_long from, okl_long a, okl_long to, okl_long b, okl_long flags, last how) {
    if (!name_there(a) || !name_there(b)) return -e_fault;
    place p, q;
    if (const okl_long r = found(from, name_in(a), how, p); failed(r)) return r;
    if (const okl_long r = found(to, name_in(b), last::itself, q); failed(r)) return r;
    const bool moves = n == c_renameat2;
    // What is given at a name has no other, and nothing takes its place; the names beneath one that is moved would not go with it.
    if (moves && (p.point != place::none || q.point == place::at_it)) return -e_busy;
    if (q.read_only || (moves && p.read_only)) return -e_rofs;
    // A second name for what may only be read would be one to write it by: it is as on another volume.
    if (!moves && only_read(p)) return -e_xdev;
    // A directory or a link that is moved: what was no link may be one now.
    const bool plain = moves && kind_of(p.at) == kPlain;
    const okl_long r = ask(n, at_fdcwd, as(p.at), at_fdcwd, as(q.at), flags);
    if (!failed(r) && moves && !plain) changed();
    return r;
}

// --- sockets -------------------------------------------------------------------------------
//
// A SOCKET'S NAME IS ONE OF A FILE. One that is too long outside is reached by its directory's descriptor, and the kernel tells that to
// whoever asks who a socket or a message is of: which name was meant is written down for all programs of the start.

struct named { unsigned short family; char path[108]; };
constexpr okl_uptr kHead = 2;    // of `named', before the path

okl_u64 number_of(const char* s) {
    okl_u64 h = 0xcbf29ce484222325ull;
    for (; *s != 0; ++s) h = (h ^ static_cast<unsigned char>(*s)) * 0x100000001b3ull;
    return h | 1;
}
void remember(const char* outside, const char* given) {
    const okl_u64 h = number_of(outside);
    socket_said& at = shared().sockets[(h >> 8) % kSockets];
    __atomic_store_n(&at.state, 0, __ATOMIC_SEQ_CST);
    copy(at.outside, outside, length(outside) + 1);
    copy(at.given, given, length(given) + 1);
    __atomic_store_n(&at.state, h, __ATOMIC_RELEASE);
}
// The name in `a', which the kernel gave, as the program knows it. `n': how long all of it is.
void name_again(named& a, okl_u32& n) {
    if (n <= kHead || a.family != kUnix || a.path[0] != '/') return;
    const okl_uptr k = n - kHead < sizeof a.path ? n - kHead : sizeof a.path - 1;
    char outside[sizeof a.path + 1], inside[kName];
    copy(outside, a.path, k);
    outside[k] = 0;
    const okl_u64 h = number_of(outside);
    const socket_said& at = shared().sockets[(h >> 8) % kSockets];
    bool known = __atomic_load_n(&at.state, __ATOMIC_ACQUIRE) == h && equal(at.outside, outside);
    if (known) {
        copy(inside, at.given, sizeof at.given);
        inside[sizeof at.given] = 0;
        known = __atomic_load_n(&at.state, __ATOMIC_ACQUIRE) == h;
    }
    if (!known && failed(told(outside, inside, sizeof inside))) return;
    const okl_uptr m = length(inside);
    if (m > sizeof a.path) return;
    copy(a.path, inside, m < sizeof a.path ? m + 1 : m);
    n = static_cast<okl_u32>(kHead + m + (m < sizeof a.path));
}
struct address {
    named   a;
    okl_long size;
    okl_long directory = -1;    // to be closed when it was used
    ~address() { if (directory >= 0) ask(nr_close, directory); }
};
// The address outside; 1: it is as it was.
[[gnu::noinline]] okl_long address_of(okl_long at, okl_long size, bool made, address& out) {
    if (at == 0 || size <= static_cast<okl_long>(kHead)) return 1;
    const okl_uptr k = static_cast<okl_uptr>(size) - kHead < sizeof out.a.path ? static_cast<okl_uptr>(size) - kHead : sizeof out.a.path;
    if (!there(at, kHead + k)) return -e_fault;
    const auto* const s = reinterpret_cast<const named*>(at);
    if (s->family != kUnix || s->path[0] == 0) return 1;
    char name[sizeof out.a.path + 1];
    copy(name, s->path, k);
    name[k] = 0;
    place p;
    if (const okl_long r = found(at_fdcwd, name, made ? last::itself : last::followed, p); failed(r)) return r;
    if (made && p.read_only) return kind_of(p.at) != 0 ? -e_addrinuse : -e_rofs;
    // Made where the program is, it has the name that was given, there and here.
    if (made) { const char* c = name; while (*c != 0 && *c != '/') ++c; if (*c == 0) return 1; }
    out.a.family = kUnix;
    text t(out.a.path, sizeof out.a.path);
    if (p.n < sizeof out.a.path) t << p.at;
    else {
        char* leaf = p.at + p.n;
        while (leaf[-1] != '/') --leaf;
        leaf[-1] = 0;
        out.directory = kopenat(at_fdcwd, as(leaf - 1 == p.at ? "/" : p.at), o_path | o_directory | o_cloexec);
        if (failed(out.directory)) return out.directory;
        t << "/proc/" << static_cast<okl_u64>(ask(nr_getpid)) << "/fd/" << static_cast<okl_u64>(out.directory) << "/" << leaf;
        if (!t.ok) return -e_nametoolong;
        if (made) remember(out.a.path, name);
    }
    out.size = static_cast<okl_long>(kHead + 1 + t.n);
    return 0;
}
[[gnu::noinline]] okl_long with_socket(okl_long n, okl_long* x, int at, bool made, interrupted* by) {
    if (n != c_connect && x[at + 1] >= 12 && there(x[at], 12) && reinterpret_cast<const named*>(x[at])->family == kNetlink) return made ? netlink_bind(x) : netlink_send(x);
    address to;
    const okl_long r = address_of(x[at], x[at + 1], made, to);
    if (failed(r)) return r;
    if (r == 0) x[at] = as(&to.a), x[at + 1] = to.size;
    if (shared().guarded != 0 && n != c_sendto && x[at + 1] >= static_cast<okl_long>(kHead) && x[at + 1] <= 128 && there(x[at], static_cast<okl_uptr>(x[at + 1]))) {
        if (made && shared().network != 0 && reinterpret_cast<const named*>(x[at])->family != kUnix) return guarded_bind(x[0], reinterpret_cast<const void*>(x[at]), x[at + 1]);
        if (!made) {
            const okl_long how = ask(nr_fcntl, x[0], 3 /* F_GETFL */);
            if (failed(how)) return how;
            const bool may_wait = (how & 04000 /* O_NONBLOCK */) == 0;
            if (may_wait) let_signals(by);
            return guarded_connect(x[0], reinterpret_cast<const void*>(x[at]), x[at + 1], may_wait);
        }
    }
    if (made) return as_it_is(n, x);
    if (r == 0) {
        if (by == nullptr || to.directory >= 0) { let_signals(by); return as_it_is(n, x); }
        copy(by->room, reinterpret_cast<const char*>(&to.a), static_cast<okl_uptr>(to.size));
        x[at] = as(by->room);
    }
    return waits(n, x, by);
}
struct message {    // msghdr
    okl_long name; int size, none; okl_long parts, count, control, controls; int flags, none_;
};
struct piece { okl_long at, bytes; };    // iovec
[[gnu::noinline]] okl_long send_(okl_long* x, interrupted* by) {
    if (!there(x[1], sizeof(message))) return -e_fault;
    message m;
    copy(&m, reinterpret_cast<const void*>(x[1]), sizeof m);
    address to;
    const okl_long r = address_of(m.name, m.size, false, to);
    if (failed(r)) return r;
    if (r != 0) {
        if (m.name == 0 || m.size < 12 || m.count != 1 || m.controls != 0 || !there(m.name, 12) || reinterpret_cast<const named*>(m.name)->family != kNetlink || !there(m.parts, sizeof(piece)))
            return waits(c_sendmsg, x, by);
        piece one;
        copy(&one, reinterpret_cast<const void*>(m.parts), sizeof one);
        const okl_long y[6] = { x[0], one.at, one.bytes, x[2], m.name, m.size };
        return netlink_send(y);
    }
    m.name = as(&to.a), m.size = static_cast<int>(to.size);
    if (by == nullptr || to.directory >= 0) { let_signals(by); return ask(c_sendmsg, x[0], as(&m), x[2]); }
    copy(by->room + sizeof m, reinterpret_cast<const char*>(&to.a), sizeof to.a);
    m.name = as(by->room + sizeof m);
    copy(by->room, reinterpret_cast<const char*>(&m), sizeof m);
    x[1] = as(by->room);
    return waits(c_sendmsg, x, by);
}
struct several { message one; unsigned sent, none; };    // mmsghdr
[[gnu::noinline]] okl_long send_several(okl_long* x, interrupted* by) {
    const okl_uptr count = static_cast<unsigned>(x[2]) < 1024 ? static_cast<unsigned>(x[2]) : 1024;
    if (count != 0 && !there(x[1], count * sizeof(several))) return -e_fault;
    auto* const all = reinterpret_cast<several*>(x[1]);
    bool any = false;
    for (okl_uptr i = 0; i < count && !any; ++i) any = all[i].one.name != 0 && all[i].one.size > static_cast<int>(kHead) && there(all[i].one.name, kHead) && reinterpret_cast<const named*>(all[i].one.name)->family == kUnix;
    if (!any) return waits(c_sendmmsg, x, by);
    for (okl_uptr i = 0; i < count; ++i) {
        okl_long one[6] = { x[0], as(&all[i].one), x[3] };
        let_signals(by);
        const okl_long r = send_(one, nullptr);
        if (failed(r)) return i != 0 ? static_cast<okl_long>(i) : r;
        all[i].sent = static_cast<unsigned>(r);
    }
    return static_cast<okl_long>(count);
}
// Those that say whose a socket or a message is, with `x[at]' for the name and `x[at + 1]' for how long it is.
[[gnu::noinline]] okl_long says_a_name(okl_long n, okl_long* x, int at, bool may_wait, interrupted* by) {
    named a{};
    okl_u32 k = sizeof a;
    // What kind of socket it is, its own name says; and whether it is one of the network's list (untold.h).
    const okl_long own = ask(c_getsockname, x[0], as(&a), as(&k));
    if (failed(own) || a.family != kUnix || (n == c_getsockname && (k <= kHead || a.path[0] == 0)))
        return n == c_getsockname ? socket_name(x) : may_wait ? waits(n, x, by) : as_it_is(n, x);
    if (!there(x[at + 1], sizeof k)) return -e_fault;
    okl_u32 room;
    copy(&room, reinterpret_cast<const void*>(x[at + 1]), sizeof room);
    if (static_cast<int>(room) < 0) return -e_inval;
    okl_long y[6] = { x[0], x[1], x[2], x[3], x[4], x[5] };
    k = sizeof a;
    y[at] = as(&a), y[at + 1] = as(&k);
    a.family = 0;
    if (may_wait) let_signals(by);
    const okl_long r = as_it_is(n, y);
    if (failed(r)) return r;
    name_again(a, k);
    const okl_uptr given = room < k ? room : k;
    if (!writable(x[at], given) || !writable(x[at + 1], sizeof k)) return -e_fault;
    copy(reinterpret_cast<char*>(x[at]), reinterpret_cast<const char*>(&a), given);
    copy(reinterpret_cast<void*>(x[at + 1]), &k, sizeof k);
    return r;
}

// --- signals -------------------------------------------------------------------------------

// The signals the program holds: the one that brings its calls here is none of them, whatever it asks.
okl_long held_signals(okl_long* x, interrupted* by) {
    if (x[3] != 8) return -e_inval;
    if (x[1] != 0 && !there(x[1], sizeof(ksigset))) return -e_fault;
    ksigset set = 0;
    if (x[1] != 0) copy(&set, reinterpret_cast<const void*>(x[1]), sizeof set);
    set &= ~kThis;
    if (by == nullptr || by->held == nullptr) return ask(c_rt_sigprocmask, x[0], x[1] != 0 ? as(&set) : 0, x[2], x[3]);
    ksigset* const mask = by->held;
    const ksigset was = *mask;
    if (x[1] != 0) switch (static_cast<int>(x[0])) {
        case 0: *mask = was | set; break;
        case 1: *mask = was & ~set; break;
        case 2: *mask = set; break;
        default: return -e_inval;
    }
    if (x[2] != 0) {
        if (!writable(x[2], sizeof was)) return -e_fault;
        copy(reinterpret_cast<void*>(x[2]), &was, sizeof was);
    }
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
    if ((x[0] != 0 && !there(x[0], sizeof(stack))) || (x[1] != 0 && !writable(x[1], sizeof(stack)))) return -e_fault;
    stack next{}, was{};
    if (x[0] != 0) {
        copy(&next, reinterpret_cast<const void*>(x[0]), sizeof next);
        if ((next.flags & off) == 0) signal_stack(reinterpret_cast<okl_uptr>(next.at), next.bytes, true);
    }
    if (by == nullptr || by->signals == nullptr) {
        if (const okl_long r = ask(c_sigaltstack, x[0] != 0 ? as(&next) : 0, as(&was)); failed(r)) return r;
    } else {
        was = *by->signals;
        // A program begins without one, and with the flags of the program before: the kernel, asked, goes by the size.
        if (was.bytes == 0) was.flags = off;
        const auto from = reinterpret_cast<okl_uptr>(was.at);
        const bool upon_it = (was.flags & off) == 0 && by->at > from && by->at <= from + was.bytes;
        if (x[0] != 0) {
            if (upon_it) return -e_perm;
            if ((next.flags & off) != 0) next.at = nullptr, next.bytes = 0;
            else if (next.bytes < least) return -e_nomem;
            *by->signals = next;
        }
        was.flags = (was.flags & off) != 0 ? off : upon_it ? on : 0;
    }
    if (x[0] != 0 && (next.flags & off) != 0 && (was.flags & off) == 0) signal_stack(reinterpret_cast<okl_uptr>(was.at), was.bytes, false);
    if (x[1] != 0) copy(reinterpret_cast<void*>(x[1]), &was, sizeof was);
    return 0;
}
okl_long g_program_has[4];    // what the program said is to be done at SIGSYS: kept for it, and not done
okl_long at_a_signal(okl_long* x) {
    if ((x[1] != 0 && !there(x[1], sizeof g_program_has)) || (x[2] != 0 && !writable(x[2], sizeof g_program_has))) return -e_fault;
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
    says_what_it_does(static_cast<int>(x[0]), a);
    x[1] = as(&a);
    return as_it_is(c_rt_sigaction, x);
}
// Those that hold other signals while they wait: `x[at]' is the set.
okl_long waits_with(okl_long n, okl_long* x, int at, interrupted* by) {
    if (x[at] == 0 || by == nullptr) return waits(n, x, by);
    if (!there(x[at], sizeof(ksigset))) return -e_fault;
    ksigset set;
    copy(&set, reinterpret_cast<const void*>(x[at]), sizeof set);
    set &= ~kThis;
    copy(by->room, &set, sizeof set);
    x[at] = as(by->room);
    return waits(n, x, by);
}
// This one tells its set by the place of a pair: where it is, and how long.
okl_long waits_with_a_pair(okl_long* x, interrupted* by) {
    okl_long pair[2];
    if (x[5] == 0 || by == nullptr) return waits(c_pselect6, x, by);
    if (!there(x[5], sizeof pair)) return -e_fault;
    copy(pair, reinterpret_cast<const void*>(x[5]), sizeof pair);
    if (pair[0] != 0) {
        if (!there(pair[0], sizeof(ksigset))) return -e_fault;
        ksigset set;
        copy(&set, reinterpret_cast<const void*>(pair[0]), sizeof set);
        set &= ~kThis;
        copy(by->room, &set, sizeof set);
        pair[0] = as(by->room);
    }
    copy(by->room + sizeof(ksigset), pair, sizeof pair);
    x[5] = as(by->room + sizeof(ksigset));
    return waits(c_pselect6, x, by);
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
    char inside[kName];
    const okl_long k = told(outside, inside, sizeof inside, whose_here());
    if (failed(k)) return k;
    if (static_cast<okl_ulong>(room) <= static_cast<okl_ulong>(k)) return -e_range;
    if (!writable(into, static_cast<okl_uptr>(k) + 1)) return -e_fault;
    copy(reinterpret_cast<char*>(into), inside, static_cast<okl_uptr>(k) + 1);
    return k + 1;
}
[[gnu::noinline]] okl_long start_at(okl_long* x) {
    if (!name_there(x[1]) || !list_there(x[2]) || !list_there(x[3])) return -e_fault;
    char* const* const argv = reinterpret_cast<char* const*>(x[2]);
    char* const* const envp = reinterpret_cast<char* const*>(x[3]);
    char name[kName];
    if (!empty(x[1])) {
        const char* const by = name_in(x[1]);
        if ((x[4] & kNoFollow) != 0) {
            place p;
            kstat st{};
            if (const okl_long r = found(x[0], by, last::kept, p); failed(r)) return r;
            if (!failed(kfstatat(at_fdcwd, p.at, &st, kNoFollow)) && (st.mode & 0170000) == 0120000) return -e_loop;
        }
        if (by[0] == '/' || static_cast<int>(x[0]) == at_fdcwd) return start(by, argv, envp);
        // Beneath a descriptor: by the name that has here, and this one as it was written. A script is told it, and one file that is several
        // programs reads there which it is to be.
        place p;
        p.found = name;
        if (const okl_long r = found(x[0], ".", last::followed, p); failed(r)) return r;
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
    return start(failed(told(outside, name, sizeof name, whose_is(x[0]))) || !finds(name, static_cast<int>(x[0])) ? link : name, argv, envp);
}
[[gnu::noinline]] okl_long link_of_descriptor(okl_long* x) {
    if (!name_there(x[3])) return -e_fault;
    place p;
    if (const okl_long r = found(x[2], name_in(x[3]), last::itself, p); failed(r)) return r;
    char it[48];
    text(it, sizeof it) << "/proc/" << static_cast<okl_u64>(ask(nr_getpid)) << "/fd/" << static_cast<okl_u64>(static_cast<unsigned>(x[0]));
    return p.read_only ? -e_rofs : leads_to_read_only(it) ? -e_xdev : ask(c_linkat, x[0], x[1], at_fdcwd, as(p.at), x[4]);
}

#if defined(__x86_64__)
// Those a later call took the place of, by that: Android refuses an application most of them, and an older C library asks them. No filter
// of this loader brings one of these here.
[[gnu::noinline]] okl_long by_the_later(okl_long n, const okl_long* x, interrupted* by) {
    struct seconds { okl_long whole, millionths; } s{};
    ktimespec t{};
    switch (n) {
        case c_poll: {
            const int ms = static_cast<int>(x[2]);
            t.sec = ms / 1000, t.nsec = ms % 1000 * 1000000;
            if (by != nullptr) copy(by->room, &t, sizeof t);
            const okl_long y[6] = { x[0], x[1], ms < 0 ? 0 : by != nullptr ? as(by->room) : as(&t) };
            return waits(c_ppoll, y, by);
        }
        case c_select: {
            const okl_long y[6] = { x[0], x[1], x[2], x[3] };
            if (x[4] == 0) return waits(c_pselect6, y, by);
            if (!writable(x[4], sizeof s)) return -e_fault;
            copy(&s, reinterpret_cast<const void*>(x[4]), sizeof s);
            if (s.whole < 0 || s.millionths < 0) return -e_inval;
            t.sec = s.whole + s.millionths / 1000000, t.nsec = s.millionths % 1000000 * 1000;
            let_signals(by);
            const okl_long r = ask(c_pselect6, x[0], x[1], x[2], x[3], as(&t), 0);
            s = { t.sec, t.nsec / 1000 };    // what was left of it is said, as Linux does
            copy(reinterpret_cast<void*>(x[4]), &s, sizeof s);
            return r;
        }
        case c_epoll_wait: { const okl_long y[6] = { x[0], x[1], x[2], x[3], 0, sizeof(ksigset) }; return waits(c_epoll_pwait, y, by); }
        case c_pause: { const okl_long y[6] = {}; return waits(c_ppoll, y, by); }
        case c_pipe: return ask(nr_pipe2, x[0], 0);
        case c_eventfd: return ask(c_eventfd2, x[0], 0);
        case c_signalfd: return ask(c_signalfd4, x[0], x[1], x[2], 0);
        case c_epoll_create: return static_cast<int>(x[0]) <= 0 ? -e_inval : ask(c_epoll_create1, 0);
        case c_inotify_init: return ask(c_inotify_init1, 0);
        case c_getpgrp: return ask(c_getpgid, 0);
        case c_fork: return ask(nr_clone, 17 /* SIGCHLD */, 0, 0, 0, 0);
        case c_time: {
            ask(nr_clock_gettime, 0 /* CLOCK_REALTIME */, as(&t));
            if (x[0] != 0) { if (!writable(x[0], sizeof t.sec)) return -e_fault; copy(reinterpret_cast<void*>(x[0]), &t.sec, sizeof t.sec); }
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

okl_long answer(okl_long n, okl_long* x, interrupted* by) {
    const int kept = shared().kept;
    const auto is_kept = [&](okl_long fd) { return static_cast<int>(fd) >= kept && static_cast<int>(fd) < kept + kKept; };
    switch (n) {
        case c_openat:   return open_(x[0], x[1], x[2], x[3], by);
        case c_newfstatat: return stat_(x[0], x[1], x[2], x[3]);
        case c_statx:
            if ((x[2] & kEmptyName) != 0 && (x[1] == 0 || empty(x[1]))) return as_it_is(n, x);
            return with(n, x, 0, 1, (x[2] & kNoFollow) != 0 ? last::kept : last::followed, false);
        case c_faccessat: x[3] = 0; [[fallthrough]];
        case c_faccessat2:
            if ((x[3] & kEmptyName) != 0 && empty(x[1])) return as_it_is(n, x);
            return access_(n, x, (x[3] & kNoFollow) != 0 ? last::kept : last::followed);
        case c_readlinkat: return readlink_(x[0], x[1], x[2], x[3]);
        case c_mkdirat: case c_mknodat: case c_unlinkat: return with(n, x, 0, 1, last::itself, true);
        case c_fchmodat:  x[3] = 0; return with(n, x, 0, 1, last::followed, true);
        case c_fchmodat2:
            if ((x[3] & kEmptyName) != 0 && empty(x[1])) return of_descriptor(n, x);
            return with(n, x, 0, 1, (x[3] & kNoFollow) != 0 ? last::kept : last::followed, true);
        case c_fchownat:
            if ((x[4] & kEmptyName) != 0 && empty(x[1])) return of_descriptor(n, x);
            return with(n, x, 0, 1, (x[4] & kNoFollow) != 0 ? last::kept : last::followed, true);
        case c_utimensat:
            if (x[1] == 0 || ((x[3] & kEmptyName) != 0 && empty(x[1]))) return of_descriptor(n, x);
            return with(n, x, 0, 1, (x[3] & kNoFollow) != 0 ? last::kept : last::followed, true);
        case c_fchmod: case c_fchown: case c_fsetxattr: case c_fremovexattr: return of_descriptor(n, x);
        case c_renameat:  return two(c_renameat2, x[0], x[1], x[2], x[3], 0, last::itself);
        case c_renameat2: return two(n, x[0], x[1], x[2], x[3], x[4], last::itself);
        case c_linkat:
            if ((x[4] & kEmptyName) != 0 && empty(x[1])) return link_of_descriptor(x);
            return two(n, x[0], x[1], x[2], x[3], x[4] & kFollow, (x[4] & kFollow) != 0 ? last::followed : last::kept);
        case c_symlinkat: {
            const okl_long r = with(n, x, 1, 2, last::itself, true);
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
        case c_execve:
            if (!name_there(x[0]) || !list_there(x[1]) || !list_there(x[2])) return -e_fault;
            let_signals(by);
            return start(name_in(x[0]), reinterpret_cast<char* const*>(x[1]), reinterpret_cast<char* const*>(x[2]));
        case c_execveat: let_signals(by); return start_at(x);
        case c_fchdir:  return go_to(x[0]);
        case c_connect: return with_socket(n, x, 1, false, by);
        case c_bind:    return with_socket(n, x, 1, true, by);
        case c_sendto:  return with_socket(n, x, 4, false, by);
        case c_sendmsg: return send_(x, by);
        case c_sendmmsg: return send_several(x, by);
        case c_getsockname: case c_getpeername: return says_a_name(n, x, 1, false, by);
        case c_accept: case c_accept4: return says_a_name(n, x, 1, true, by);
        case c_recvfrom: return says_a_name(n, x, 4, true, by);
        case c_mmap:     return mapped(x);       // these three of what lays programs out alone: no signal is raised at them
        case c_mprotect: return forbidden(x);
        case c_munmap:   return unmapped(x);
        case c_rt_sigaction:   return at_a_signal(x);
        case c_rt_sigprocmask: return held_signals(x, by);
        case c_sigaltstack:    return own_stack(x, by);
        case c_rt_sigsuspend:  return waits_with(n, x, 0, by);
        case c_ppoll:          return waits_with(n, x, 3, by);
        case c_epoll_pwait: case c_epoll_pwait2: return waits_with(n, x, 4, by);
        case c_pselect6:       return waits_with_a_pair(x, by);
        // What a program with a system's rights could do to the names of all: it is told it has none.
        case c_chroot: case c_mount: case c_umount2: case c_pivot_root: return -e_perm;
        // The descriptors every program of the start finds the others' names by, and starts them.
        case c_close: return is_kept(x[0]) ? -e_badf : as_it_is(n, x);
        case c_dup3:  return is_kept(x[1]) ? -e_badf : once_more(n, x);
        case c_dup: case c_fcntl: return once_more(n, x);
        case c_ioctl: return control(x);
        case c_close_range: {
            const auto from = static_cast<unsigned>(x[0]), to = static_cast<unsigned>(x[1]), one = static_cast<unsigned>(kept);
            if (from >= one + kKept || to < one) return as_it_is(n, x);
            okl_long r = 0;
            if (from < one) r = ask(n, from, one - 1, x[2]);
            if (!failed(r) && to >= one + kKept) r = ask(n, one + kKept, to, x[2]);
            return r;
        }
        // Asked here where the kernel holds the program (held.h).
        case c_listen: return shared().guarded != 0 ? guarded_listen(x[0], x[1]) : as_it_is(n, x);    // an image asks this of every start with names
        // A pair that keeps messages apart: of the kind that is connected, which sends to nobody else.
        case c_socketpair: if (x[0] == kUnix && (x[1] & 0xf) == 2 /* SOCK_DGRAM */) x[1] = (x[1] & ~okl_long{0xf}) | 5 /* SOCK_SEQPACKET */; return as_it_is(n, x);
        case c_setuid: case c_setgid: case c_setreuid: case c_setregid: case c_setresuid: case c_setresgid: return to_who_one_is(n, x);
#if defined(__x86_64__)
        case c_open:   return open_(at_fdcwd, x[0], x[1], x[2], by);
        case c_creat:  return open_(at_fdcwd, x[0], 01101, x[1], by);
        case c_stat:   return stat_(at_fdcwd, x[0], x[1], 0);
        case c_lstat:  return stat_(at_fdcwd, x[0], x[1], kNoFollow);
        case c_dup2:   return is_kept(x[1]) ? -e_badf : x[0] == x[1] ? (failed(ask(nr_fcntl, x[0], 1 /* F_GETFD */)) ? -e_badf : x[1]) : (x[2] = 0, once_more(c_dup3, x));
        case c_readlink: return readlink_(at_fdcwd, x[0], x[1], x[2]);
        case c_rename: return two(c_renameat2, at_fdcwd, x[0], at_fdcwd, x[1], 0, last::itself);
        case c_link:   return two(c_linkat, at_fdcwd, x[0], at_fdcwd, x[1], 0, last::kept);
        case c_access: { okl_long y[6] = { at_fdcwd, x[0], x[1] }; return access_(c_faccessat, y, last::followed); }
        case c_mkdir:  { okl_long y[6] = { at_fdcwd, x[0], x[1] }; return with(c_mkdirat, y, 0, 1, last::itself, true); }
        case c_mknod:  { okl_long y[6] = { at_fdcwd, x[0], x[1], x[2] }; return with(c_mknodat, y, 0, 1, last::itself, true); }
        case c_rmdir:  { okl_long y[6] = { at_fdcwd, x[0], 0x200 /* AT_REMOVEDIR */ }; return with(c_unlinkat, y, 0, 1, last::itself, true); }
        case c_unlink: { okl_long y[6] = { at_fdcwd, x[0] }; return with(c_unlinkat, y, 0, 1, last::itself, true); }
        case c_chmod:  { okl_long y[6] = { at_fdcwd, x[0], x[1] }; return with(c_fchmodat, y, 0, 1, last::followed, true); }
        case c_chown: case c_lchown: { okl_long y[6] = { at_fdcwd, x[0], x[1], x[2], n == c_lchown ? kNoFollow : 0 }; return with(c_fchownat, y, 0, 1, n == c_lchown ? last::kept : last::followed, true); }
        case c_symlink: { okl_long y[6] = { x[0], at_fdcwd, x[1] }; return answer(c_symlinkat, y, by); }
        case c_utime: case c_utimes: case c_futimesat: {
            const okl_long directory = n == c_futimesat ? x[0] : at_fdcwd, name = n == c_futimesat ? x[1] : x[0], when = n == c_futimesat ? x[2] : x[1];
            okl_long t[4], y[6] = { directory, name, when == 0 ? 0 : as(t) };
            if (when != 0) {
                if (!there(when, n == c_utime ? 16 : 32)) return -e_fault;
                const auto* const w = reinterpret_cast<const okl_long*>(when);
                if (n == c_utime) t[0] = w[0], t[1] = 0, t[2] = w[1], t[3] = 0;
                else t[0] = w[0], t[1] = w[1] * 1000, t[2] = w[2], t[3] = w[3] * 1000;
            }
            return answer(c_utimensat, y, by);
        }
        case c_poll: case c_pipe: case c_select: case c_pause: case c_alarm: case c_fork: case c_getpgrp: case c_time: case c_epoll_create:
        case c_epoll_wait: case c_inotify_init: case c_signalfd: case c_eventfd: return by_the_later(n, x, by);
#endif
        default: break;
    }
    // What the system refuses by a signal, and what is not to be had here: `clone3' would forget who answers, and what
    // `openat2' and `io_uring' ask does not come here; nor what is asked by a name in a newer way, as `open_tree' or `getxattrat'. Every C
    // library has another one.
    return -e_nosys;
}

}  // namespace okl::lnx
#endif
