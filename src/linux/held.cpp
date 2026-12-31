// What the kernel is asked to hold a program to (held.h).
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "held.h"
#include "names.h"
#include "numbers.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr int kLeast = 3;
int landlock() {
    static int known = -1;
    int v = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (v < 0) {
        const okl_long r = ask(nr_landlock_create_ruleset, 0, 0, 1 /* VERSION */);
        v = failed(r) ? 0 : static_cast<int>(r);
        __atomic_store_n(&known, v, __ATOMIC_RELEASE);
    }
    return v;
}

// --- the filter ----------------------------------------------------------------------------

struct step { unsigned short code; unsigned char yes, no; unsigned k; };
constexpr unsigned short kLoad = 0x20, kIs = 0x15, kMask = 0x54, kEnd = 0x06;
[[maybe_unused]] constexpr unsigned short kFrom = 0x35;
constexpr unsigned kAllow = 0x7fff0000, kSays = 0x00050000, kAsks = 0x7fc00000 /* USER_NOTIF */;
constexpr unsigned argument(unsigned i, bool high = false) { return 16 + 8 * i + (high ? 4u : 0u); }
#if defined(__x86_64__)
constexpr unsigned kHere = 0xc000003e;
enum : unsigned { k_kill = 62, k_tkill = 200, k_tgkill = 234, k_queue = 129, k_tgqueue = 297, k_socket = 41, k_connect = 42, k_socketpair = 53,
    k_sendto = 44, k_sendmsg = 46, k_sendmmsg = 307, k_fcntl = 72, k_ioctl = 16, k_prlimit = 302, k_setpriority = 141, k_ioprio = 251,
    k_setparam = 142, k_setscheduler = 144, k_setaffinity = 203, k_shmget = 29, k_semget = 64, k_msgget = 68, k_add_key = 248, k_request_key = 249,
    k_keyctl = 250, k_perf = 298, k_bpf = 321, k_setattr = 314, k_getattr = 315, k_getpgid = 121, k_getsid = 124, k_getparam = 143, k_getscheduler = 145, k_getaffinity = 204, k_getpriority = 140, k_getioprio = 252, k_mq_open = 240, k_mq_unlink = 241, k_migrate = 256, k_move_pages = 279, k_kcmp = 312, k_madvise_of = 440,
    k_handle = 304 };
#else
constexpr unsigned kHere = 0xc00000b7;
enum : unsigned { k_kill = 129, k_tkill = 130, k_tgkill = 131, k_queue = 138, k_tgqueue = 240, k_socket = 198, k_connect = 203, k_socketpair = 199,
    k_sendto = 206, k_sendmsg = 211, k_sendmmsg = 269, k_fcntl = 25, k_ioctl = 29, k_prlimit = 261, k_setpriority = 140, k_ioprio = 30,
    k_setparam = 118, k_setscheduler = 119, k_setaffinity = 122, k_shmget = 194, k_semget = 190, k_msgget = 186, k_add_key = 217, k_request_key = 218,
    k_keyctl = 219, k_perf = 241, k_bpf = 280, k_setattr = 274, k_getattr = 275, k_getpgid = 155, k_getsid = 156, k_getparam = 121, k_getscheduler = 120, k_getaffinity = 123, k_getpriority = 141, k_getioprio = 31, k_mq_open = 180, k_mq_unlink = 181, k_migrate = 238, k_move_pages = 239, k_kcmp = 272, k_madvise_of = 440,
    k_handle = 265 };
#endif
constexpr unsigned k_pidfd_open = 434, k_pidfd_signal = 424, k_ring = 425, k_ring_enter = 426, k_ring_register = 427;

struct filter {
    step at[512];
    int  n = 0;
    void add(unsigned short code, unsigned k, int yes = 0, int no = 0) { if (n == sizeof at / sizeof at[0]) __builtin_trap(); at[n++] = { code, static_cast<unsigned char>(yes), static_cast<unsigned char>(no), k }; }
    void ends(unsigned with) { add(kEnd, with); }
    static constexpr unsigned refuse(int why) { return kSays | static_cast<unsigned>(why); }
    // Whatever it is asked with.
    void never(int why, auto... calls) { ((add(kIs, static_cast<unsigned>(calls), 0, 1), ends(refuse(why))), ...); }
    void asks(auto... calls) { ((add(kIs, static_cast<unsigned>(calls), 0, 1), ends(kAsks)), ...); }
    // Where argument `i' is another than 0: a process that is not this one, or a name. Behind it the number is loaded again.
    void only_nothing(unsigned call, unsigned i, unsigned otherwise, bool wide = false) {
        add(kIs, call, 0, wide ? 7 : 4);
        add(kLoad, argument(i));
        if (!wide) { add(kIs, 0, 1, 0); ends(otherwise); ends(kAllow); return; }
        add(kIs, 0, 0, 2);
        add(kLoad, argument(i, true));
        add(kIs, 0, 1, 0);
        ends(otherwise);
        ends(kAllow);
        // Never come to: it keeps the two kinds alike in how a caller steps over them.
        ends(kAllow);
    }
    // Unless it is of this process: a kind and 0.
    void asks_but_of_itself(unsigned kind, auto... calls) {
        ((add(kIs, static_cast<unsigned>(calls), 0, 6), add(kLoad, argument(0)), add(kIs, kind, 0, 2), add(kLoad, argument(1)), add(kIs, 0, 1, 0), ends(kAsks), ends(kAllow)), ...);
    }
    // To control a file or a device in one of these ways. Behind it the number is loaded again.
    template <int N> void controls(const unsigned (&which)[N], int why) {
        add(kIs, k_ioctl, 0, N + 3);
        add(kLoad, argument(1));
        for (int i = 0; i < N; ++i) add(kIs, which[i], N - 1 - i, i + 1 == N ? 1 : 0);
        ends(refuse(why));
        add(kLoad, 0);
    }
    // Where argument `i' has any of these bits.
    void without(unsigned call, unsigned i, unsigned bits, int why) {
        add(kIs, call, 0, 5);
        add(kLoad, argument(i));
        add(kMask, bits);
        add(kIs, 0, 1, 0);
        ends(refuse(why));
        ends(kAllow);
    }
    // Where argument `i' is one of two.
    void neither(unsigned call, unsigned i, unsigned a, unsigned b, int why) {
        add(kIs, call, 0, 5);
        add(kLoad, argument(i));
        add(kIs, a, 1, 0);
        add(kIs, b, 0, 1);
        ends(refuse(why));
        ends(kAllow);
    }
};

// `all': the program is held to what it finds; otherwise to a network alone, and does the rest as its caller does. `judged': whom it
// signals the guard is asked about.
void compose(filter& f, bool network, bool all, bool judged) {
    f.add(kLoad, 4);
    f.add(kIs, kHere, 1, 0);
    f.ends(f.refuse(e_nosys));                 // a program of another architecture, or by its gate
    f.add(kLoad, 0);
#if defined(__x86_64__)
    f.add(kFrom, 0x40000000, 0, 1);            // x32's numbers
    f.ends(f.refuse(e_nosys));
#endif
    // Whom a program reaches: the guard connects, and what sends beside a connection does not.
    f.never(e_perm, k_connect);
    f.without(k_sendto, 3, 0x20000000 /* MSG_FASTOPEN */, e_opnotsupp);
    f.without(k_sendmsg, 2, 0x20000000, e_opnotsupp);
    f.without(k_sendmmsg, 3, 0x20000000, e_opnotsupp);
    // A pair of sockets that keep messages apart could send to any name: it is made of the kind that is connected (calls.cpp). The kernel
    // makes that kind of a raw one as well, so what is let is said and not what is not.
    f.add(kIs, k_socketpair, 0, 6);
    f.add(kLoad, argument(1));
    f.add(kMask, 0xf);
    f.add(kIs, 1 /* SOCK_STREAM */, 2, 0);
    f.add(kIs, 5 /* SOCK_SEQPACKET */, 1, 0);
    f.ends(f.refuse(e_opnotsupp));
    f.ends(kAllow);
    // Sockets: local ones that are connected; the internet's, where the network is the start's own of TCP alone, for every other sends to
    // an address without a connection; of the kernel's own the first, which tells of the network's links.
    f.add(kIs, k_socket, 0, 20);
    f.add(kLoad, argument(0));
    f.add(kIs, 1 /* AF_UNIX */, 4, 0);
    f.add(kIs, 2 /* AF_INET */, network ? 7 : 14, 0);
    f.add(kIs, 10 /* AF_INET6 */, network ? 6 : 13, 0);
    f.add(kIs, 16 /* AF_NETLINK */, 10, 0);
    f.ends(f.refuse(e_afnosupport));
    f.add(kLoad, argument(1));                      // a local one
    f.add(kMask, 0xf);
    f.add(kIs, 1 /* SOCK_STREAM */, 8, 0);
    f.add(kIs, 5 /* SOCK_SEQPACKET */, 7, 8);
    f.add(kLoad, argument(1));                      // one of the internet
    f.add(kMask, 0xf);
    f.add(kIs, 1 /* SOCK_STREAM */, 0, 5);
    f.add(kLoad, argument(2));
    f.add(kIs, 6 /* IPPROTO_TCP */, 2, 0);          // and falls to 0, which is TCP here and NETLINK_ROUTE below
    f.add(kLoad, argument(2));
    f.add(kIs, 0, 0, 2);
    f.ends(kAllow);
    f.ends(f.refuse(e_acces));
    f.ends(f.refuse(e_protonosupport));
    f.never(e_nosys, k_ring, k_ring_enter, k_ring_register);    // which ask without a call a filter sees
    if (!all) { f.ends(kAllow); return; }
    // Whom it signals: by a number, which is looked at; not by a descriptor, which may be another a moment later, nor by a file that does.
    if (judged) {
        f.asks(k_kill, k_tkill, k_tgkill, k_queue, k_tgqueue);
        f.never(e_nosys, k_pidfd_signal);
        f.neither(k_fcntl, 1, 8 /* F_SETOWN */, 15 /* F_SETOWN_EX */, e_perm);
    }
    // The person's terminal: nothing is put into it. And the owner of a file's signals, asked for the other way.
    f.controls({ 0x5412 /* TIOCSTI */, 0x541c /* TIOCLINUX */, 0x8901 /* FIOSETOWN */, 0x8902 /* SIOCSPGRP */ }, e_perm);
    // What a file system keeps beside a file's attributes, which the file's owner changes by a descriptor that only reads: its flags, its
    // number, that it is never to be written again; and all of btrfs' own but to share what two files have in common.
    f.controls({ 0x40086602, 0x40046602 /* FS_IOC_SETFLAGS */, 0x401c5820 /* FS_IOC_FSSETXATTR */, 0x40087602, 0x40047602 /* FS_IOC_SETVERSION */,
                 0x40806685 /* FS_IOC_ENABLE_VERITY */, 0x800c6613 /* FS_IOC_SET_ENCRYPTION_POLICY */, 0x40047211 /* FAT_IOCTL_SET_ATTRIBUTES */ }, e_opnotsupp);
    f.add(kIs, k_ioctl, 0, 8);
    f.add(kLoad, argument(1));
    f.add(kIs, 0x40049409 /* FICLONE */, 5, 0);
    f.add(kIs, 0x4020940d /* FICLONERANGE */, 4, 0);
    f.add(kIs, 0xc0189436 /* FIDEDUPERANGE */, 3, 0);
    f.add(kMask, 0xff00);
    f.add(kIs, 0x9400, 0, 1);
    f.ends(f.refuse(e_opnotsupp));
    f.ends(kAllow);
    // Whether another program is there, how it runs, and saying how: of one of the start. The guard is asked, for a thread is named by
    // its number as well as a program.
    const auto judges_another = [&](unsigned at, auto... calls) { (f.only_nothing(calls, at, kAsks), ...); };
    judges_another(0, k_pidfd_open, k_prlimit, k_setparam, k_setscheduler, k_setattr, k_setaffinity, k_migrate, k_move_pages,
                   k_getpgid, k_getsid, k_getparam, k_getscheduler, k_getattr, k_getaffinity);
    // These name a kind before the number, and by some of them all of a person's processes: 0 is this one of one kind alone.
    f.asks_but_of_itself(0 /* PRIO_PROCESS */, k_setpriority, k_getpriority);
    f.asks_but_of_itself(1 /* IOPRIO_WHO_PROCESS */, k_ioprio, k_getioprio);
    f.never(e_perm, k_kcmp, k_madvise_of, k_perf, k_bpf, k_handle);
    // What everybody's programs share by a number or a name that is no file's.
    f.never(e_nosys, k_shmget, k_semget, k_msgget, k_mq_open, k_mq_unlink, k_add_key, k_request_key, k_keyctl);
    // A file's attributes, by its name or by a descriptor, which may be one that only reads: Landlock lets them be, and the guard changes
    // them beneath a grant that is written.
    f.never(e_perm, c_fchmodat, c_fchmodat2, c_fchownat, c_utimensat, c_setxattr, c_lsetxattr, c_removexattr, c_lremovexattr, c_setxattrat, c_removexattrat, c_file_setattr);
    f.never(e_perm, c_fchmod, c_fchown, c_fsetxattr, c_fremovexattr);
#if defined(__x86_64__)
    f.never(e_perm, c_chmod, c_chown, c_lchown, c_utime, c_utimes, c_futimesat);
#endif
    f.ends(kAllow);
}

}  // namespace

bool can_hold() { return landlock() >= kLeast; }
bool may_hold() { return can_hold() && !(g_image && shared().guarded != 0); }

namespace {
bool lies_in(const char* what, okl_uptr n, const char* in, okl_uptr m) {
    if (n <= m || what[m] != '/') return false;
    for (okl_uptr i = 0; i < m; ++i) if (what[i] != in[i]) return false;
    return true;
}
bool each_in(okl_long directory, auto&& does) {
    alignas(8) char b[2048];
    for (okl_long n; (n = ask(nr_getdents64, directory, as(b), sizeof b)) > 0;)
        for (okl_long at = 0; at < n; at += *reinterpret_cast<const unsigned short*>(b + at + 16)) {
            const char* const name = b + at + 19;
            if (!equal(name, ".") && !equal(name, "..") && !does(name)) return false;
        }
    return true;
}
// Whether a file is in a directory, or beneath it. One that cannot be read is taken to have one.
bool has_a_file(okl_long in, const char* name, int depth) {
    const okl_long d = kopenat(in, as(name), o_rdonly | o_directory | o_nofollow | o_cloexec);
    if (failed(d)) return d != -e_noent;
    const bool none = each_in(d, [&](const char* each) { return depth < 8 && !has_a_file(d, each, depth + 1); });
    ask(nr_close, d);
    return !none;
}
}  // namespace

okl_long find_covered(const book& b, covered& out) {
    out.count = out.end = 0;
    for (okl_u32 i = 0; i < b.count; ++i)
        for (okl_u32 k = 0; k < b.count; ++k) {
            const grant &part = b.all[i], &whole = b.all[k];
            if (is_the_guards(b.text(whole.name)) || !lies_in(b.text(part.name), part.n, b.text(whole.name), whole.n)) continue;
            const okl_uptr n = whole.m + part.n - whole.n;
            if (out.count == sizeof out.all / sizeof out.all[0] || out.end + n + 1 > sizeof out.text) return -e_opnotsupp;
            char* const at = out.text + out.end;
            copy(at, b.text(whole.source), whole.m);
            copy(at + whole.m, b.text(part.name) + whole.n, part.n - whole.n + 1);
            kstat there{}, is{};
            if (failed(kfstatat(at_fdcwd, at, &there, 0)) || (there.mode & 0170000) != 0040000) continue;
            if (failed(kfstatat(at_fdcwd, part.m == 0 ? "/" : b.text(part.source), &is, 0)) || (there.dev == is.dev && there.ino == is.ino)) continue;
            if (!has_a_file(at_fdcwd, at, 0)) continue;
            if (whole.read_only == 0) return -e_opnotsupp;
            out.all[out.count++] = { k, out.end, static_cast<okl_u32>(n) };
            out.end += static_cast<okl_u32>(n + 1);
        }
    return 0;
}

okl_long hold_to_grants(const book& b, const covered& parts) {
    const int abi = landlock();
    if (abi < kLeast) return -e_nosys;
    // Everything its version knows of files, where it is held to its grants; to listen, where the network is the start's own; signals and
    // nameless sockets, to its own.
    const bool confined = b.guarded == 2;
    struct { okl_u64 files, ports, scope; } all{ confined ? (okl_u64{1} << (abi >= 5 ? 16 : 15)) - 1 : 0, abi >= 4 && b.network != 0 ? okl_u64{3} : 0, abi >= 6 && b.guarded == 2 ? okl_u64{3} : 0 };
    const okl_long size = abi >= 6 ? 24 : abi >= 4 ? 16 : 8;
    const bool any = (all.files | all.ports | all.scope) != 0;
    const okl_long rules = any ? ask(nr_landlock_create_ruleset, as(&all), size, 0) : -1;
    if (any && failed(rules)) return rules;
    constexpr okl_u64 starts = 1, reads = 4, lists = 8, writes = 2, controls = okl_u64{1} << 15;
    struct __attribute__((packed)) { okl_u64 allowed; int parent; } rule{};
    const auto allow = [&](okl_long fd, okl_u64 what) {
        kstat st{};
        // Of a file it cannot be said that something is made in it.
        const bool folder = !failed(kfstat(fd, &st)) && (st.mode & 0170000) == 0040000;
        constexpr okl_u64 of_a_file = starts | reads | writes | (okl_u64{1} << 14) | controls;
        rule.allowed = what & all.files & (folder ? ~okl_u64{0} : of_a_file);
        rule.parent = static_cast<int>(fd);
        return ask(nr_landlock_add_rule, rules, 1 /* PATH_BENEATH */, as(&rule), 0);
    };
    okl_long why = 0;
    if (confined) for (okl_u32 i = 0; i < b.count && !failed(why); ++i) {
        const grant& g = b.all[i];
        const char* const source = g.m == 0 ? "/" : b.text(g.source);
        if (is_the_guards(b.text(g.name))) continue;
        const okl_long fd = kopenat(at_fdcwd, as(source), o_path | o_cloexec);
        if (failed(fd)) { why = fd; break; }
        const auto in_part = [&](const char* at, okl_uptr n) {    // whether `at' is covered, 2, or something beneath it, 1
            int r = 0;
            for (okl_u32 p = 0; p < parts.count; ++p) {
                if (parts.all[p].of != i) continue;
                const char* const one = parts.text + parts.all[p].at;
                if (parts.all[p].n == n && equal(one, at)) return 2;
                if (lies_in(one, parts.all[p].n, at, n)) r = 1;
            }
            return r;
        };
        static char at[kName];
        const auto give = [&](auto&& self, okl_long directory, okl_uptr n) -> okl_long {
            const int has = in_part(at, n);
            if (has == 0) return allow(directory, g.read_only != 0 ? starts | reads | lists : ~okl_u64{0});
            if (has == 2) return 0;
            const okl_long listed = kopenat(directory, as("."), o_rdonly | o_directory | o_cloexec);
            if (failed(listed)) return listed;
            okl_long done = 0;
            each_in(listed, [&](const char* name) {
                const okl_uptr m = length(name);
                if (n + m + 2 > sizeof at) { done = -e_nametoolong; return false; }
                at[n] = '/';
                copy(at + n + 1, name, m + 1);
                // A link has nothing of its own to be let, and what is gone meanwhile neither.
                if (const okl_long each = kopenat(listed, as(name), o_path | o_nofollow | o_cloexec); !failed(each)) {
                    kstat st{};
                    if (!failed(kfstat(each, &st)) && (st.mode & 0170000) != 0120000) done = self(self, each, n + 1 + m);
                    ask(nr_close, each);
                }
                at[n] = 0;
                return !failed(done);
            });
            ask(nr_close, listed);
            return done;
        };
        copy(at, b.text(g.source), g.m + 1);
        why = give(give, fd, g.m);
        ask(nr_close, fd);
    }
    // This image, by which every program of the start is begun, and what they share.
    if (!failed(why) && confined) why = allow(b.kept + 1, starts | reads);
    if (!failed(why)) why = ask(nr_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0);
    if (!failed(why) && any) why = ask(nr_landlock_restrict_self, rules, 0);
    if (any) ask(nr_close, rules);
    if (failed(why)) return why;
    static constinit filter f{};
    compose(f, b.network != 0, b.guarded == 2, abi < 6);
    struct { unsigned short n; const step* at; } program{ static_cast<unsigned short>(f.n), f.at };
    if (b.guarded != 2) return ask(nr_prctl, 22 /* PR_SET_SECCOMP */, 2, as(&program), 0, 0);
    const okl_long listener = ask(nr_seccomp, 1 /* SET_MODE_FILTER */, 1 << 3 /* NEW_LISTENER */ | 1 << 5 /* WAIT_KILLABLE_RECV */, as(&program));
    if (failed(listener)) return listener;
    why = begin_judging(listener);
    ask(nr_close, listener);
    return why;
}

}  // namespace okl::lnx
#endif
