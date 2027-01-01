// WHAT A STARTED PROGRAM IS SHOWN (openkal 0.27.4, clauses 7.27 to 7.29), as this kernel does it: names, a
// process space, a network and a list of program formats of the program's own, made in a user namespace, so
// that no administrator is needed and nothing of the system's changes.
//
// WHO IS WHO. A start with a view goes through three images of this program at most:
//
//   the caller ---> the first image   makes the namespaces and arranges the names, then ends
//                     |-> the reaper  the first program of a new process space, which that space needs
//                     '-> the program made by the first image as the CALLER'S child (CLONE_PARENT)
//
// The program is therefore what the caller waits for, ends and asks about, with no
// program between them that would have to pass on how it ended. The reaper holds no
// memory and no descriptor of the caller's, and ends when its space is empty.
//
// A SOURCE IS A HANDLE, AND A MOUNT IS MADE BY A NAME. The kernel copies a tree of
// files into a new name space only from a name in it, so each handle is found
// again by the name the caller finds it by, and is taken only if it is the same
// directory (the device and the number of its node). A name rebound meanwhile is a
// start that is refused.
//
// WHAT A CONFINED PROGRAM FINDS BESIDES ITS GRANTS: `/dev' with the null, zero, full,
// random, urandom and tty devices, terminals of its own (`pts') and shared memory of
// its own (`shm'); `/proc' of its own process space. They hold nothing of a person's.
// Everything else at the top is empty and read-only, so that a program that writes
// where nothing was granted is told so. It cannot put input into the terminal it
// shares with its starter (TIOCSTI): its caller would read it as typed.
#include "view.h"
#include "lent.h"
#include "refused.h"
#include "unit.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "linux/held.h"
#include "linux/program.h"
#endif
#include <openkal/process.h>

namespace {

using namespace okl::view;
using okl::failed;
using okl::sys;
using okl::text;

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr okl_long kUserSpace = 0x10000000, kNameSpace = 0x00020000, kProcessSpace = 0x20000000,
                   kNetworkSpace = 0x40000000, kMessageSpace = 0x08000000, kComputersName = 0x04000000;
constexpr okl_long kShareMemory = 0x100, kWaitForStart = 0x4000, kCallersChild = 0x8000, kChildSignal = 17;
constexpr okl_long kNoSetuser = 2, kNoDevices = 4, kNoPrograms = 8, kWithBeneath = 1 << 14, kReceives = 1 << 19;
constexpr okl_long kBeneath = 0x8000 /* AT_RECURSIVE */, kFromDescriptor = 4, kDetach = 2;
[[noreturn]] void fail(int report, okl_long why) {
    sys(okl::nr_write, report, as(&why), sizeof why);
    sys(okl::nr_exit_group, 127);
    for (;;) { }
}
bool same_node(okl_long fd, const char* name) {
    okl::kstat held{}, named{};
    return !failed(okl::fstat(fd, &held)) && !failed(okl::fstatat(okl::at_fdcwd, name, &named, 0))
        && held.dev == named.dev && held.ino == named.ino;
}

// Whether `name' is `above' or beneath it; `rest' is what follows.
bool beneath(const char* name, const char* above, const char** rest) {
    const okl_uptr n = okl::length(above);
    if (n == 1) { *rest = name[1] == 0 ? "" : name; return true; }   // `/', above everything
    for (okl_uptr i = 0; i < n; ++i) if (name[i] != above[i]) return false;
    *rest = name + n;
    return name[n] == 0 || name[n] == '/';
}

// --- the reaper of a process space ---------------------------------------------------------

// Every page of this image that is a copy of the caller's data is given back: the
// reaper outlives the start, as long as anything in its space does. What is a
// file's is left, which holds the code this runs.
void release_memory() {
    const okl_long maps = okl::openat(okl::at_fdcwd, as("/proc/self/maps"), okl::o_rdonly | okl::o_cloexec);
    if (failed(maps)) return;
    char b[1024];
    const okl_uptr here = reinterpret_cast<okl_uptr>(b);
    okl_uptr from = 0, to = 0, node = 0;
    int field = 0, letter = 0;
    bool of_kernel = false;     // [vdso], [vvar]: not this program's to give back
    for (;;) {
        const okl_long n = sys(okl::nr_read, maps, as(b), sizeof b);
        if (okl::interrupted(n)) continue;
        if (n <= 0) break;
        // `from-to perms offset device node   name'
        for (okl_long i = 0; i < n; ++i) {
            const char c = b[i];
            if (c == '\n') {
                if (node == 0 && !of_kernel && !(from <= here && here < to)) sys(okl::nr_munmap, static_cast<okl_long>(from), static_cast<okl_long>(to - from));
                from = to = node = 0;
                field = letter = 0;
                of_kernel = false;
            } else if (field == 0) {
                if (c == '-') field = 1;
                else from = from * 16 + static_cast<okl_uptr>(c <= '9' ? c - '0' : c - 'a' + 10);
            } else if (field == 1) {
                if (c == ' ') field = 2;
                else to = to * 16 + static_cast<okl_uptr>(c <= '9' ? c - '0' : c - 'a' + 10);
            } else if (c == ' ') {
                if (field < 6) ++field;
            } else if (field == 5) {
                node = node * 10 + static_cast<okl_uptr>(c - '0');
            } else if (field == 6 && ++letter == 2) {
                of_kernel = c == 'v';
            }
        }
    }
    sys(okl::nr_close, maps);
}

// The first program of a process space: programs that lose their starter become its
// children, and with it the space ends. `begun' is written once the program is there.
[[noreturn]] void reap(okl_long begun) {
    sys(okl::nr_setsid);
    sys(okl::nr_prctl, 15 /* PR_SET_NAME */, as(okl::unit::kReaper), 0, 0, 0);
    // Not to be read, or stopped in its steps, by a program of the space it serves.
    sys(okl::nr_prctl, 4 /* PR_SET_DUMPABLE */, 0, 0, 0, 0);
    // A child it does not wait for is collected by the kernel.
    okl::k_sigaction ignore{};
    ignore.handler = reinterpret_cast<void*>(1);
    sys(okl::nr_rt_sigaction, kChildSignal, as(&ignore), 0, sizeof ignore.mask);
    if (begun != 0) sys(okl::nr_dup3, begun, 0, 0);
    sys(okl::nr_close_range, 1, static_cast<okl_long>(~0u), 0);
    release_memory();
    char byte;
    okl_long r;
    do r = sys(okl::nr_read, 0, as(&byte), 1); while (okl::interrupted(r));
    if (r == 1) {
        // The program, second in this space, is the caller's child and not this one's.
        const okl_long program = sys(okl::nr_pidfd_open, 2, 0);
        if (!failed(program)) {
            sys(okl::nr_close, 0);
            okl::kpollfd p{ static_cast<int>(program), okl::poll_in, 0 };
            do r = sys(okl::nr_ppoll, as(&p), 1, 0, 0, 0); while (okl::interrupted(r));
            sys(okl::nr_close, program);
        }
        // What is left has lost its starter: it is waited for until there is none.
        do r = sys(okl::nr_wait4, -1, 0, 0x40000000 /* __WALL */, 0); while (okl::interrupted(r) || r > 0);
    }
    sys(okl::nr_exit_group, 0);
    for (;;) { }
}

// --- the parts of a view ---------------------------------------------------------------------

// What one start carries through its images.
struct making {
    order&   o;
    char**   argv;
    char**   envp;
    char*    stack;      // for the images it starts
    okl_long user, group;
    char     at[24];     // where the new names are assembled; empty when they are the caller's
    okl_long self;       // this image's entry in the /proc the caller sees
    okl_long formats;    // the list of program formats, until it has its place
    bool     rooted = false;    // another directory than the caller's at `/', and nothing that holds the program to it (rule 5)
    [[noreturn]] void stop(okl_long why) { fail(o.report, why); }
    void must(okl_long r) { if (failed(r)) stop(r); }
    bool confined() const { return (o.flags & confine) != 0; }
    bool topped() const { return confined() || rooted; }
    // An own user space's root may undo what was arranged, so a program that is one,
    // or whose space needed one, runs one space further in.
    bool nested() const { return user == 0 || (o.flags & images) != 0; }
    const char* name(okl_u32 i) const { return o.text(o.grants[i].name); }
    void place_formats() {
        char p[64];
        text t(p, sizeof p);
        t << at << kFormats;
        if (failed(attach(formats, p))) stop(-okl::e_opnotsupp);
    }
    // Whether an earlier grant is above the name of grant `i'.
    bool covered(okl_u32 i, const char* name_) const {
        const char* rest = "";
        for (okl_u32 k = 0; k < i; ++k) if (beneath(name_, name(k), &rest)) return true;
        return false;
    }
    bool granted(const char* name_) const {
        for (okl_u32 k = 0; k < o.count; ++k) if (okl::equal(name(k), name_)) return true;
        return false;
    }
};

// `/dev' of the program's own.
void make_devices(making& m) {
    char p[64];
    const auto path = [&](const char* rest) { text t(p, sizeof p); t << m.at << "/dev" << rest; return p; };
    static constexpr const char* node[] = { "/null", "/zero", "/full", "/random", "/urandom", "/tty" };
    int copy[6];
    for (int i = 0; i < 6; ++i) {
        char n[16];
        text t(n, sizeof n);
        t << "/dev" << node[i];
        copy[i] = static_cast<int>(copy_of(n, 0));
    }
    // THE TERMINAL ITS STREAMS ARE AT, BY A NAME OF ITS OWN: a program that asks what its terminal is called
    // (`ttyname') looks for the node among those of `/dev', and `/dev/pts' holds the terminals made here. A copy
    // is made of what this namespace has at the terminal's name, where that is the terminal.
    okl_long terminal = -1;
    for (int i = 0; i < 3 && failed(terminal); ++i) {
        char mode[256], n[32], name[256];
        if (failed(sys(okl::nr_ioctl, i, 0x5401 /* TCGETS */, as(mode)))) continue;
        text t(n, sizeof n);
        t << "/proc/self/fd/" << i;
        const okl_long length = sys(okl::nr_readlinkat, okl::at_fdcwd, as(n), as(name), static_cast<okl_long>(sizeof name - 1));
        if (failed(length)) continue;
        name[length] = 0;
        if (name[0] == '/' && same_node(i, name)) terminal = copy_of(name, 0);
    }
    m.must(mount("openkal", path(""), "tmpfs", kNoSetuser | kNoPrograms, "mode=755"));
    if (!failed(terminal)) {
        const okl_long fd = okl::openat(okl::at_fdcwd, as(path("/console")), okl::o_creat | okl::o_wronly | okl::o_cloexec, 0666);
        m.must(fd);
        sys(okl::nr_close, fd);
        m.must(attach(terminal, p));
    }
    for (int i = 0; i < 6; ++i) {
        if (copy[i] < 0) continue;      // a device this system does not have
        const okl_long fd = okl::openat(okl::at_fdcwd, as(path(node[i])), okl::o_creat | okl::o_wronly | okl::o_cloexec, 0666);
        m.must(fd);
        sys(okl::nr_close, fd);
        m.must(attach(copy[i], p));
    }
    static constexpr const char* link[][2] = { { "/proc/self/fd", "/fd" }, { "/proc/self/fd/0", "/stdin" }, { "/proc/self/fd/1", "/stdout" },
                                               { "/proc/self/fd/2", "/stderr" }, { "pts/ptmx", "/ptmx" } };
    for (const auto& l : link) sys(okl::nr_symlinkat, as(l[0]), okl::at_fdcwd, as(path(l[1])));
    m.must(sys(okl::nr_mkdirat, okl::at_fdcwd, as(path("/shm")), 01777));
    m.must(mount("openkal", p, "tmpfs", kNoSetuser | kNoDevices, "mode=1777"));
    m.must(sys(okl::nr_mkdirat, okl::at_fdcwd, as(path("/pts")), 0755));
    mount("openkal", p, "devpts", kNoSetuser | kNoPrograms, "newinstance,ptmxmode=0666,mode=620");
}

// The grants at their names: beneath a new top where the program is confined, over the
// caller's own names where it is not.
void arrange(making& m, int* tree) {
    okl_u32 first = 0;
    if (m.topped()) {
        // What a program needs in order to run is the caller's where nothing holds it.
        static constexpr const char* needed[] = { "/dev", "/proc" };
        okl_long callers[2] = { -1, -1 };
        for (int i = 0; i < 2; ++i) if (m.rooted && !m.granted(needed[i])) callers[i] = copy_of(needed[i], kBeneath);
        // The new top lies over a directory every system has, whose content was needed
        // for nothing that is still to come.
        static constexpr const char* place[] = { "/tmp", "/mnt", "/usr", "/proc" };
        okl_long r = -okl::e_noent;
        const bool given = m.o.count != 0 && okl::equal(m.name(0), "/");
        for (const char* p : place) {
            if (given) {
                r = sys(okl::nr_move_mount, tree[0], as(""), okl::at_fdcwd, as(p), kFromDescriptor);
            } else {
                r = mount("openkal", p, "tmpfs", kNoSetuser | kNoDevices, "mode=755");
            }
            if (!failed(r)) { text t(m.at, sizeof m.at); t << p; break; }
        }
        if (failed(r)) m.stop(refused(r));
        char p[64];
        static constexpr const char* own_part[] = { "/proc", "/dev" };
        for (const char* own : own_part) {
            text t(p, sizeof p);
            t << m.at << own;
            if (!given) m.must(sys(okl::nr_mkdirat, okl::at_fdcwd, as(p), 0755));
        }
        if (m.confined() && !m.granted("/dev")) make_devices(m);
        for (int i = 0; i < 2; ++i) if (callers[i] >= 0) {
            text t(p, sizeof p);
            t << m.at << needed[i];
            attach(callers[i], p);    // where the top has no directory for it there is none
        }
        first = given ? 1 : 0;
    }
    for (okl_u32 i = first; i < m.o.count; ++i) {
        const char* name = m.name(i);
        // The directory there already, `/' above all, by which a program that asks finds the rest.
        if (!m.topped() && !m.o.grants[i].read_only && same_node(m.o.grants[i].directory, name)) continue;
        char p[okl::max_name + 32];
        text t(p, sizeof p);
        t << m.at << name;
        if (!t.ok || name[1] == 0) m.stop(-okl::e_opnotsupp);
        // Beneath another grant a directory is that grant's to have.
        if (m.confined() && !m.covered(i, name)) m.must(make_directories(p));
        m.must(attach(tree[i], p));
    }
}

// The name in the new view of what the caller finds as `was', where it is the same node.
bool found(const making& m, const char* was, okl_long fd, char* out, okl_uptr cap) {
    for (okl_u32 i = m.o.count; i-- != 0;) {
        const char* rest = "";
        if (!beneath(was, m.o.text(m.o.grants[i].source), &rest)) continue;
        text t(out, cap);
        t << (m.name(i)[1] == 0 && *rest ? "" : m.name(i)) << rest;
        if (t.ok && same_node(fd, out)) return true;
    }
    text t(out, cap);
    t << was;
    return !m.topped() && t.ok && same_node(fd, out);
}

// A CONFINED PROGRAM SHARES ITS STARTER'S TERMINAL, and may not put input into it: the
// two requests that would (TIOCSTI, TIOCLINUX) are refused by a filter of its calls.
// A program that comes through another gate than this architecture's is let pass: it
// reaches the request there only on a kernel that still answers it.
struct instruction { okl_u16 code; okl_u8 jt, jf; okl_u32 k; };
#if defined(__x86_64__)
constexpr okl_u32 kGate = 0xc000003eu, kControl = 16;
#elif defined(__aarch64__)
constexpr okl_u32 kGate = 0xc00000b7u, kControl = 29;
#elif defined(__riscv)
constexpr okl_u32 kGate = 0xc00000f3u, kControl = 29;
#else
constexpr okl_u32 kGate = 0x40000003u, kControl = 54;
#endif
void hold_off_the_input() {
    constexpr okl_u32 request = __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ ? 24 : 28;   // the low word of the second argument
    static constexpr instruction at[] = {
        { 0x20, 0, 0, 4 },       { 0x15, 0, 5, kGate },      // the gate
        { 0x20, 0, 0, 0 },       { 0x15, 0, 3, kControl },   // the call
        { 0x20, 0, 0, request }, { 0x15, 2, 0, 0x5412 },     // TIOCSTI
        { 0x15, 1, 0, 0x541c },                              // TIOCLINUX
        { 0x06, 0, 0, 0x7fff0000u }, { 0x06, 0, 0, 0x00050001u },   // allow; EPERM
    };
    const struct { okl_u16 length; const instruction* filter; } program{ sizeof at / sizeof at[0], at };
    sys(okl::nr_seccomp, 1 /* SET_MODE_FILTER */, 0, as(&program));
}

// The program's own image: the names take its place, and it becomes the program.
int become(void* arg) {
    making& m = *static_cast<making*>(arg);
    order& o = m.o;
    char path[okl::max_name + 32], program[okl::max_name + 32];
    if (m.topped()) {
        text t(path, sizeof path);
        if (m.confined() && !m.granted("/proc")) {
            t << m.at << "/proc";
            if (const okl_long r = mount("proc", path, "proc", kNoSetuser | kNoDevices | kNoPrograms, nullptr); failed(r)) m.stop(refused(r));
        }
        if (m.confined() && m.formats >= 0) m.place_formats();
        if (o.count == 0 || !okl::equal(m.name(0), "/")) m.must(read_only(okl::at_fdcwd, m.at, 0));
        if (m.confined() && !m.granted("/dev")) {
            text d(path, sizeof path);
            d << m.at << "/dev";
            m.must(read_only(okl::at_fdcwd, path, 0));
        }
        m.must(sys(okl::nr_chdir, as(m.at)));
        m.must(sys(okl::nr_pivot_root, as("."), as(".")));
        m.must(sys(okl::nr_umount2, as("."), kDetach));
        m.must(sys(okl::nr_chdir, as("/")));
    }
    // A HANDLE OF THE CALLER'S REACHES THE CALLER'S NAMES, upward from the directory it
    // names; the program is given each grant as it finds it.
    for (okl_u32 i = 0; i < o.count; ++i) {
        const okl_long fd = okl::openat(okl::at_fdcwd, as(m.name(i)), okl::o_path | okl::o_directory | okl::o_cloexec);
        m.must(fd);
        m.must(sys(okl::nr_dup3, fd, static_cast<okl_long>(3 + i), 0));
        sys(okl::nr_close, fd);
    }
    if (!found(m, o.text(o.work_name), o.work, path, sizeof path)) m.stop(-okl::e_noent);
    m.must(sys(okl::nr_chdir, as(path)));
    const bool named = o.program_name != 0 && found(m, o.text(o.program_name), o.program, program, sizeof program);

    if (m.nested()) {
        // A confined program is another process than the image that opened `self'.
        if (m.confined()) m.self = okl::openat(okl::at_fdcwd, as("/proc/self"), okl::o_path | okl::o_directory | okl::o_cloexec);
        m.must(m.self);
        m.must(sys(okl::nr_unshare, kUserSpace));
        const okl_long inside = (o.flags & images) != 0 ? 0 : m.user, inside_group = (o.flags & images) != 0 ? 0 : m.group;
        m.must(map_ids(m.self, m.user, inside, m.group, inside_group));
    }
    if (m.confined()) hold_off_the_input();
    m.must(settle(o.flags, o.report, 0, o.mask));
    stamp(m.envp);
    okl_long why = -okl::e_noent;
    if (named) why = okl::replace(okl::nr_execve, as(program), as(m.argv), as(m.envp));
    if (why == -okl::e_noent) why = okl::replace(okl::nr_execveat, o.program, as(""), as(m.argv), as(m.envp), okl::at_empty_path);
    if (why == -okl::e_noent) {   // a script, whose interpreter opens it by the descriptor (process.cpp)
        sys(okl::nr_fcntl, o.program, okl::f_setfd, 0);
        why = okl::replace(okl::nr_execveat, o.program, as(""), as(m.argv), as(m.envp), okl::at_empty_path);
    }
    m.stop(why);
}

okl_long number_in(const char* path, okl_long absent) {
    char b[32];
    if (okl::read_text(okl::at_fdcwd, path, b, sizeof b) <= 0) return absent;
    okl_long v = 0;
    for (const char* s = b; *s >= '0' && *s <= '9'; ++s) v = v * 10 + (*s - '0');
    return v;
}

int g_yes = 1;

// A user namespace made and used for a mount, in an image of its own that ends: what no
// setting tells --- a filter of this program's calls, a rule of a security module. The
// helper is asked to do the same (`probe').
enum trial : int { a_mount = 0, no_mount = 1, no_overlay = 3 };
trial attempt() {
    if (failed(sys(okl::nr_unshare, kUserSpace | kNameSpace)) || failed(mount(nullptr, "/", nullptr, kWithBeneath | kReceives, nullptr))) return no_mount;
    // Asking for it loads it where it is a module.
    return sys(okl::nr_fsopen, as("overlay"), 1 /* CLOEXEC */) == -okl::e_nodev ? no_overlay : a_mount;
}
int attempt_and_end(void* by_the_helper) {
    // Of a group of its own: whoever lists the programs of the unit this one is in is not to find a trial among them (clause 7.18).
    sys(okl::nr_setpgid, 0, 0);
    if (by_the_helper != nullptr) {
        char* argv[] = { const_cast<char*>("openkal-start"), const_cast<char*>("probe"), nullptr };
        okl::replace(okl::nr_execve, as(kHelper), as(argv), as(argv + 2));
        sys(okl::nr_exit_group, no_mount);
    }
    sys(okl::nr_exit_group, attempt());
    for (;;) { }
}
// What it ended with, done by a process of its own in this one's memory; -1: it did not come to its end.
int ended_with(int (*does)(void*), void* with) {
    // Beneath the stack nothing is mapped that a call too deep for it could write to: this process has the memory of the one that asks.
    static constexpr okl_long guard = 131072, bytes = guard + 65536;
    const okl_long stack = okl::mmap(0, bytes, okl::prot_read | okl::prot_write, okl::map_private | okl::map_anonymous, -1, 0);
    if (failed(stack)) return -1;
    sys(okl::nr_mprotect, stack, guard, 0);
    okl::ksigset every = okl::refused::every_other, mask = 0;
    sys(okl::nr_rt_sigprocmask, 2 /* SIG_SETMASK */, as(&every), as(&mask), sizeof every);
    // No signal at its end: a caller that handles its children's does not see this one.
    const okl_long child = okl::clone_on_stack(does, reinterpret_cast<char*>(stack) + bytes, kShareMemory | kWaitForStart, with);
    int status = -1;
    if (!failed(child)) {
        okl_long r;
        do r = sys(okl::nr_wait4, child, as(&status), 0x40000000 /* __WALL */, 0); while (okl::interrupted(r));
    }
    sys(okl::nr_rt_sigprocmask, 2, as(&mask), 0, sizeof mask);
    sys(okl::nr_munmap, stack, bytes);
    return (status & 0x7f) == 0 ? status >> 8 : -1;
}
trial attempted(bool by_the_helper) {
    const int r = ended_with(&attempt_and_end, by_the_helper ? &g_yes : nullptr);
    return r == 0 ? a_mount : r == no_overlay ? no_overlay : no_mount;
}

enum way : int { not_asked = 0, no_way = 1, own_way = 2, helped = 3, mapped = 4 /* linux/program.h */ };

// HOW, WITHOUT TRYING WHERE A SETTING SAYS IT: a program that only asks what this
// implementation can do reads two or three small files, once.
way chosen() {
    static int known = not_asked;
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k != not_asked) return static_cast<way>(k);
#if defined(OKL_LINUX_PROGRAMS)
    // An image in a start of that kind: there is no other way where it runs, or its own start had gone it.
    if (okl::lnx::g_image) return mapped;
#endif
    k = no_way;
    // Read-only copies of a tree of files, from Linux 5.12.
    if (sys(okl::nr_mount_setattr, -1, as(""), 0, 0, 0) != -okl::e_nosys && number_in("/proc/sys/user/max_user_namespaces", 1) != 0
        && number_in("/proc/sys/kernel/unprivileged_userns_clone", 1) != 0) {
        char b[2048], label[64];
        const okl_long n = okl::read_text(okl::at_fdcwd, "/proc/self/status", b, sizeof b);
        bool filtered = false;
        for (okl_long i = 0; i + 9 < n; ++i)
            if (b[i] == '\n' && b[i + 1] == 'S' && b[i + 2] == 'e' && b[i + 3] == 'c' && b[i + 7] == 'p' && b[i + 8] == ':') filtered = b[i + 10] == '2';
        const bool restricted = number_in("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", 0) != 0 && sys(okl::nr_geteuid) != 0;
        okl::read_text(okl::at_fdcwd, "/proc/self/attr/apparmor/current", label, sizeof label);
        if (restricted && okl::equal(label, "unconfined\n")) k = no_way;
        else k = (!restricted && !filtered) || attempted(false) != no_mount ? own_way : no_way;
    }
    if (k == no_way && !failed(sys(okl::nr_faccessat, okl::at_fdcwd, as(kHelper), 1 /* X_OK */)) && attempted(true) != no_mount) k = helped;
#if defined(OKL_LINUX_PROGRAMS)
    if (k == no_way && okl::lnx::available()) k = mapped;
#endif
    __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    return static_cast<way>(k);
}

}  // namespace

namespace okl::view {

// THE LIST OF PROGRAM FORMATS IS A NAMESPACE'S OWN FROM LINUX 6.7: an entry is made in
// this one's alone. An image is known by its name's ending or by the mark an
// identification carries (clause 12). The loader's file is opened as the entry is
// made (`F'), so it is run by programs that cannot reach its name. The entries last
// as long as the list is mounted, which is where every program looks for it; it is
// read-only there. The descriptor is the list's.
okl_long register_images(const char* loader, const char* const* also, int count) {
    const okl_long kind = sys(okl::nr_fsopen, as("binfmt_misc"), 1 /* CLOEXEC */);
    if (failed(kind)) return refused(kind);
    okl_long r = sys(okl::nr_fsconfig, kind, 6 /* CREATE */, 0, 0, 0);
    const okl_long list = failed(r) ? r : sys(okl::nr_fsmount, kind, 1 /* CLOEXEC */, 0);
    sys(okl::nr_close, kind);
    if (failed(list)) return refused(list);
    static constexpr const char* entry[] = {
        "\1openkal-oke\1E\1\1oke\1\1", "\1openkal-okb\1E\1\1okb\1\1",
        "\1openkal\1M\0010\1\\x7fELF\\x00\\x00\\x00\\x00\\x00OPENKAL\1\\xff\\xff\\xff\\xff\\x00\\x00\\x00\\x00\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\1",
    };
    r = 0;
    for (const char* e : entry) {
        char line[1024];
        text l(line, sizeof line);
        l << e << loader << "\1F";
        if (r == 0) r = l.ok ? okl::write_text(list, "register", line) : -okl::e_opnotsupp;
    }
    for (int i = 0; i < count && r == 0; ++i) r = okl::write_text(list, "register", also[i]);
    if (r == 0) r = read_only(list, "", okl::at_empty_path);
    if (r == 0) return list;
    sys(okl::nr_close, list);
    return refused(r);
}

// A network of one's own has a loopback that is down.
okl_long raise_loopback() {
    struct { char name[16]; short flags; char rest[22]; } request{ { 'l', 'o' }, 0, {} };
    const okl_long s = sys(okl::nr_socket, okl::af_inet, okl::sock_dgram | okl::sock_cloexec, 0);
    if (failed(s)) return s;
    okl_long r = sys(okl::nr_ioctl, s, 0x8913 /* SIOCGIFFLAGS */, reinterpret_cast<okl_long>(&request));
    request.flags |= 1 /* IFF_UP */;
    if (!failed(r)) r = sys(okl::nr_ioctl, s, 0x8914 /* SIOCSIFFLAGS */, reinterpret_cast<okl_long>(&request));
    sys(okl::nr_close, s);
    return failed(r) ? r : 0;
}

// Every directory of `path' that is not there.
okl_long make_directories(const char* path) {
    char p[okl::max_name + 32];
    text t(p, sizeof p);
    t << path;
    if (!t.ok) return -okl::e_nametoolong;
    for (char* s = p + 1;; ++s) {
        if (*s != '/' && *s != 0) continue;
        const char ended = *s;
        *s = 0;
        const okl_long r = sys(okl::nr_mkdirat, okl::at_fdcwd, reinterpret_cast<okl_long>(p), 0755);
        if (failed(r) && r != -okl::e_exist && r != -okl::e_rofs) return r;
        *s = ended;
        if (ended == 0) return 0;
    }
}

// What an environment that makes no namespaces answers in one place or another.
okl_long refused(okl_long r) {
    return r == -e_perm || r == -e_acces || r == -e_inval || r == -e_nospc || r == -e_nodev ? -e_opnotsupp : r;
}

okl_long mount(const char* what, const char* at, const char* kind, okl_long flags, const char* options) {
    return sys(nr_mount, as(what), as(at), as(kind), flags, as(options));
}
okl_long read_only(okl_long directory, const char* name, okl_long flags) {
    struct { okl_u64 set, clear, propagation, user; } a{ 1 /* MOUNT_ATTR_RDONLY */, 0, 0, 0 };
    return sys(nr_mount_setattr, directory, as(name), flags, as(&a), sizeof a);
}
okl_long attach(okl_long tree, const char* at) {
    const okl_long r = sys(nr_move_mount, tree, as(""), at_fdcwd, as(at), kFromDescriptor);
    sys(nr_close, tree);
    return r;
}
okl_long copy_of(const char* name, okl_long flags) {
    return sys(nr_open_tree, at_fdcwd, as(name), 1 /* OPEN_TREE_CLONE */ | o_cloexec | flags);
}

bool takes_directories() {
    const way w = chosen();
    return w == own_way || w == helped;
}
okl_u32 available() {
    const way w = chosen();
#if defined(OKL_LINUX_PROGRAMS)
    // The loader of the programs is this image, which runs an image as well (linux/load.cpp); what holds them is the kernel (linux/held.h).
    if (w == mapped) return names | images | (lnx::may_hold() ? confine | network : 0u);
#endif
    if (w != own_way && w != helped) return 0;
    // From Linux 6.7 a list of program formats is a user namespace's own.
    return names | confine | network | (kernel_from(6, 7) ? images : 0u);
}
#if defined(OKL_LINUX_PROGRAMS)
// ASKED BY A FILE THAT IS NO PROGRAM: a system that starts files says so (ENOEXEC), one that starts none of these refuses it before it looks
// what the file is. A process of its own asks: while a thread is at `execve', the kernel begins no other thread beside it (EAGAIN). It asks
// the kernel itself, also in an image that finds names of its own: the question is not one of names.
static int refused_to_start(void* file) {
    const char* const none[] = { nullptr };
    const okl_long r = okl::ask(okl::nr_execveat, *static_cast<okl_long*>(file), as(""), as(none), as(none), okl::at_empty_path);
    okl::ask(okl::nr_exit_group, r == -okl::e_acces ? 1 : 0);
    for (;;) { }
}
// Who holds programs by the names of their files (AppArmor) refuses the one asked by because it has none, and that says nothing of others.
bool held_by_names() {
    char label[256];
    const okl_long n = okl::read_text(okl::at_fdcwd, "/proc/self/attr/apparmor/current", label, sizeof label);
    // `unconfined', or a profile's name and how it holds: `busybox (unconfined)' holds nothing.
    static constexpr okl_long whole = sizeof "unconfined\n" - 1, within = sizeof "unconfined)\n" - 1;
    return n > 0 && !(n >= whole && okl::equal(label + n - whole, "unconfined\n")) && !(n >= within && okl::equal(label + n - within, "unconfined)\n"));
}
bool starts_what_the_system_refuses() {
    static int known = 0;    // 1 yes, 2 no
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k == 0) {
        k = 2;
        if (chosen() == mapped && !held_by_names()) {
            // Where files of memory are none that are executed unless it is said (vm.memfd_noexec), it is said.
            okl_long f = sys(okl::nr_memfd_create, as("no program"), 1 | 0x10 /* MFD_CLOEXEC | MFD_EXEC */);
            if (f == -okl::e_inval) f = sys(okl::nr_memfd_create, as("no program"), 1);
            if (!failed(f)) {
                if (ended_with(&refused_to_start, &f) == 1) k = 1;
                sys(okl::nr_close, f);
            }
        }
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return k == 1;
}
#endif
bool overlays() {
    static int known = 0;   // 1 yes, 2 no
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k != 0) return k == 1;
    k = 2;
    if (const way w = chosen(); w == own_way || w == helped) {
        char b[2048];
        const okl_long n = read_text(at_fdcwd, "/proc/filesystems", b, sizeof b);
        static constexpr char listed[] = "\toverlay\n";
        for (okl_long i = 0; i + 9 <= n && k == 2; ++i) {
            okl_long m = 0;
            while (m < 9 && b[i + m] == listed[m]) ++m;
            if (m == 9) k = 1;
        }
        // One that is a module is listed once it is loaded.
        if (k == 2 && attempted(w == helped) == a_mount) k = 1;
    }
    __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    return k == 1;
}
bool kernel_from(int major, int minor) {
    char b[64];
    if (read_text(at_fdcwd, "/proc/sys/kernel/osrelease", b, sizeof b) <= 0) return false;
    int part[2] = { 0, 0 }, i = 0;
    for (const char* s = b; *s && i < 2; ++s) {
        if (*s >= '0' && *s <= '9') part[i] = part[i] * 10 + (*s - '0');
        else ++i;
    }
    return part[0] > major || (part[0] == major && part[1] >= minor);
}
bool by_helper() { return chosen() == helped; }
bool by_this_image() { return chosen() == mapped; }

okl_long map_ids(okl_long self, okl_long inside_user, okl_long user, okl_long inside_group, okl_long group) {
    char b[64];
    const auto one = [&](const char* file, okl_long inside, okl_long outside) {
        text t(b, sizeof b);
        t << static_cast<okl_u64>(inside) << " " << static_cast<okl_u64>(outside) << " 1";
        return write_text(self, file, b);
    };
    write_text(self, "setgroups", "deny");
    if (const okl_long r = one("uid_map", inside_user, user)) return r;
    return one("gid_map", inside_group, group);
}

void stamp(char** envp) {
    static constexpr const char* key[] = { "KAL_PREOPENS=", "KAL_GRANT_RIGHTS=" };
    for (char** e = envp; *e; ++e) {
        for (const char* k : key) {
            const char* rest = *e;
            const char* s = k;
            while (*s && *rest == *s) { ++rest; ++s; }
            if (*s) continue;
            okl_long v = sys(nr_getpid);
            char* d = *e + (rest - *e);
            for (int i = 9; i >= 0; --i) { d[i] = static_cast<char>('0' + v % 10); v /= 10; }
        }
    }
}

[[noreturn]] void enter(order& o, char** argv, char** envp, char* stack) {
#if defined(OKL_LINUX_PROGRAMS)
    if (chosen() == mapped) lnx::begin(o, argv, envp);
#endif
    making m{ o, argv, envp, stack, sys(nr_geteuid), sys(nr_getegid), {}, -1, -1 };
    m.self = openat(at_fdcwd, as("/proc/self"), o_path | o_directory | o_cloexec);
    m.must(m.self);
    int tree[kMaxGrants];
    for (okl_u32 i = 0; i < o.count; ++i) {
        tree[i] = -1;
        if (o.grants[i].user < 0) continue;
        const okl_long r = copy_of_apart(o.grants[i], o.text(o.grants[i].source), stack);
        m.must(r);
        tree[i] = static_cast<int>(r);
    }
    okl_long spaces = kUserSpace | kNameSpace;
    if (m.confined())       spaces |= kProcessSpace | kMessageSpace;
    if (o.flags & network)  spaces |= kNetworkSpace;
    if (const okl_long r = sys(nr_unshare, spaces); failed(r)) m.stop(refused(r));
    const bool as_root = (o.flags & images) != 0;
    if (const okl_long r = map_ids(m.self, as_root ? 0 : m.user, m.user, as_root ? 0 : m.group, m.group); failed(r)) m.stop(refused(r));
    // What the system mounts later is found too; what is mounted here stays here.
    if (const okl_long r = mount(nullptr, "/", nullptr, kWithBeneath | kReceives, nullptr); failed(r)) m.stop(refused(r));
    for (okl_u32 i = 0; i < o.count; ++i) {
        if (tree[i] < 0) {
            const okl_long r = copy_of(o.text(o.grants[i].source), kBeneath);
            m.must(r);
            tree[i] = static_cast<int>(r);
            kstat held{}, copied{};
            if (failed(fstat(o.grants[i].directory, &held)) || failed(fstat(r, &copied)) || held.dev != copied.dev || held.ino != copied.ino)
                m.stop(-e_opnotsupp);
        }
        if (o.grants[i].read_only) m.must(read_only(tree[i], "", at_empty_path | kBeneath));
    }
    if (o.flags & network) m.must(raise_loopback());
    if (o.flags & images)  m.must(m.formats = register_images(o.text(o.loader)));   // by its name, which the new names may cover
    m.rooted = !m.confined() && o.count != 0 && equal(m.name(0), "/") && !same_node(o.grants[0].directory, "/");
    arrange(m, tree);

    if (!m.confined()) {
        if (m.formats >= 0) m.place_formats();
        become(&m);
        for (;;) { }
    }

    // The name its computer has is one of its own, and the same until whoever started it gives another, from outside. Nothing is claimed of
    // that: a kernel made without such names keeps the one it has.
    sys(nr_unshare, kComputersName);
    int begun[2] = { -1, -1 };
    m.must(sys(nr_pipe2, as(begun), o_cloexec));
    const okl_long first = sys(nr_clone, kChildSignal, 0, 0, 0, 0);
    if (first == 0) reap(begun[0]);
    m.must(first);
    sys(nr_close, begun[0]);
    const okl_long program = clone_on_stack(&become, stack, static_cast<int>(kShareMemory | kWaitForStart | kCallersChild | kChildSignal), &m);
    m.must(program);
    // The number is of the caller's process space, which this image is still in.
    sys(nr_write, o.report, as(&program), sizeof program);
    sys(nr_write, begun[1], as("."), 1);
    sys(nr_exit_group, 0);
    for (;;) { }
}

[[noreturn]] void enter_by_helper(const order& o, char** argv, char** envp) {
    const okl_long file = sys(nr_memfd_create, as("openkal-start"), 0);
    if (failed(file)) fail(o.report, file);
    if (const okl_long r = write_all(static_cast<int>(file), &o, o.size); failed(r)) fail(o.report, r);
    const auto keep = [](okl_long fd) { if (fd >= 0) sys(nr_fcntl, fd, f_setfd, 0); };
    keep(o.report);
    keep(o.work);
    keep(o.program);
    for (okl_u32 i = 0; i < o.count; ++i) { keep(o.grants[i].directory); keep(o.grants[i].user); keep(o.grants[i].mount); }
    char number[24];
    text n(number, sizeof number);
    n << static_cast<okl_u64>(file);
    // Two places before the program's vector are its builder's (process.cpp, `vector').
    argv[-2] = const_cast<char*>("openkal-start");
    argv[-1] = number;
    fail(o.report, refused(okl::replace(nr_execve, as(kHelper), as(argv - 2), as(envp))));
}

[[noreturn]] void help(char** argv, char** envp) {
    if (argv[1] != nullptr && equal(argv[1], "probe")) {
        sys(nr_exit_group, attempt());
        for (;;) { }
    }
    if (argv[1] != nullptr && equal(argv[1], "prepare")) prepare();
    if (argv[1] != nullptr && equal(argv[1], "unprepare")) unprepare();
    okl_long file = 0;
    for (const char* s = argv[1] ? argv[1] : ""; *s >= '0' && *s <= '9'; ++s) file = file * 10 + (*s - '0');
    kstat st{};
    const okl_long bytes = static_cast<okl_long>(kOrderBytes);
    const okl_long at = failed(fstat(file, &st)) || st.size < static_cast<okl_i64>(sizeof(order)) || st.size > bytes
                      ? -e_inval : mmap(0, bytes, prot_read | prot_write, map_private, file, 0);
    const okl_long stack = mmap(0, static_cast<okl_long>(kStacks), prot_read | prot_write, map_private | map_anonymous, -1, 0);
    order* o = failed(at) || failed(stack) ? nullptr : reinterpret_cast<order*>(at);
    // An order may be anybody's: every name in it begins within what was read, whose last byte ends it.
    bool whole = o != nullptr && o->version == kVersion && o->size == static_cast<okl_u32>(st.size) && o->count <= kMaxGrants
              && reinterpret_cast<const char*>(o)[o->size - 1] == 0
              && o->work_name < o->size && o->program_name < o->size && o->loader < o->size;
    for (okl_u32 i = 0; whole && i < o->count; ++i) whole = o->grants[i].name < o->size && o->grants[i].source < o->size;
    if (!whole) {
        sys(nr_exit_group, 125);
        for (;;) { }
    }
    sys(nr_close, file);
    const auto close_at_start = [](okl_long fd) { if (fd >= 0) sys(nr_fcntl, fd, f_setfd, fd_cloexec); };
    close_at_start(o->report);
    close_at_start(o->work);
    close_at_start(o->program);
    for (okl_u32 i = 0; i < o->count; ++i) { close_at_start(o->grants[i].directory); close_at_start(o->grants[i].user); close_at_start(o->grants[i].mount); }
    char* const top = reinterpret_cast<char*>(stack) + kStacks;
    if (o->flags & apart) make_apart(*o, top);
    enter(*o, argv + 2, envp, top);
}

}  // namespace okl::view
