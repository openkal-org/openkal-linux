// A MACHINE'S FIRST PROGRAM. Process 1, started under the name `init' where no /proc is mounted, is the first
// program of a machine that was given this program and nothing else: it makes what programs find on a Linux,
// takes from the machine what it is to be given, starts one program, and turns the machine off when that ends.
// Anywhere else the program is what it was linked to be (start.cpp).
//
// WHAT THE MACHINE GIVES is a shared tree of the tag `first', mounted read-only at /.first, with a file `first'
// in it. A line is a word, a space and what belongs to the word; the last field of a line runs to its end:
//
//   place <tag> <ro|rw> <path>    the shared tree of that tag, at <path>
//   disk <name> <path>            the disk that has that name (at most 20 bytes), which holds an ext4, at <path>; its top is the
//                                 program's user's
//   memory <bytes> <path>         an empty directory held in memory, the program's, at <path>
//   as <uid> <gid>                who the program runs as; 0 0 when not said
//   in <path>                     the directory it starts in; / when not said
//   with <NAME=value>             a variable of its environment; it has no others
//   begins <hex> <path>           a file that begins with these bytes (at most 16, two digits each) is started by the program at
//                                 <path>, which may be a script, and is its first word
//   run <word>                    a word of its command line, in order; the first is the program's path
//
// Places, disks and directories are mounted in the order of their lines, each with the directories above it made, so
// that one may lie beneath another. A program that is an ok image is run by this program, which is its loader, and so is
// each that a program there starts.
//
// ITS ROOT is a mount in memory, made before anything else, with nothing in it but this program at
// /.okrun/okrun and the mount points: the files a Linux starts with are its very root, which nothing can move
// from under itself (pivot_root), as whatever confines a program does. The loader has a directory of its own,
// since a program shows those it starts what it is made of by its directories.
//
// A PLACE OR A DISK AT `/' is the root instead, wherever its line stands: what a Linux has (/proc, /sys, /dev, /run, /tmp) is
// moved into it, and so that nothing else is made in a root that is somebody's, this program and what the
// machine gives are then at /run/.okrun and /run/.first.
//
// ITS STREAMS. Standard input and output are the machine's control port, /dev/virtio-ports/org.openhal.control,
// where there is one, and standard error is the console; without the port all three are the console, which is
// then its controlling terminal.
//
// ITS CONTROL GROUP is its own and its user's, with the memory, pids and cpu controllers handed down where the
// kernel has them, so that units are kept (unit.cpp): /sys/fs/cgroup/first holds the program's group and its
// units, and no program itself.
//
// THE NAMES OF OTHER COMPUTERS. A kernel that was given its network by `ip=' knows who answers for names, and tells it at
// /proc/net/pnp in the form of a resolv.conf. That is found at /etc/resolv.conf then, whatever a root that is somebody's has
// there: it names who answers in the place the root is from.
//
// ITS DEVICES. The machine is its program's alone, so the nodes of its screens and graphics cards (/dev/dri), of what is
// typed, pointed and touched (/dev/input) and of its sound (/dev/snd) are its user's.
//
// ITS TIME is that of the machine's own clock (/sys/class/rtc/rtc0). A kernel reads that when it starts and counts from there, and
// is told nothing where it was held or the computer under it slept; so the two are compared before the program starts and every
// ten seconds, and the kernel's is set where they are more than a second apart.
//
// WHEN IT ENDS its status is one line on the console, `first: exit <n>' or `first: signal <n>', and the machine
// is written out and powered off. What cannot be done is said on the console, with the line of the file it is
// about, and the machine is powered off.
#ifdef OKL_STANDALONE

#include "first.h"
#include "unit.h"
#include "view.h"

namespace {

using okl::failed;
using okl::sys;
using okl::text;

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr okl_long kReadOnly = 1, kNoSetuser = 2, kNoDevices = 4, kNoPrograms = 8;    // the kernel's MS_*
constexpr okl_long kBound = 4096, kMoved = 8192;                                      // MS_BIND, MS_MOVE
constexpr okl_long kNoControl = 0400, kTakeTerminal = 0x540e, kDrain = 0x5409;       // O_NOCTTY, TIOCSCTTY, TCSBRK
constexpr short    kHungUp = 0x10;                                                   // POLLHUP
constexpr okl_uptr kFileBytes = okl_uptr{1} << 18;
constexpr char     kFile[] = "/.first/first";
constexpr char     kPort[] = "org.openhal.control";
constexpr char     kGroup[] = "/sys/fs/cgroup/first";
constexpr char     kLoader[] = "/.okrun/okrun", kLoaderMoved[] = "/run/.okrun/okrun";
constexpr char     kSystem[] = "/.system";                                          // where a place at `/' waits to be the root

// --- what is said ----------------------------------------------------------------------------

// One line on the console, of the parts given: words and numbers.
template <class... Part> void line(Part... part) {
    char b[1024];
    text t(b, sizeof b - 1);
    t << "first: ";
    (t << ... << part);
    b[t.n] = '\n';
    okl::write_all(2, b, t.n + 1);
}

okl_u64 number(okl_long error) { return static_cast<okl_u64>(-error); }

[[noreturn]] void power_off() {
    // What was written to the console leaves before the machine does.
    sys(okl::nr_ioctl, 2, kDrain, 1);
    sys(okl::nr_sync);
    sys(okl::nr_reboot, static_cast<okl_long>(0xfee1deadu), 0x28121969, 0x4321fedc, 0);
    // A system that does not let it (a container) is left by ending.
    sys(okl::nr_exit_group, 1);
    for (;;) { }
}

void sleep_ms() {
    okl::ktimespec ts{ 0, 1000000 };
    okl::nanosleep(&ts, nullptr);
}

void* pages(okl_uptr bytes) {
    const okl_long at = okl::mmap(0, static_cast<okl_long>(bytes), okl::prot_read | okl::prot_write,
                                  okl::map_private | okl::map_anonymous, -1, 0);
    if (failed(at)) {
        line("no memory (error ", number(at), ")");
        power_off();
    }
    return reinterpret_cast<void*>(at);
}

// --- what every Linux has --------------------------------------------------------------------

okl_long mount_at(const char* what, const char* at, const char* kind, okl_long flags, const char* options) {
    if (const okl_long r = okl::view::make_directories(at); failed(r)) return r;
    return okl::view::mount(what, at, kind, flags, options);
}

void need(const char* what, const char* at, const char* kind, okl_long flags, const char* options) {
    const okl_long r = mount_at(what, at, kind, flags, options);
    // One the kernel mounted already is as good.
    if (failed(r) && r != -okl::e_busy) {
        line("cannot mount ", at, " (error ", number(r), ")");
        power_off();
    }
}

// What is mounted at `directory' is the root from now on, over the one there was.
okl_long become_root(const char* directory) {
    okl_long r = sys(okl::nr_chdir, as(directory));
    if (!failed(r)) r = okl::view::mount(".", "/", nullptr, kMoved, nullptr);
    if (!failed(r)) r = sys(okl::nr_chroot, as("."));
    if (!failed(r)) r = sys(okl::nr_chdir, as("/"));
    return r;
}

// A root that is a mount like any other, holding this program, found now at `self', as the loader.
void make_root(const char* self) {
    okl_long r = mount_at("root", "/.root", "tmpfs", kNoSetuser | kNoDevices, "mode=755");
    if (!failed(r)) r = okl::view::make_directories("/.root/.okrun");
    if (!failed(r)) r = okl::openat(okl::at_fdcwd, as("/.root/.okrun/okrun"), okl::o_creat | okl::o_wronly | okl::o_cloexec, 0755);
    if (!failed(r)) {
        sys(okl::nr_close, r);
        r = okl::view::mount(self, "/.root/.okrun/okrun", nullptr, kBound, nullptr);
    }
    if (!failed(r)) r = become_root("/.root");
    if (failed(r)) {
        line("cannot make a root (error ", number(r), ")");
        power_off();
    }
}

void make_system() {
    need("proc", "/proc", "proc", kNoSetuser | kNoDevices | kNoPrograms, nullptr);
    need("sysfs", "/sys", "sysfs", kNoSetuser | kNoDevices | kNoPrograms, nullptr);
    need("devtmpfs", "/dev", "devtmpfs", kNoSetuser, "mode=755");
    // A machine whose first files hold no console had no streams until now.
    if (failed(sys(okl::nr_fcntl, 2, 1 /* F_GETFD */, 0))) {
        const okl_long console = okl::openat(okl::at_fdcwd, as("/dev/console"), okl::o_rdwr | kNoControl);
        for (int i = 0; i < 3; ++i) sys(okl::nr_dup3, console, i, 0);
    }
    need("devpts", "/dev/pts", "devpts", kNoSetuser | kNoPrograms, "ptmxmode=0666,mode=620");
    need("shm", "/dev/shm", "tmpfs", kNoSetuser | kNoDevices, "mode=1777");
    need("run", "/run", "tmpfs", kNoSetuser | kNoDevices, "mode=755");
    need("tmp", "/tmp", "tmpfs", kNoSetuser | kNoDevices, "mode=1777");
    static constexpr const char* link[][2] = { { "/proc/self/fd", "/dev/fd" }, { "/proc/self/fd/0", "/dev/stdin" },
                                               { "/proc/self/fd/1", "/dev/stdout" }, { "/proc/self/fd/2", "/dev/stderr" } };
    for (const auto& l : link) sys(okl::nr_symlinkat, as(l[0]), okl::at_fdcwd, as(l[1]));
    if (const okl_long r = okl::view::raise_loopback(); failed(r)) line("the loopback cannot be raised (error ", number(r), ")");
    sys(okl::nr_sethostname, as("machine"), 7);
}

// --- its control group -----------------------------------------------------------------------

// The group given to the program's user and, in it, the program's own: the units it keeps are made beside that
// one (unit.cpp), since a group that holds programs hands no controller down.
void make_group(okl_u32 uid, okl_u32 gid, const char* own) {
    if (const okl_long r = mount_at("cgroup2", "/sys/fs/cgroup", "cgroup2", kNoSetuser | kNoDevices | kNoPrograms, nullptr); failed(r)) {
        line("no control groups: no unit is kept (error ", number(r), ")");
        return;
    }
    const char* group[] = { "/sys/fs/cgroup", kGroup, own };
    for (int i = 0; i < 3; ++i) {
        if (i != 0) sys(okl::nr_mkdirat, okl::at_fdcwd, as(group[i]), 0755);
        const okl_long dir = okl::openat(okl::at_fdcwd, as(group[i]), okl::o_rdonly | okl::o_directory | okl::o_cloexec);
        if (failed(dir)) continue;
        // One at a time: a kernel may lack one of them.
        static constexpr const char* controller[] = { "+memory", "+pids", "+cpu" };
        for (int c = 0; i < 2 && c < 3; ++c) okl::write_text(dir, "cgroup.subtree_control", controller[c]);
        static constexpr const char* file[] = { "cgroup.procs", "cgroup.subtree_control", "cgroup.threads" };
        if (i != 0) {
            sys(okl::nr_fchownat, dir, as("."), static_cast<okl_long>(uid), static_cast<okl_long>(gid), 0);
            for (const char* f : file) sys(okl::nr_fchownat, dir, as(f), static_cast<okl_long>(uid), static_cast<okl_long>(gid), 0);
        }
        sys(okl::nr_close, dir);
    }
}

// --- the file --------------------------------------------------------------------------------

// A mount a line asks for: a shared tree by its tag, a disk by its name, or a directory held in memory.
struct mounted {
    enum of { tree, disk, memory };
    of          kind;
    okl_u64     line, bytes;
    const char* tag;
    const char* path;
    bool        read_only;
};

struct plan {
    mounted*    mounts;
    int         count = 0;
    const char* loader = kLoader;
    char**      words;          // two places before them are the loader's
    int         word_count = 0;
    char**      formats = nullptr;                // what else starts files, as the kernel's list takes it
    int         format_count = 0;
    okl_u64     run_line = 0;
    char**      variables;
    int         variable_count = 0;
    const char* in = "/";
    okl_u64     in_line = 0;
    okl_u32     uid = 0, gid = 0;
};

// What follows `word' and a space at the head of `at', or null.
char* after(char* at, const char* word) {
    while (*word && *at == *word) { ++at; ++word; }
    return *word == 0 && *at == ' ' ? at + 1 : nullptr;
}

// The next field, ended where the space after it was; null where none is.
char* field(char*& at) {
    char* const begin = at;
    while (*at && *at != ' ') ++at;
    if (*at != ' ' || at == begin) return nullptr;
    *at++ = 0;
    return begin;
}

// A number written in digits alone, up to `end' or a zero byte.
bool digits(const char* s, okl_u64 most, okl_u64& out) {
    out = 0;
    if (*s == 0) return false;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9' || out > (most - static_cast<okl_u64>(*s - '0')) / 10) return false;
        out = out * 10 + static_cast<okl_u64>(*s - '0');
    }
    return true;
}

// Why the line `at' cannot be taken into the plan, or null.
const char* take(plan& p, char* at, okl_u64 n) {
    if (*at == 0) return nullptr;
    if (char* rest = after(at, "place")) {
        const char* tag = field(rest);
        const char* mode = tag ? field(rest) : nullptr;
        if (mode == nullptr || (!okl::equal(mode, "ro") && !okl::equal(mode, "rw")) || *rest != '/')
            return "is not `place <tag> <ro|rw> <absolute path>'";
        p.mounts[p.count++] = { mounted::tree, n, 0, tag, rest, mode[1] == 'o' };
        return nullptr;
    }
    if (char* rest = after(at, "disk")) {
        const char* name = field(rest);
        if (name == nullptr || *rest != '/') return "is not `disk <name> <absolute path>'";
        p.mounts[p.count++] = { mounted::disk, n, 0, name, rest, false };
        return nullptr;
    }
    if (char* rest = after(at, "memory")) {
        const char* bytes = field(rest);
        okl_u64 size = 0;
        if (bytes == nullptr || !digits(bytes, ~okl_u64{0}, size) || size == 0 || *rest != '/' || rest[1] == 0)
            return "is not `memory <bytes> <absolute path>' beneath the root";
        p.mounts[p.count++] = { mounted::memory, n, size, nullptr, rest, false };
        return nullptr;
    }
    if (char* rest = after(at, "as")) {
        const char* user = field(rest);
        okl_u64 uid = 0, gid = 0;
        if (user == nullptr || !digits(user, 0xfffffffeu, uid) || !digits(rest, 0xfffffffeu, gid)) return "is not `as <uid> <gid>'";
        p.uid = static_cast<okl_u32>(uid);
        p.gid = static_cast<okl_u32>(gid);
        return nullptr;
    }
    if (char* rest = after(at, "in")) {
        if (*rest != '/') return "is not `in <absolute path>'";
        p.in = rest;
        p.in_line = n;
        return nullptr;
    }
    if (char* rest = after(at, "with")) {
        const char* equals = rest;
        while (*equals && *equals != '=') ++equals;
        if (equals == rest || *equals == 0) return "is not `with <NAME=value>'";
        p.variables[p.variable_count++] = rest;
        return nullptr;
    }
    if (char* rest = after(at, "run")) {
        if (p.word_count == 0) {
            if (*rest == 0) return "names no program";
            p.run_line = n;
        }
        p.words[p.word_count++] = rest;
        return nullptr;
    }
    if (char* rest = after(at, "begins")) {
        const char* bytes = field(rest);
        const okl_uptr digits_there = bytes == nullptr ? 0 : okl::length(bytes);
        bool hex = digits_there != 0 && digits_there <= 32 && digits_there % 2 == 0 && *rest == '/';
        for (okl_uptr i = 0; hex && i < digits_there; ++i) hex = (bytes[i] >= '0' && bytes[i] <= '9') || (bytes[i] >= 'a' && bytes[i] <= 'f');
        if (!hex) return "is not `begins <hex> <absolute path>'";
        const okl_uptr room = okl::length(rest) + 128;
        char* const entry = static_cast<char*>(pages(room));
        text e(entry, room);
        e << "\1begins-" << bytes << "\1M\1\1";
        for (okl_uptr i = 0; i < digits_there; i += 2) {
            const char one[] = { '\\', 'x', bytes[i], bytes[i + 1], 0 };
            e << one;
        }
        e << "\1\1" << rest << "\1";
        p.formats[p.format_count++] = entry;
        return nullptr;
    }
    return "is none of place, disk, memory, as, in, with, begins and run";
}

plan read_plan() {
    char* const bytes = static_cast<char*>(pages(kFileBytes + 1));
    const okl_long got = okl::read_text(okl::at_fdcwd, kFile, bytes, static_cast<okl_long>(kFileBytes + 1));
    if (failed(got)) {
        line("cannot read ", kFile, " (error ", number(got), ")");
        power_off();
    }
    if (static_cast<okl_uptr>(got) == kFileBytes) {
        line(kFile, " is longer than ", static_cast<okl_u64>(kFileBytes - 1), " bytes");
        power_off();
    }
    okl_uptr lines = 1;
    for (okl_long i = 0; i < got; ++i) {
        if (bytes[i] == '\n') ++lines;
        if (bytes[i] == 0) {
            line(kFile, " holds a zero byte");
            power_off();
        }
    }
    plan p{};
    p.mounts = static_cast<mounted*>(pages(lines * sizeof(mounted)));
    // Fresh pages are zeros, so both vectors end where their words do.
    p.words = static_cast<char**>(pages((lines + 3) * sizeof(char*))) + 2;
    p.variables = static_cast<char**>(pages((lines + 1) * sizeof(char*)));
    p.formats = static_cast<char**>(pages((lines + 1) * sizeof(char*)));
    p.in = "/";
    char* at = bytes;
    for (okl_u64 n = 1; at < bytes + got; ++n) {
        char* end = at;
        while (*end && *end != '\n') ++end;
        *end = 0;
        if (const char* why = take(p, at, n)) {
            line("line ", n, " ", why);
            power_off();
        }
        at = end + 1;
    }
    if (p.word_count == 0) {
        line(kFile, " names no program");
        power_off();
    }
    return p;
}

bool is_root(const mounted& m) { return m.path[1] == 0; }

// `found' with the name of every entry of a directory of the kernel's.
template <class Found> void each_entry(const char* directory, Found found) {
    const okl_long fd = okl::openat(okl::at_fdcwd, as(directory), okl::o_rdonly | okl::o_directory | okl::o_cloexec);
    if (failed(fd)) return;
    alignas(8) char b[2048];
    for (okl_long n; (n = sys(okl::nr_getdents64, fd, as(b), sizeof b)) > 0;) {
        for (okl_long at = 0; at < n;) {
            const auto* d = reinterpret_cast<const okl::kdirent64*>(b + at);
            at += d->reclen;
            if (d->name[0] != '.') found(d->name);
        }
    }
    sys(okl::nr_close, fd);
}

// The content of `<directory>/<entry>/<file>', without its last line's end.
bool attribute(const char* directory, const char* entry, const char* file, char* out, okl_long cap) {
    char path[320];
    text t(path, sizeof path);
    t << directory << "/" << entry << "/" << file;
    const okl_long n = t.ok ? okl::read_text(okl::at_fdcwd, path, out, cap) : -okl::e_nametoolong;
    if (n <= 0) return false;
    if (out[n - 1] == '\n') out[n - 1] = 0;
    return true;
}

// The disk of that name, by what the kernel tells of each: a volume that repairs itself after an end in the middle, and
// that says what it no longer needs, so that the disk's file gives it back.
okl_long mount_disk(const mounted& m, const char* at, const plan& p) {
    char node[64];
    text t(node, sizeof node);
    t << "/dev/";
    const okl_uptr stem = t.n;
    each_entry("/sys/block", [&](const char* device) {
        char name[32];
        if (t.n == stem && attribute("/sys/block", device, "serial", name, sizeof name) && okl::equal(name, m.tag)) t << device;
    });
    if (t.n == stem) return -okl::e_nodev;
    okl_long r = mount_at(node, at, "ext4", kNoSetuser | kNoDevices, "discard");
    if (!failed(r)) r = sys(okl::nr_fchownat, okl::at_fdcwd, as(at), static_cast<okl_long>(p.uid), static_cast<okl_long>(p.gid), 0);
    if (failed(r) || !is_root(m)) return r;
    // Of a root that is the user's /etc is as well; who answers for names is shown in it, which would make it this program's.
    char etc[64];
    text t2(etc, sizeof etc);
    t2 << at << "/etc";
    r = sys(okl::nr_mkdirat, okl::at_fdcwd, as(etc), 0755);
    if (failed(r)) return r == -okl::e_exist ? 0 : r;
    return sys(okl::nr_fchownat, okl::at_fdcwd, as(etc), static_cast<okl_long>(p.uid), static_cast<okl_long>(p.gid), 0);
}

// The place or the disk at `/', where a line names one, is made the root with everything that is mounted by now in it.
void take_root(plan& p) {
    const mounted* root = nullptr;
    for (int i = 0; i < p.count; ++i)
        if (is_root(p.mounts[i])) root = &p.mounts[i];
    if (root == nullptr) return;
    static constexpr const char* moved[][2] = { { "/.okrun/okrun", "/run/.okrun/okrun" }, { "/.first", "/run/.first" }, { "/proc", "/.system/proc" },
                                                { "/sys", "/.system/sys" }, { "/dev", "/.system/dev" }, { "/tmp", "/.system/tmp" }, { "/run", "/.system/run" } };
    okl_long r = root->kind == mounted::disk ? mount_disk(*root, kSystem, p)
                                             : mount_at(root->tag, kSystem, "virtiofs", kNoSetuser | kNoDevices | (root->read_only ? kReadOnly : 0), nullptr);
    if (!failed(r)) r = okl::view::make_directories("/run/.okrun");
    if (!failed(r)) r = okl::openat(okl::at_fdcwd, as(kLoaderMoved), okl::o_creat | okl::o_wronly | okl::o_cloexec, 0755);
    if (!failed(r)) sys(okl::nr_close, r);
    for (const auto& m : moved) {
        if (failed(r)) break;
        if (&m != &moved[0]) r = okl::view::make_directories(m[1]);
        if (!failed(r)) r = okl::view::mount(m[0], m[1], nullptr, kMoved, nullptr);
    }
    if (!failed(r)) r = become_root(kSystem);
    if (failed(r)) {
        line("line ", root->line, ": cannot make the ", root->kind == mounted::disk ? "disk" : "tag", " `", root->tag, "' the root (error ", number(r), ")");
        power_off();
    }
    p.loader = kLoaderMoved;
}

okl_long mount_memory(const mounted& m, const plan& p) {
    char options[96];
    text o(options, sizeof options);
    o << "size=" << m.bytes << ",mode=755,uid=" << static_cast<okl_u64>(p.uid) << ",gid=" << static_cast<okl_u64>(p.gid);
    return mount_at("memory", m.path, "tmpfs", kNoSetuser | kNoDevices, options);
}

void mount_all(const plan& p) {
    for (int i = 0; i < p.count; ++i) {
        const mounted& m = p.mounts[i];
        if (is_root(m)) continue;
        const okl_long r = m.kind == mounted::disk   ? mount_disk(m, m.path, p)
                         : m.kind == mounted::memory ? mount_memory(m, p)
                         : mount_at(m.tag, m.path, "virtiofs", kNoSetuser | kNoDevices | (m.read_only ? kReadOnly : 0), nullptr);
        if (!failed(r)) continue;
        if (m.kind == mounted::memory) line("line ", m.line, ": cannot hold a directory in memory at ", m.path, " (error ", number(r), ")");
        else line("line ", m.line, ": cannot mount the ", m.kind == mounted::disk ? "disk" : "tag", " `", m.tag, "' at ", m.path, " (error ", number(r), ")");
        power_off();
    }
}

// Who answers for names, where the kernel was told: what it says of it, at the name programs look at. That may be a link
// to a file some service of the root's own computer would have made; it is made, empty, for the kernel's to lie over.
void name_the_resolver() {
    static constexpr char kTold[] = "/run/resolv.conf", kLooked[] = "/etc/resolv.conf";
    char told[256];
    const okl_long n = okl::read_text(okl::at_fdcwd, "/proc/net/pnp", told, sizeof told);
    bool any = false;
    for (okl_long i = 0; i + 10 < n; ++i) any = any || ((i == 0 || told[i - 1] == '\n') && after(told + i, "nameserver") != nullptr);
    if (!any) return;
    // A file of its own: the kernel's is a program's entry, which one in another process space would not find.
    okl_long r = okl::openat(okl::at_fdcwd, as(kTold), okl::o_creat | okl::o_wronly | okl::o_trunc | okl::o_cloexec, 0644);
    if (!failed(r)) {
        okl::write_all(static_cast<int>(r), told, static_cast<okl_uptr>(n));
        sys(okl::nr_close, r);
        r = okl::view::mount(kTold, kLooked, nullptr, kBound, nullptr);
    }
    if (r == -okl::e_noent) {
        char to[320];
        text t(to, sizeof to - 1);
        const okl_long led = sys(okl::nr_readlinkat, okl::at_fdcwd, as(kLooked), as(told), sizeof told - 1);
        if (failed(led)) t << kLooked;
        else {
            told[led] = 0;
            t << (told[0] == '/' ? "" : "/etc/") << told;
        }
        okl_uptr last = 0;
        for (okl_uptr i = 0; i < t.n; ++i) if (to[i] == '/') last = i;
        to[last] = 0;
        r = last == 0 ? 0 : okl::view::make_directories(to);
        to[last] = '/';
        if (!failed(r)) r = okl::openat(okl::at_fdcwd, as(to), okl::o_creat | okl::o_wronly | okl::o_cloexec, 0644);
        if (!failed(r)) {
            sys(okl::nr_close, r);
            r = okl::view::mount(kTold, kLooked, nullptr, kBound, nullptr);
        }
    }
    // Names are not found then, and everything else is.
    if (failed(r)) line("cannot say at ", kLooked, " who answers for names (error ", number(r), ")");
}

// --- its streams -----------------------------------------------------------------------------

// A descriptor above the three standard ones.
okl_long above(okl_long fd) {
    if (failed(fd) || fd > 2) return fd;
    const okl_long moved = sys(okl::nr_fcntl, fd, okl::f_dupfd_cloexec, 3);
    sys(okl::nr_close, fd);
    return moved;
}

// The terminal the console is, which /dev/console only stands for: a program cannot be controlled by that one.
okl_long open_console(okl_u32 uid, okl_u32 gid) {
    char active[128], path[160];
    const okl_long n = okl::read_text(okl::at_fdcwd, "/sys/class/tty/console/active", active, sizeof active);
    // The last named is the one /dev/console writes to.
    const char* last = active;
    for (okl_long i = 0; i < n; ++i) {
        if (active[i] == ' ') last = active + i + 1;
        if (active[i] == '\n') active[i] = 0;
    }
    text p(path, sizeof path);
    p << "/dev/" << (n > 0 ? last : "console");
    const okl_long fd = above(okl::openat(okl::at_fdcwd, as(path), okl::o_rdwr | kNoControl | okl::o_cloexec));
    if (!failed(fd)) sys(okl::nr_fchownat, okl::at_fdcwd, as(path), static_cast<okl_long>(uid), static_cast<okl_long>(gid), 0);
    return fd;
}

// The control port, once its other end is there; negative where the machine has none.
okl_long open_port(okl_u32 uid, okl_u32 gid) {
    // A console device with several ports (its feature 1) may have one of this name, which arrives by messages
    // some time after the driver is there.
    bool may = false;
    each_entry("/sys/bus/virtio/devices", [&](const char* device) {
        char id[16], features[80];
        if (attribute("/sys/bus/virtio/devices", device, "device", id, sizeof id) && okl::equal(id, "0x0003")
            && attribute("/sys/bus/virtio/devices", device, "features", features, sizeof features))
            may = may || features[1] == '1';
    });
    for (int waited = 0; may && waited < 1000; ++waited, sleep_ms()) {
        char node[96];
        text found(node, sizeof node);
        found << "/dev/";
        const okl_uptr stem = found.n;
        each_entry("/sys/class/virtio-ports", [&](const char* port) {
            char name[64];
            if (!attribute("/sys/class/virtio-ports", port, "name", name, sizeof name) || !okl::equal(name, kPort)) return;
            found.n = stem;
            found << port;
        });
        if (found.n == stem) continue;
        const okl_long fd = above(okl::openat(okl::at_fdcwd, as(node), okl::o_rdwr | kNoControl | okl::o_cloexec));
        if (failed(fd)) break;
        sys(okl::nr_fchownat, okl::at_fdcwd, as(node), static_cast<okl_long>(uid), static_cast<okl_long>(gid), 0);
        // The name programs look for it by, which is a device manager's to make.
        char link[64];
        text l(link, sizeof link);
        l << "/dev/virtio-ports";
        sys(okl::nr_mkdirat, okl::at_fdcwd, as(link), 0755);
        l << "/" << kPort;
        sys(okl::nr_symlinkat, as(node), okl::at_fdcwd, as(link));
        // A port whose other end is not there yet reads as ended.
        for (; waited < 1000; ++waited, sleep_ms()) {
            okl::kpollfd p{ static_cast<int>(fd), okl::poll_out, 0 };
            okl::ktimespec now{ 0, 0 };
            if (sys(okl::nr_ppoll, as(&p), 1, as(&now), 0, 8) >= 0 && (p.revents & kHungUp) == 0) break;
        }
        return fd;
    }
    return -okl::e_noent;
}

// The nodes of what the machine shows, takes and plays, which are their maker's: here the program's user is whom the machine
// is for.
void give_devices(okl_u32 uid, okl_u32 gid) {
    static constexpr const char* kPlace[] = { "/dev/dri", "/dev/input", "/dev/snd" };
    for (const char* place : kPlace)
        each_entry(place, [&](const char* node) {
            char path[80];
            text p(path, sizeof path);
            p << place << "/" << node;
            sys(okl::nr_fchownat, okl::at_fdcwd, as(path), static_cast<okl_long>(uid), static_cast<okl_long>(gid), 0);
        });
}

// --- the time --------------------------------------------------------------------------------

constexpr okl_long kLooks = 10;    // seconds from one comparison to the next

// The seconds since 1970 the machine's clock says; 0 where it has none.
okl_long clock_says() {
    char    b[24];
    okl_u64 s = 0;
    return attribute("/sys/class/rtc", "rtc0", "since_epoch", b, sizeof b) && digits(b, okl_u64{1} << 40, s) ? static_cast<okl_long>(s) : 0;
}

bool near(okl_long a, okl_long b) { return a - b <= 1 && b - a <= 1; }

void keep_time() {
    const okl_long says = clock_says();
    okl::ktimespec now{};
    if (says == 0 || failed(sys(okl::nr_clock_gettime, 0 /* CLOCK_REALTIME */, as(&now))) || near(static_cast<okl_long>(now.sec), says)) return;
    // Read again: a time is not set by one reading. It says whole seconds, of which half a one has gone as likely as not.
    const okl_long again = clock_says();
    if (!near(again, says)) return;
    now.sec = again;
    now.nsec = 500000000;
    sys(okl::nr_clock_settime, 0, as(&now));
}

// --- the program -----------------------------------------------------------------------------

// Whether a file is an ok image: by its name's ending, or the mark its identification carries (as the list of
// program formats knows one, view.cpp).
bool is_image(const char* in, const char* path) {
    const okl_uptr n = okl::length(path);
    if (n > 4 && (okl::equal(path + n - 4, ".oke") || okl::equal(path + n - 4, ".okb"))) return true;
    const okl_long base = okl::openat(okl::at_fdcwd, as(in), okl::o_path | okl::o_directory | okl::o_cloexec);
    const okl_long fd = okl::openat(failed(base) ? okl::at_fdcwd : base, as(path), okl::o_rdonly | okl::o_cloexec);
    char head[17] = {};
    const okl_long got = failed(fd) ? 0 : sys(okl::nr_read, fd, as(head), 16);
    if (!failed(fd)) sys(okl::nr_close, fd);
    if (!failed(base)) sys(okl::nr_close, base);
    return got == 16 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' && okl::equal(head + 9, "OPENKAL");
}

// What the started image could not do, and why.
struct refusal { okl_long step, error; };
enum : okl_long { to_become = 1, to_enter = 2, to_run = 3 };

// An image is started by any program here as another is: the kernel has this one run it. Without the list no program but this one
// can start an image.
void know_images(const plan& p) {
    okl_long r = okl::view::register_images(p.loader, p.formats, p.format_count);
    if (!failed(r)) r = okl::view::attach(r, okl::view::kFormats);
    if (failed(r)) line("images are started by their loader alone (error ", number(r), ")");
}

// The program, in its group, as its user, on the streams given: its number. A program that cannot be started
// is said and the machine powered off.
okl_long start(const plan& p, const okl_long (&stream)[3], okl_long terminal, const char* procs) {
    char** words = p.words;
    const char* program = words[0];
    if (is_image(p.in, program)) {
        // This program is the loader: `okrun -- <image> [words]'.
        words -= 2;
        words[0] = const_cast<char*>(p.loader);
        words[1] = const_cast<char*>("--");
        program = p.loader;
    }
    int report[2] = { -1, -1 };
    if (const okl_long r = sys(okl::nr_pipe2, as(report), okl::o_cloexec); failed(r)) {
        line("cannot start a program (error ", number(r), ")");
        power_off();
    }
    const okl_long child = sys(okl::nr_clone, 17 /* SIGCHLD */, 0, 0, 0, 0);
    if (child == 0) {
        okl::write_text(okl::at_fdcwd, procs, "0");
        sys(okl::nr_setsid);
        if (!failed(terminal)) sys(okl::nr_ioctl, terminal, kTakeTerminal, 0);
        for (int i = 0; i < 3; ++i) sys(okl::nr_dup3, stream[i], i, 0);
        // As a service manager leaves them: many may be asked for.
        const okl_u64 files[2] = { 1024, 524288 };
        sys(okl::nr_prlimit64, 0, okl::rlimit_nofile, as(files), 0);
        refusal why{ to_become, sys(okl::nr_setgroups, 0, 0) };
        if (!failed(why.error)) why.error = sys(okl::nr_setgid, static_cast<okl_long>(p.gid));
        if (!failed(why.error)) why.error = sys(okl::nr_setuid, static_cast<okl_long>(p.uid));
        if (!failed(why.error)) why = { to_enter, sys(okl::nr_chdir, as(p.in)) };
        if (!failed(why.error)) why = { to_run, sys(okl::nr_execve, as(program), as(words), as(p.variables)) };
        okl::write_all(report[1], &why, sizeof why);
        sys(okl::nr_exit_group, 127);
        for (;;) { }
    }
    sys(okl::nr_close, report[1]);
    if (failed(child)) {
        line("cannot start a program (error ", number(child), ")");
        power_off();
    }
    refusal why{};
    okl_long n;
    do n = sys(okl::nr_read, report[0], as(&why), sizeof why);
    while (okl::interrupted(n));
    sys(okl::nr_close, report[0]);
    if (n != static_cast<okl_long>(sizeof why)) return child;    // the image was replaced
    if (why.step == to_enter)
        line("line ", p.in_line, ": cannot start in ", p.in, " (error ", number(why.error), ")");
    else if (why.step == to_run)
        line("line ", p.run_line, ": cannot run ", p.words[0], " (error ", number(why.error), ")");
    else
        line("cannot become user ", static_cast<okl_u64>(p.uid), " (error ", number(why.error), ")");
    power_off();
}

// Everything left to process 1 is collected until the program has ended, and the time is kept; the program's status.
int await(okl_long program) {
    // Held back, the signal that one has ended waits for whoever asks, also when it came before.
    const okl::ksigset ended = okl::ksigset{1} << (17 /* SIGCHLD */ - 1);
    sys(okl::nr_rt_sigprocmask, 0 /* SIG_BLOCK */, as(&ended), 0, sizeof ended);
    const okl::ktimespec looks{ clock_says() ? kLooks : 3600, 0 };
    for (;;) {
        int status = 0;
        const okl_long got = sys(okl::nr_wait4, -1, as(&status), 0x40000001 /* __WALL | WNOHANG */, 0);
        if (got == program || (failed(got) && !okl::interrupted(got))) return status;
        if (got == 0 && failed(sys(okl::nr_rt_sigtimedwait, as(&ended), 0, as(&looks), sizeof ended))) keep_time();
    }
}

}  // namespace

namespace okl::first {

bool asked(const char* name) {
    if (name == nullptr) return false;
    const char* last = name;
    for (const char* s = name; *s; ++s) if (*s == '/') last = s + 1;
    return equal(last, "init") && sys(nr_getpid) == 1
        && sys(nr_faccessat, at_fdcwd, as("/proc/self"), 0 /* F_OK */) == -e_noent;
}

[[noreturn]] void run(const char* self) {
    make_root(self);
    make_system();
    if (const okl_long r = mount_at("first", "/.first", "virtiofs", kReadOnly | kNoSetuser | kNoDevices, nullptr); failed(r)) {
        line("cannot mount the tree of the tag `first' (error ", number(r), ")");
        power_off();
    }
    plan p = read_plan();
    // What programs leave for each other at /run is that user's: no other is in the machine.
    sys(okl::nr_fchownat, okl::at_fdcwd, as("/run"), static_cast<okl_long>(p.uid), static_cast<okl_long>(p.gid), 0);
    take_root(p);
    mount_all(p);
    name_the_resolver();
    know_images(p);
    char own[64], procs[96];
    text o(own, sizeof own);
    o << kGroup << "/" << unit::kProgramGroup;
    text c(procs, sizeof procs);
    c << own << "/cgroup.procs";
    make_group(p.uid, p.gid, own);
    const okl_long console = open_console(p.uid, p.gid);
    const okl_long port = open_port(p.uid, p.gid);
    give_devices(p.uid, p.gid);
    const okl_long plain = failed(console) ? 2 : console;
    const okl_long stream[3] = { failed(port) ? plain : port, failed(port) ? plain : port, plain };
    keep_time();
    const okl_long program = start(p, stream, console, procs);
    const int status = await(program);
    if ((status & 0x7f) == 0) line("exit ", static_cast<okl_u64>((status >> 8) & 0xff));
    else line("signal ", static_cast<okl_u64>(status & 0x7f));
    // What is left ends before what it wrote is written out.
    sys(nr_kill, -1, 9);
    for (okl_long r = 0; !failed(r) || interrupted(r);) r = sys(nr_wait4, -1, 0, 0x40000000, 0);
    power_off();
}

}  // namespace okl::first

#endif  // OKL_STANDALONE
