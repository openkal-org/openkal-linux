// A UNIT THAT KEEPS ITS PROGRAMS IS A CONTROL GROUP (openkal 0.27.4, clause 7.26).
//
// A process group is left by `setsid', which every background service performs. A
// control group is left by no ordinary operation: what a member starts is in it.
//
// WHOSE HIERARCHY IT IS. A control group is made only where a part of the
// hierarchy was given to the program that makes it, and on a system with a
// service manager that is the manager's to say. So the manager is asked: the
// started image, before it is replaced, asks the user's own manager for a scope
// that holds it and is handed over to it (`Delegate'), over the manager's socket
// in the user's run-time directory --- no administrator, no bus, and about five
// milliseconds, which is why a unit is kept only where a start asks. Where there
// is no manager but this program's own group was handed over to it, as in a
// container, the unit is a directory beneath that one.
//
// THE UNIT IS A GROUP BENEATH THE SCOPE. The scope's own files are the manager's
// to write and what is beneath them ours, so the ceiling a limit places goes
// into a group of ours. The manager removes both when the last program ends.
//
// WHAT HOLDS IT is a descriptor of its directory, which ends, pauses, lists and
// measures it by the names in it and is what a message carries. A program sent
// one reaches the groups above it as well, as far as its user may: it is to be
// sent to programs trusted with the user's, which is what clause 7.22 says of a
// unit in any case.
#include "unit.h"
#include "bus.h"
#include "unit_reference.h"

namespace okl { long g_unit_serial = 0; }

namespace {

using okl::sys;
using okl::text;

constexpr okl_long kReadDirectory = okl::o_rdonly | okl::o_directory | okl::o_cloexec;
constexpr okl_u64  kBound = 10000000000ull;   // ten seconds, for what the kernel or the manager does at once

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

void sleep_ms(okl_i64 ms) {
    okl::ktimespec ts{ ms / 1000, ms % 1000 * 1000000 };
    okl::nanosleep(&ts, nullptr);
}

// --- where the groups are ------------------------------------------------------------

// The unified hierarchy, or its part beside the older ones; null where there is
// none, or it is shown read-only.
const char* hierarchy() {
    static int known = 0;   // 1 the first, 2 the second, -1 none
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    static constexpr const char* at[2] = { "/sys/fs/cgroup", "/sys/fs/cgroup/unified" };
    if (k == 0) {
        k = -1;
        for (int i = 0; i < 2 && k < 0; ++i) {
            const okl_long fd = okl::openat(okl::at_fdcwd, as(at[i]), okl::o_path | okl::o_directory | okl::o_cloexec);
            if (okl::failed(fd)) continue;
            okl::kstatfs sf{};
            if (!okl::failed(okl::fstatfs(fd, &sf)) && static_cast<okl_ulong>(sf.f_type) == okl::fs_cgroup2
                && (sf.f_flags & 1 /* ST_RDONLY */) == 0)
                k = i + 1;
            sys(okl::nr_close, fd);
        }
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return k > 0 ? at[k - 1] : nullptr;
}

// The group of a program (`self', or its number), as its path beneath the
// hierarchy; false where it is not shown.
bool group_of(const char* program, char* out, okl_uptr cap) {
    char name[40], b[1024];
    text n(name, sizeof name);
    n << "/proc/" << program << "/cgroup";
    const okl_long got = okl::read_text(okl::at_fdcwd, name, b, sizeof b);
    for (okl_long i = 0; i + 3 < got; ++i) {
        if ((i != 0 && b[i - 1] != '\n') || b[i] != '0' || b[i + 1] != ':' || b[i + 2] != ':') continue;
        okl_long e = i + 3;
        while (e < got && b[e] != '\n') ++e;
        const okl_uptr len = static_cast<okl_uptr>(e - i - 3);
        if (len == 0 || len >= cap || b[i + 3] != '/') return false;
        okl::copy(out, b + i + 3, len);
        out[len == 1 ? 0 : len] = 0;   // the hierarchy's own directory is the empty path
        return true;
    }
    return false;
}

bool ends_with(const char* s, const char* tail) {
    const okl_uptr n = okl::length(s), t = okl::length(tail);
    return t <= n && okl::equal(s + (n - t), tail);
}

// Where the units of a program in `group' are made: beneath it, and above it for a machine's first program
// (unit.h).
void above_program(char* group) {
    const okl_uptr n = okl::length(group), t = okl::length(okl::unit::kProgramGroup);
    if (n > t && group[n - t - 1] == '/' && okl::equal(group + (n - t), okl::unit::kProgramGroup)) group[n - t - 1] = 0;
}

// --- how one is made --------------------------------------------------------------------

enum route : int { unknown = 0, by_manager = 1, beneath_ours = 2, none = 3 };

// The user's service manager's own socket; the system's for its administrator.
bool manager_address(okl::bus::address& a) {
    char path[108];
    text p(path, sizeof path);
    if (sys(okl::nr_geteuid) == 0) {
        p << "/run/systemd/private";
    } else {
        char dir[96];
        const kal_intptr n = kal_env_var("XDG_RUNTIME_DIR", 15, dir, sizeof dir);
        if (n > 0 && static_cast<okl_uptr>(n) < sizeof dir) p.bytes(dir, static_cast<okl_uptr>(n));
        else p << "/run/user/" << static_cast<okl_u64>(sys(okl::nr_geteuid));
        p << "/systemd/private";
    }
    if (!p.ok) return false;
    okl::fill(a.sun, 0, sizeof a.sun);
    a.sun[0] = 1;   // AF_UNIX
    okl::copy(a.sun + 2, path, p.n + 1);
    a.len = static_cast<okl_long>(2 + p.n + 1);
    return true;
}
okl_long manager_connection() {
    okl::bus::address a{};
    if (!manager_address(a)) return -okl::e_noent;
    const okl_long fd = sys(okl::nr_socket, 1 /* AF_UNIX */, okl::sock_stream | okl::sock_cloexec, 0);
    if (okl::failed(fd)) return fd;
    if (const okl_long r = sys(okl::nr_connect, fd, as(a.sun), a.len); okl::failed(r)) { sys(okl::nr_close, fd); return r; }
    return fd;
}

// Whether this program's own group was handed over to it: marked by the manager,
// or beneath no manager, or the whole of the hierarchy it is shown.
bool ours(const char* group) {
    char path[640];
    text p(path, sizeof path);
    p << hierarchy() << group;
    if (!p.ok || okl::failed(sys(okl::nr_faccessat, okl::at_fdcwd, as(path), 2 /* W_OK */))) return false;
    const okl_uptr procs = p.n;
    p << "/cgroup.procs";
    if (!p.ok || okl::failed(sys(okl::nr_faccessat, okl::at_fdcwd, as(path), 2))) return false;
    path[procs] = 0;
    if (group[0] == 0) return true;
    if (okl::failed(sys(okl::nr_faccessat, okl::at_fdcwd, as("/run/systemd/system"), 0))) return true;
    char mark[4];
    return sys(okl::nr_getxattr, as(path), as("user.delegate"), as(mark), sizeof mark) == 1 && mark[0] == '1';
}

route chosen() {
    static int known = unknown;
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k == unknown) {
        k = none;
        char group[512];
        if (hierarchy() != nullptr && group_of("self", group, sizeof group)) {
            // The socket is looked for and not connected to: a program that only asks what
            // this implementation can do is not to wake the manager.
            okl::bus::address a{};
            if (manager_address(a) && !okl::failed(sys(okl::nr_faccessat, okl::at_fdcwd, as(a.sun + 2), 2 /* W_OK */))) k = by_manager;
            else if (ours(group)) k = beneath_ours;
        }
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return static_cast<route>(k);
}

// Calls the manager with a body `body' writes, and answers whether it accepted.
template <class Body> okl_long tell_manager(const char* member, const char* signature, Body&& body) {
    const okl_long fd = manager_connection();
    if (okl::failed(fd)) return fd;
    okl::bus::wire w;
    okl_long answer = -okl::e_nomem;
    if (w.map()) {
        answer = -okl::e_opnotsupp;
        if (okl::bus::authenticate(static_cast<int>(fd), w, okl::bus::now() + okl::bus::kBoundNs) == kal_ok) {
            okl::bus::writer m{ w.out, okl::bus::kOut };
            const okl::bus::call c{ "org.freedesktop.systemd1", "/org/freedesktop/systemd1", 25,
                                    "org.freedesktop.systemd1.Manager", member, signature };
            const okl_uptr at = okl::bus::begin_call(m, 1, c, 0);
            body(m);
            okl::bus::end_call(m, at);
            okl::bus::reply r;
            if (okl::bus::exchange(static_cast<int>(fd), w, m, 1, r) == kal_ok && !r.error) answer = 0;
        }
    }
    sys(okl::nr_close, fd);
    return answer;
}

// Waits until this image is in a group whose path ends with `tail'.
okl_long arrive(const char* tail, char* group, okl_uptr cap) {
    const okl_u64 until = okl::bus::now() + kBound;
    while (!group_of("self", group, cap) || !ends_with(group, tail)) {
        if (okl::bus::now() > until) return -okl::e_opnotsupp;
        sleep_ms(1);
    }
    return 0;
}

// A program is known to the manager by the socket it asks on: zero names the
// caller (systemd 237), in whatever process space this one is.
okl_long ask_for_scope(const char* name) {
    return tell_manager("StartTransientUnit", "ssa(sv)a(sa(sv))", [&](okl::bus::writer& m) {
        m.str(name);
        m.str("fail");
        const auto properties = m.open_array(8);
        const auto property = [&](const char* key, const char* type) { m.pad(8); m.str(key); m.sig(type); };
        property("Description", "s");
        m.str("A unit of programs that keeps them (openkal)");
        property("PIDs", "au");
        const auto programs = m.open_array(4);
        m.u32(0);
        m.close_array(programs);
        property("Delegate", "b");
        m.u32(1);
        property("CollectMode", "s");
        m.str("inactive-or-failed");
        m.close_array(properties);
        m.close_array(m.open_array(8));
    });
}

okl_long make_beneath(const char* parent, const char* leaf, okl::unit::forming& f) {
    text p(f.path, sizeof f.path);
    p << parent << "/" << leaf;
    if (!p.ok) return -okl::e_opnotsupp;
    if (const okl_long r = sys(okl::nr_mkdirat, okl::at_fdcwd, as(f.path), 0755); okl::failed(r)) return r;
    const okl_long fd = okl::openat(okl::at_fdcwd, as(f.path), kReadDirectory);
    if (okl::failed(fd)) return fd;
    okl::kstat st{};
    okl::fstat(fd, &st);
    f.inode = st.ino;
    const okl_long r = okl::write_text(fd, "cgroup.procs", "0");
    sys(okl::nr_close, fd);
    return r;
}

// Directories of units whose maker has ended, and whose programs have: no manager
// removes them. One that is not empty is not removed by the attempt.
void sweep(const char* parent) {
    const okl_long dir = okl::openat(okl::at_fdcwd, as(parent), kReadDirectory);
    if (okl::failed(dir)) return;
    alignas(8) char buf[2048];
    for (okl_long n; (n = sys(okl::nr_getdents64, dir, as(buf), sizeof buf)) > 0;) {
        for (okl_long at = 0; at < n;) {
            const auto* d = reinterpret_cast<const okl::kdirent64*>(buf + at);
            at += d->reclen;
            const char* s = d->name;
            const char* p = "openkal-";
            while (*p && *s == *p) { ++s; ++p; }
            if (*p) continue;
            okl_long maker = 0;
            while (*s >= '0' && *s <= '9') maker = maker * 10 + (*s++ - '0');
            if (maker > 0 && *s == '-' && sys(okl::nr_kill, maker, 0) == -okl::e_srch)
                sys(okl::nr_unlinkat, dir, as(d->name), okl::at_removedir);
        }
    }
    sys(okl::nr_close, dir);
}

// --- the units this program holds ----------------------------------------------------------
//
// THE WORD OF A KEPT UNIT IS A ROW AND ITS GENERATION, marked by the highest bit; a
// process group's is its number, which is far below. The two highest bits mark a
// unit opened by its reference, which is held by nothing (clause 7.18).
//
// As many as a program holds: one that manages runs holds each until it has ended. A row that was never used is memory
// nobody touched, and none beyond `g_top' is looked at.
constexpr int         kRowBits = 12, kRows = 1 << kRowBits;
constexpr unsigned    kWordBits = sizeof(kal_uintptr) * 8;
constexpr kal_uintptr kKept = kal_uintptr{1} << (kWordBits - 1);
constexpr kal_uintptr kSeen = kal_uintptr{1} << (kWordBits - 2);
constexpr kal_uintptr kGenerations = (kSeen >> kRowBits) - 1;

struct row {
    kal_uintptr generation;
    bool        used;
    int         directory;   // -1: the group was gone when the start returned
    int         events;      // `memory.events', once a ceiling was placed
    int         above;       // and the one of the group the manager's scope is in
    okl_i64     before;      // what that one counted when the unit's own counted nothing
    bool        reached;     // the kernel ended the unit at its ceiling
    bool        ended_here;  // this program ended it
    okl_long    leader;
};
row g_rows[kRows];
int g_top = 0;                 // one more than the highest that was ever used
volatile int g_lock = 0;
struct locked {
    locked()  { while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) sys(okl::nr_sched_yield); }
    ~locked() { __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }
};

row* row_of(kal_uintptr word) {
    if ((word & (kKept | kSeen)) != kKept) return nullptr;
    row& r = g_rows[word & (kRows - 1)];
    return r.used && r.generation == ((word >> kRowBits) & kGenerations) ? &r : nullptr;
}
kal_uintptr word_of(int i) { return kKept | (g_rows[i].generation << kRowBits) | static_cast<kal_uintptr>(i); }
kal_uintptr add(int directory, okl_long leader) {
    locked hold;
    for (int i = 0; i < kRows; ++i) {
        row& r = g_rows[i];
        if (r.used) continue;
        r = row{ (r.generation + 1) & kGenerations, true, directory, -1, -1, 0, false, false, leader };
        if (i >= g_top) g_top = i + 1;
        return word_of(i);
    }
    return 0;
}

// The path of a group held, which the kernel marks once the group is gone.
bool path_of(int directory, char* out, okl_uptr cap) {
    char link[40];
    text l(link, sizeof link);
    l << "/proc/self/fd/" << static_cast<okl_u64>(directory);
    const okl_long n = sys(okl::nr_readlinkat, okl::at_fdcwd, as(link), as(out), static_cast<okl_long>(cap - 1));
    if (okl::failed(n)) return false;
    out[n] = 0;
    return true;
}

// The value after `key' in a file of `key value' lines; false where it has none.
bool value_of(okl_long dir, const char* file, const char* key, okl_u64& out) {
    char b[4096];
    const okl_long n = okl::read_text(dir, file, b, sizeof b);
    const okl_uptr k = okl::length(key);
    for (okl_long i = 0; i < n;) {
        okl_uptr m = 0;
        while (m < k && b[i + static_cast<okl_long>(m)] == key[m]) ++m;
        if (m == k && (k == 0 || b[i + static_cast<okl_long>(k)] == ' ')) {
            const char* v = b + i + k + (k != 0 ? 1 : 0);
            if (*v < '0' || *v > '9') return false;
            for (out = 0; *v >= '0' && *v <= '9'; ++v) out = out * 10 + static_cast<okl_u64>(*v - '0');
            return true;
        }
        while (i < n && b[i] != '\n') ++i;
        ++i;
    }
    return false;
}

// How many programs the kernel has ended for memory in a group and beneath it, as its `memory.events'
// counts them; -1 where the group is gone.
okl_i64 ended_for_memory(int events) {
    char b[256];
    const okl_long n = events < 0 ? -1 : okl::pread(events, b, sizeof b, 0);
    if (n <= 0) return -1;
    static constexpr char key[] = "oom_kill ";
    okl_i64 count = 0;
    for (okl_long i = 0; i + 9 < n; ++i) {
        okl_long k = 0;
        while (k < 9 && b[i + k] == key[k]) ++k;
        for (okl_long at = i + 9; k == 9 && at < n && b[at] >= '0' && b[at] <= '9'; ++at) count = count * 10 + (b[at] - '0');
    }
    return count;
}

void drop(int& fd) {
    if (fd >= 0) sys(okl::nr_close, fd);
    fd = -1;
}

bool is_reaper(okl_u64 pid) {
    char name[40], b[24];
    text n(name, sizeof name);
    n << "/proc/" << pid << "/comm";
    const okl_long got = okl::read_text(okl::at_fdcwd, name, b, sizeof b);
    if (got <= 0) return false;
    b[got - 1] = 0;
    return okl::equal(b, okl::unit::kReaper);
}

// The programs of a group and of every group beneath it: a member may divide the
// part it was handed.
void collect(okl_long dir, kal_u64* ids, kal_uintptr capacity, kal_uintptr& count, int depth) {
    const okl_long fd = okl::openat(dir, as("cgroup.procs"), okl::o_rdonly | okl::o_cloexec);
    if (!okl::failed(fd)) {
        char b[4096];
        okl_u64 pid = 0;
        for (;;) {
            const okl_long n = sys(okl::nr_read, fd, as(b), sizeof b);
            if (okl::interrupted(n)) continue;
            if (n <= 0) break;
            for (okl_long i = 0; i < n; ++i) {
                if (b[i] >= '0' && b[i] <= '9') { pid = pid * 10 + static_cast<okl_u64>(b[i] - '0'); continue; }
                // Zero is a program outside this one's process space.
                if (pid != 0 && !is_reaper(pid)) { if (count < capacity) ids[count] = pid; ++count; }
                pid = 0;
            }
        }
        sys(okl::nr_close, fd);
    }
    if (depth == 0) return;
    const okl_long list = okl::openat(dir, as("."), kReadDirectory);
    if (okl::failed(list)) return;
    alignas(8) char buf[2048];
    for (okl_long n; (n = sys(okl::nr_getdents64, list, as(buf), sizeof buf)) > 0;) {
        for (okl_long at = 0; at < n;) {
            const auto* d = reinterpret_cast<const okl::kdirent64*>(buf + at);
            at += d->reclen;
            if (d->type != okl::dt_dir || d->name[0] == '.') continue;
            const okl_long child = okl::openat(list, as(d->name), kReadDirectory);
            if (okl::failed(child)) continue;
            collect(child, ids, capacity, count, depth - 1);
            sys(okl::nr_close, child);
        }
    }
    sys(okl::nr_close, list);
}

}  // namespace

namespace okl::unit {

bool can_keep() { return chosen() != none; }

void prepare(forming& f) {
    f.path[0] = 0;
    f.inode = 0;
    text n(f.name, sizeof f.name);
    n << "openkal-" << static_cast<okl_u64>(sys(nr_getpid)) << "-"
      << static_cast<okl_u64>(__atomic_add_fetch(&g_unit_serial, 1, __ATOMIC_RELAXED));
    if (chosen() == by_manager) n << ".scope";
}

okl_long enter_new(forming& f) {
    char parent[640], group[512];
    text p(parent, sizeof parent);
    if (chosen() == beneath_ours) {
        if (!group_of("self", group, sizeof group)) return -e_opnotsupp;
        above_program(group);
        p << hierarchy() << group;
        if (!p.ok) return -e_opnotsupp;
        sweep(parent);
        return make_beneath(parent, f.name, f);
    }
    if (const okl_long r = ask_for_scope(f.name)) return r;
    if (const okl_long r = arrive(f.name, group, sizeof group)) return r;
    p << hierarchy() << group;
    if (!p.ok) return -e_opnotsupp;
    if (const okl_long r = make_beneath(parent, "run", f)) return r;
    // Memory is what a limit is placed on; the count of programs comes with it.
    const okl_long dir = openat(at_fdcwd, as(parent), kReadDirectory);
    if (!failed(dir)) {
        write_text(dir, "cgroup.subtree_control", "+memory");
        write_text(dir, "cgroup.subtree_control", "+pids");
        sys(nr_close, dir);
    }
    return 0;
}

okl_long enter(int directory) {
    if (directory < 0) return -e_noent;
    const okl_long r = write_text(directory, "cgroup.procs", "0");
    if (r != -e_perm && r != -e_acces) return r;
    // From a part of the hierarchy that is not the user's (a login over a network),
    // only the manager moves a program into one that is.
    char path[640];
    if (!path_of(directory, path, sizeof path)) return r;
    char* unit = nullptr;
    char* rest = nullptr;
    for (char* s = path; *s; ++s) {
        if (*s != '/') continue;
        char* e = s + 1;
        while (*e && *e != '/') ++e;
        const char ended = *e;
        *e = 0;
        const bool scope = ends_with(s + 1, ".scope");
        *e = ended;
        if (scope) { unit = s + 1; rest = e; }
    }
    if (unit == nullptr) return r;
    char sub[128];
    text b(sub, sizeof sub);
    b << (*rest ? rest : "/");
    char name[96];
    text n(name, sizeof name);
    n.bytes(unit, static_cast<okl_uptr>(rest - unit));
    if (!b.ok || !n.ok) return r;
    if (const okl_long told = tell_manager("AttachProcessesToUnit", "ssau", [&](bus::writer& m) {
            m.str(name);
            m.str(sub);
            const auto programs = m.open_array(4);
            m.u32(0);
            m.close_array(programs);
        }))
        return told == -e_opnotsupp ? r : told;
    return 0;   // moved before the manager answered
}

kal_uintptr keep(const forming& f, okl_long leader) {
    okl_long fd = openat(at_fdcwd, as(f.path), kReadDirectory);
    kstat st{};
    // Its programs may have ended already, and its group with them.
    if (!failed(fd) && (failed(fstat(fd, &st)) || st.ino != f.inode)) { sys(nr_close, fd); fd = -1; }
    const kal_uintptr word = add(failed(fd) ? -1 : static_cast<int>(fd), leader);
    if (word == 0 && !failed(fd)) sys(nr_close, fd);
    return word;
}

bool names(kal_uintptr word) { return (word & kKept) != 0; }

int directory(kal_uintptr word) {
    locked hold;
    const row* r = row_of(word);
    return r != nullptr ? r->directory : -1;
}

okl_long leader(kal_uintptr word) {
    locked hold;
    const row* r = row_of(word);
    return r != nullptr ? r->leader : 0;
}

bool paused(kal_uintptr word) {
    okl_u64 v = 0;
    return value_of(directory(word), "cgroup.freeze", "", v) && v != 0;
}

bool holds_caller(kal_uintptr word) {
    char unit[640], mine[640], group[512];
    text m(mine, sizeof mine);
    const int dir = directory(word);
    if (dir < 0 || !path_of(dir, unit, sizeof unit) || !group_of("self", group, sizeof group)) return false;
    m << hierarchy() << group;
    const okl_uptr n = length(unit);
    for (okl_uptr i = 0; i < n; ++i) if (mine[i] != unit[i]) return false;
    return mine[n] == 0 || mine[n] == '/';
}

int members(kal_uintptr word, kal_u64* ids, kal_uintptr capacity, kal_uintptr* count) {
    *count = 0;
    const int dir = directory(word);
    if (dir >= 0) collect(dir, ids, capacity, *count, 16);
    return kal_ok;
}

int pause(kal_uintptr word, bool on) {
    const int dir = directory(word);
    if (dir < 0) return kal_ok;   // no program of it is left to run
    if (const okl_long r = write_text(dir, "cgroup.freeze", on ? "1" : "0")) return r == -e_noent || r == -e_nodev ? kal_ok : translate(r);
    if (!on) return kal_ok;
    // The kernel stops each member as it leaves the kernel, and says when all have.
    const okl_u64 until = bus::now() + kBound;
    for (int i = 0;; ++i) {
        okl_u64 frozen = 0, populated = 0;
        if (!value_of(dir, "cgroup.events", "frozen", frozen) || frozen != 0) return kal_ok;
        if (value_of(dir, "cgroup.events", "populated", populated) && populated == 0) return kal_ok;
        // A program held in the kernel, on a device that does not answer: it is
        // stopped the moment it is let go, and the caller may ask again.
        if (bus::now() > until) return kal_err_again;
        if (i < 50) sys(nr_sched_yield); else sleep_ms(1);
    }
}

int terminate(kal_uintptr word) {
    const int dir = directory(word);
    if (dir < 0) return kal_ok;
    {
        locked hold;
        if (row* r = row_of(word)) r->ended_here = true;
    }
    const okl_long r = write_text(dir, "cgroup.kill", "1");   // Linux 5.14
    if (r != -e_noent) return r == 0 || r == -e_nodev ? kal_ok : translate(r);
    // One by one before that, stopped first so that none starts another.
    write_text(dir, "cgroup.freeze", "1");
    for (int round = 0; round < 1000; ++round) {
        kal_u64 ids[256];
        kal_uintptr count = 0;
        collect(dir, ids, 256, count, 16);
        if (count == 0) break;
        for (kal_uintptr i = 0; i < count && i < 256; ++i) sys(nr_kill, static_cast<okl_long>(ids[i]), 9);
        sleep_ms(1);
    }
    write_text(dir, "cgroup.freeze", "0");
    return kal_ok;
}

bool usage(kal_uintptr word, kal_u32& programs, okl_u64& memory, okl_u64& processor) {
    kal_uintptr count = 0;
    kal_u64 ids[256];
    const int dir = directory(word);
    if (dir < 0) return false;
    collect(dir, ids, 256, count, 16);
    programs = static_cast<kal_u32>(count);
    okl_u64 microseconds = 0;
    if (value_of(dir, "cpu.stat", "usage_usec", microseconds)) processor = microseconds * 1000;
    // WHAT THE PROGRAMS HOLD, not what the kernel keeps for them of files they read:
    // that is given back before a ceiling is reached, and would count a build's
    // sources against it. What was moved to the disk to make room they hold still.
    okl_u64 current = 0, file = 0, shared = 0, moved = 0;
    memory = 0;
    if (value_of(dir, "memory.current", "", current)) {
        value_of(dir, "memory.stat", "file", file);
        value_of(dir, "memory.stat", "shmem", shared);
        value_of(dir, "memory.swap.current", "", moved);
        const okl_u64 given_back = file > shared ? file - shared : 0;
        memory = (current > given_back ? current - given_back : 0) + moved;
        return true;
    }
    // No account is kept of this group: what each program holds, summed.
    for (kal_uintptr i = 0; i < count && i < 256; ++i) {
        char name[40], b[128];
        text n(name, sizeof name);
        n << "/proc/" << ids[i] << "/statm";
        if (read_text(at_fdcwd, name, b, sizeof b) <= 0) continue;
        const char* s = b;
        while (*s && *s != ' ') ++s;
        okl_u64 pages = 0;
        for (++s; *s >= '0' && *s <= '9'; ++s) pages = pages * 10 + static_cast<okl_u64>(*s - '0');
        memory += pages * 4096;
    }
    return true;
}

// A UNIT WITH A CEILING USES NO SWAP. With it the kernel keeps the unit's resident part at the
// ceiling and moves the rest to the disk, so a unit of any size goes on, slowly, and
// nothing says that it exceeded what it was given.
void ceiling(kal_uintptr word, okl_u64 bytes) {
    const int dir = directory(word);
    if (dir < 0) return;
    char value[24];
    text v(value, sizeof value);
    if (bytes == 0) v << "max"; else v << bytes;
    write_text(dir, "memory.oom.group", "1");   // the unit ends whole (process.h)
    write_text(dir, "memory.swap.max", bytes == 0 ? "max" : "0");
    if (failed(write_text(dir, "memory.max", value)) || bytes == 0) return;
    const okl_long own = openat(dir, as("memory.events"), o_rdonly | o_cloexec);
    if (failed(own)) return;
    // The unit is a group beneath the manager's scope, which goes with it; what the scope is in stays.
    const okl_long above = chosen() == by_manager ? openat(dir, as("../../memory.events"), o_rdonly | o_cloexec) : -1;
    locked hold;
    row* r = row_of(word);
    if (r == nullptr || r->events >= 0) {
        sys(nr_close, own);
        if (!failed(above)) sys(nr_close, above);
        return;
    }
    r->events = static_cast<int>(own);
    r->above = failed(above) ? -1 : static_cast<int>(above);
    r->before = ended_for_memory(r->above);
}

// THE GROUP'S FILES GO WITH ITS LAST PROGRAM, and the manager may have removed them before the kernel's
// word that they changed was read (it says so at most every ten milliseconds). The group above counts what
// was ended beneath it, and stays: where the unit's own count is gone, one that has risen since the two were
// last read is the unit's. They are read at least twice a second (process.cpp), the one above first, so that
// what it had counted by then, and the unit's own had not, is another's. Decided once.
bool exceeded(kal_uintptr word) {
    locked hold;
    row* r = row_of(word);
    if (r == nullptr || r->events < 0 || r->reached) return r != nullptr && r->reached;
    const okl_i64 above = ended_for_memory(r->above), own = ended_for_memory(r->events);
    if (own >= 0) {
        r->reached = own > 0;
        r->before = above;
        return r->reached;
    }
    r->reached = !r->ended_here && above > r->before;
    drop(r->events);
    drop(r->above);
    return r->reached;
}

void wait_for_ceiling(okl_u64 ns) {
    // Those beyond this many are looked at again when the time is over, as each one is.
    constexpr int kAtOnce = 256;
    kpollfd at[kAtOnce];
    int n = 0;
    {
        locked hold;
        for (int i = 0; i < g_top && n < kAtOnce; ++i)
            if (const row& r = g_rows[i]; r.used && r.events >= 0 && !r.reached) at[n++] = kpollfd{ r.events, 2 /* POLLPRI */, 0 };
    }
    ktimespec ts{ static_cast<okl_i64>(ns / 1000000000ull), static_cast<okl_i64>(ns % 1000000000ull) };
    sys(nr_ppoll, as(at), n, as(&ts), 0, 0);
    // A group that is gone is ready for ever: asked, it is asked no longer.
    for (int i = 0; i < n; ++i) {
        if (at[i].revents == 0) continue;
        kal_uintptr word = 0;
        {
            locked hold;
            for (int k = 0; k < g_top; ++k) if (g_rows[k].used && g_rows[k].events == at[i].fd) word = word_of(k);
        }
        if (word != 0) exceeded(word);
    }
}

kal_uintptr of_ended(okl_long pid) {
    char number[24], group[512], path[640], held[640];
    text n(number, sizeof number);
    n << static_cast<okl_u64>(pid);
    if (hierarchy() == nullptr || !group_of(number, group, sizeof group)) return 0;
    static constexpr char gone[] = " (deleted)";
    const auto alive_name = [](char* s) { if (ends_with(s, gone)) s[length(s) - (sizeof gone - 1)] = 0; };
    text p(path, sizeof path);
    p << hierarchy() << group;
    alive_name(path);
    for (int i = 0;; ++i) {
        kal_uintptr word = 0;
        {
            locked hold;
            if (i >= g_top) break;
            if (g_rows[i].used && g_rows[i].directory >= 0) word = word_of(i);
        }
        const int dir = word != 0 ? directory(word) : -1;
        if (dir < 0 || !path_of(dir, held, sizeof held)) continue;
        alive_name(held);
        if (equal(held, path)) return word;
    }
    return 0;
}

// --- its reference -----------------------------------------------------------------------------
//
//     K1;<the directory's inode>;<boot>;<the hierarchy's own inode>;<the group's path>
//
// The kernel numbers a group's directory once in a boot, so a path that is gone, or
// names another number, is a unit that has ended. The hierarchy is shown to a
// program from some group downward; the number of what is shown at its top says
// whether a path means the same here.

namespace {
struct identity { kal_u64 inode = 0, top = 0; char boot[64]{}, path[200]{}; };

bool here(char* boot, okl_uptr cap, kal_u64& top) {
    if (hierarchy() == nullptr) return false;
    const okl_long n = read_text(at_fdcwd, "/proc/sys/kernel/random/boot_id", boot, static_cast<okl_long>(cap));
    if (n <= 1) return false;
    boot[n - 1] = 0;
    kstat st{};
    if (failed(fstatat(at_fdcwd, hierarchy(), &st, 0))) return false;
    top = st.ino;
    return true;
}
bool parse(const char* p, kal_uintptr n, identity& u) {
    if (p == nullptr || n > 256) return false;
    unit_reference::reader r{ p, n };
    char kind[8]{};
    return r.token(kind, sizeof kind) && equal(kind, "K1") && r.number(u.inode) && u.inode != 0
        && r.token(u.boot, sizeof u.boot) && r.number(u.top) && r.token(u.path, sizeof u.path) && r.at == n;
}
// A word for a unit held by nothing: enough of its number to be told from another's.
kal_uintptr seen(const identity& u) { return kKept | kSeen | (static_cast<kal_uintptr>(u.inode) & (kSeen - 1)); }
}  // namespace

int refer(kal_uintptr word, char* reference, kal_uintptr capacity, kal_uintptr* used) {
    const int dir = directory(word);
    char path[640];
    kstat st{};
    identity u;
    if (dir < 0 || !path_of(dir, path, sizeof path) || failed(fstat(dir, &st)) || !here(u.boot, sizeof u.boot, u.top))
        return kal_err_not_supported;
    unit_reference::writer w;
    w.text("K1;"); w.number(st.ino); w.next(); w.text(u.boot); w.next(); w.number(u.top); w.next();
    w.text(path + length(hierarchy()));
    // A path of characters a reference has no room for is one it cannot carry.
    if (!w.valid || !parse(w.bytes, w.size, u)) return kal_err_not_supported;
    return unit_reference::copy(w, reference, capacity, used);
}

bool is_reference(const char* p, kal_uintptr n) { return p != nullptr && n > 3 && p[0] == 'K' && p[1] == '1' && p[2] == ';'; }

int open_reference(const char* reference, kal_uintptr length_, kal_uintptr* word) {
    identity u;
    if (!parse(reference, length_, u)) return kal_err_invalid;
    char boot[64];
    kal_u64 top = 0;
    if (!here(boot, sizeof boot, top) || (equal(boot, u.boot) && top != u.top)) return kal_err_not_supported;
    *word = seen(u);
    return kal_ok;
}

int observe(kal_uintptr word, const char* reference, kal_uintptr length_, kal_u32* state) {
    *state = KAL_JOB_UNKNOWN;
    identity u;
    if (!parse(reference, length_, u) || word != seen(u)) return kal_err_invalid;
    char boot[64], path[320];
    kal_u64 top = 0;
    if (!here(boot, sizeof boot, top)) return kal_ok;
    if (!equal(boot, u.boot)) { *state = KAL_JOB_EMPTY; return kal_ok; }
    if (top != u.top) return kal_ok;
    text p(path, sizeof path);
    p << hierarchy() << u.path;
    const okl_long fd = openat(at_fdcwd, as(path), kReadDirectory);
    if (fd == -e_noent) { *state = KAL_JOB_EMPTY; return kal_ok; }
    if (failed(fd)) return kal_ok;
    kstat st{};
    okl_u64 populated = 1;
    if (!failed(fstat(fd, &st)))
        *state = st.ino != u.inode || (value_of(fd, "cgroup.events", "populated", populated) && populated == 0) ? KAL_JOB_EMPTY : KAL_JOB_OCCUPIED;
    sys(nr_close, fd);
    return kal_ok;
}

kal_uintptr received(int directory) {
    kstatfs sf{};
    if (failed(fstatfs(directory, &sf)) || static_cast<okl_ulong>(sf.f_type) != fs_cgroup2) return 0;
    return add(directory, 0);
}

void close(kal_uintptr word) {
    int dir = -1, events = -1, above = -1;
    {
        locked hold;
        row* r = row_of(word);
        if (r == nullptr) return;
        dir = r->directory;
        events = r->events;
        above = r->above;
        r->used = false;
    }
    drop(events);
    drop(above);
    if (dir < 0) return;
    // One made beneath this program's own group has no manager to remove it. A group
    // that holds a program is not removed by the attempt.
    char path[640];
    if (chosen() == beneath_ours && path_of(dir, path, sizeof path)) sys(nr_unlinkat, at_fdcwd, as(path), at_removedir);
    sys(nr_close, dir);
}

}  // namespace okl::unit
