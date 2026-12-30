// The first program of a start that finds names of its own by this (program.h): what it finds is written down, and it is started as
// each program after it is.
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "program.h"
#include "../view.h"
#include "held.h"

extern "C" [[gnu::visibility("hidden")]] const unsigned char __executable_start[];

namespace okl::lnx {
namespace {
template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }
constexpr okl_long kAbove = 1000;    // what is kept lies above what a program numbers by itself

bool same(const kstat& a, const kstat& b) { return a.dev == b.dev && a.ino == b.ino; }
bool is_top(const char* name) { return name[0] == '/' && name[1] == 0; }
bool starts_with(const char* s, const char* with) {
    while (*with != 0 && *s == *with) ++s, ++with;
    return *with == 0;
}

// The grants as they are found, one after the other: a name beneath an earlier one is looked for in what that one shows, and one that is
// given later lies over what was found there and beneath it.
struct written {
    book&   b;
    okl_u32 at = sizeof(book);
    okl_u32 text(const char* s, okl_u32& n) {
        okl_uptr k = length(s);
        while (k != 0 && s[k - 1] == '/') --k;
        n = static_cast<okl_u32>(k);
        const okl_u32 where = at;
        copy(reinterpret_cast<char*>(&b) + at, s, k);
        at += n + 1;
        return where;
    }
    bool beneath(const char* s, okl_uptr n, const char* above, okl_uptr m) const {
        for (okl_uptr i = 0; i < m; ++i) if (i >= n || s[i] != above[i]) return false;
        return n == m || s[m] == '/';
    }
    // `name' in which nothing is a link; `source' outside. False: there is no more room.
    bool add(const char* name, const char* source, bool read_only) {
        okl_uptr n = length(name);
        while (n != 0 && name[n - 1] == '/') --n;
        okl_u32 left = 0;
        for (okl_u32 i = 0; i < b.count; ++i) if (!beneath(b.text(b.all[i].name), b.all[i].n, name, n)) b.all[left++] = b.all[i];
        b.count = left;
        if (b.count == kGrants || at + 2 * kName > static_cast<okl_uptr>(kBookBytes)) return false;
        grant& g = b.all[b.count];
        g.name = text(name, g.n);
        g.source = text(source, g.m);
        g.read_only = read_only;
        ++b.count;
        return true;
    }
    // Whether something is found by more than one of them, which `told' has to tell apart then.
    bool several() const {
        for (okl_u32 i = 0; i < b.count; ++i) for (okl_u32 k = 0; k < b.count; ++k)
            if (i != k && beneath(b.text(b.all[i].source), b.all[i].m, b.text(b.all[k].source), b.all[k].m)) return true;
        return false;
    }
};
// An empty directory, with one for each part of the grants' names. Where temporary files go.
okl_long make_top(const view::order& o, char* const* envp, char* into, okl_uptr room) {
    const char* in = "/tmp";
    for (char* const* e = envp; *e != nullptr; ++e) if (starts_with(*e, "TMPDIR=/")) in = *e + 7;
    okl_long r = -e_noent;
    for (int attempt = 0; attempt < 16; ++attempt) {
        okl_u64 any = 0;
        ask(nr_getrandom, as(&any), sizeof any, 0);
        text t(into, room);
        t << in << "/.openkal-" << any % 1000000000000ull;
        if (!t.ok) return -e_nametoolong;
        r = ask(nr_mkdirat, at_fdcwd, as(into), 0700);
        if (r != -e_exist) break;
    }
    if (failed(r)) return r;
    static char whole[kName];
    const auto make = [&](const char* name) {
        text t(whole, sizeof whole);
        t << into;
        for (const char* s = name; t.ok && *s != 0;) {
            const char* end = s + 1;
            while (*end != 0 && *end != '/') ++end;
            t.bytes(s, static_cast<okl_uptr>(end - s));
            ask(nr_mkdirat, at_fdcwd, as(whole), 0755);
            s = end;
        }
    };
    for (okl_u32 i = 0; i < o.count; ++i) if (!is_top(o.text(o.grants[i].name))) make(o.text(o.grants[i].name));
    make("/dev");
    make("/proc");
    return 0;
}
}  // namespace

bool available() {
    if (reinterpret_cast<okl_uptr>(__executable_start) != kPlace) return false;
    static int known = 0;    // 1 yes, 2 no
    int k = __atomic_load_n(&known, __ATOMIC_ACQUIRE);
    if (k == 0) {
        const okl_u32 trap = 0x00030000;
        k = ask(nr_seccomp, 2 /* SECCOMP_GET_ACTION_AVAIL */, 0, as(&trap)) == 0 ? 1 : 2;
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return k == 1;
}

void begin(const view::order& o, char** argv, char** envp) {
    static char made_top[256];    // until the guard has it (held.h)
    const auto stop = [&](okl_long why) {
        if (made_top[0] != 0) take_away_top(made_top);
        ask(nr_write, o.report, as(&why), sizeof why);
        ask(nr_exit_group, 127);
        for (;;) { }
    };
    const auto must = [&](okl_long r) { if (failed(r)) stop(r); return r; };
    constexpr okl_long bytes = kBookBytes;
    // THE CALLER MAY BE AN IMAGE IN SUCH A START ITSELF: what it finds is what its own start shows, and the filter it has holds for this one,
    // with the descriptors it knows.
    const book* const callers = g_image ? &shared() : nullptr;
    // What the caller may only read is no more to be written by the name it gives it.
    const auto outside = [&](const char* name, place& p) -> const char* {
        p.read_only = false;
        if (callers == nullptr) return name;
        must(find(at_fdcwd, name, last::followed, p));
        return p.at;
    };

    const okl_long made = must(ask(nr_memfd_create, as("names"), 1 /* MFD_CLOEXEC */));
    must(ask(nr_ftruncate, made, bytes));
    const okl_long self = must(kopenat(at_fdcwd, as("/proc/self/exe"), o_rdonly | o_cloexec));
    okl_long kept = callers != nullptr ? callers->kept : ask(nr_fcntl, made, 0 /* F_DUPFD */, kAbove);
    if (failed(kept)) kept = must(ask(nr_fcntl, made, 0, 200));    // where a process has fewer
    must(ask(nr_dup3, made, kept, 0));
    // This image's own file, by a descriptor: a name in `/proc' is made anew for every process that asks for it.
    must(ask(nr_dup3, self, kept + 1, 0));
    kstat own{};
    must(kfstat(self, &own));
    book& b = *reinterpret_cast<book*>(must(kmmap(0, bytes, prot_read | prot_write, map_shared, kept, 0)));
    b.version = kVersion;
    b.kept = static_cast<int>(kept);
    b.held = callers != nullptr ? 1 : 0;
    b.images = (o.flags & view::images) != 0 || (callers != nullptr && callers->images != 0);
    b.loader_device = own.dev;
    b.loader_node = own.ino;
    written w{ b };

    // WHAT IS FOUND WITHOUT A GRANT (openkal, clause 7.27, rules 2 and 5): all that the caller finds; under a top of the program's own, the
    // caller's devices and what is told of programs.
    static constinit place p{};
    static char name[kName];
    // `source' as the caller names it, and what the caller finds beneath that by other grants, as a mount brings along what lies on it.
    const auto give = [&](const char* as_named, const char* source, bool read_only) {
        static constinit place from{};
        static char theirs_name[kName], whole[kName];
        from.found = theirs_name;
        const char* const is = outside(source, from);
        if (!w.add(as_named, is, read_only || from.read_only)) stop(-e_opnotsupp);
        if (callers == nullptr) return;
        okl_uptr n = length(theirs_name);
        while (n != 0 && theirs_name[n - 1] == '/') --n;
        for (okl_u32 i = 0; i < callers->count; ++i) {
            const grant& g = callers->all[i];
            const char* const at = callers->text(g.name);
            if (g.n <= n || !w.beneath(at, g.n, theirs_name, n)) continue;
            text t(whole, sizeof whole);
            t << (is_top(as_named) ? "" : as_named) << at + n;
            if (!t.ok || !w.add(whole, callers->text(g.source), read_only || g.read_only != 0)) stop(-e_opnotsupp);
        }
    };
    kstat top{}, theirs{};
    const bool given = o.count != 0 && is_top(o.text(o.grants[0].name));
    must(kfstatat(at_fdcwd, outside("/", p), &theirs, 0));
    if (given) must(kfstat(o.grants[0].directory, &top));
    // HELD TO WHAT IT FINDS (held.h). A start within one that is held would need a guard that is held itself.
    const bool confined = (o.flags & view::confine) != 0, network = (o.flags & view::network) != 0;
    if ((confined || network) && callers != nullptr && callers->guarded != 0) stop(-e_opnotsupp);
    const bool own_top = given && (confined || !same(top, theirs)), top_read_only = given && o.grants[0].read_only != 0;
    if (confined) {
        // With no directory at the top it is an empty one, in which there is a directory at the name of each grant, as with a mount.
        if (given) give("/", o.text(o.grants[0].source), top_read_only);
        else {
            must(make_top(o, envp, made_top, sizeof made_top));
            give("/", made_top, true);
        }
        // Of the caller's devices those that are nobody's; a terminal's other end is had from the end that was made (guard.cpp).
        bool has[2] = {};
        for (okl_u32 i = 0; i < o.count; ++i) has[0] = has[0] || equal(o.text(o.grants[i].name), "/dev"), has[1] = has[1] || equal(o.text(o.grants[i].name), "/proc");
        static constexpr const char* anybodys[] = { "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/ptmx" };
        if (!has[0]) for (const char* device : anybodys) {
            kstat any{};
            if (!failed(kfstatat(at_fdcwd, outside(device, p), &any, 0))) give(device, device, false);
        }
        if (!has[0]) give("/dev/pts", "/dev/pts", false);
        if (!has[1]) give("/proc", "/proc", false);
    } else if (own_top) {
        give("/", o.text(o.grants[0].source), top_read_only);
        give("/dev", "/dev", false);
        give("/proc", "/proc", false);
        // Memory that is shared by a name is a file there. Where the system has no such place, as Android, it is the top's own.
        constexpr char shared_by_name[] = "/dev/shm";
        kstat any{};
        if (failed(kfstatat(at_fdcwd, outside(shared_by_name, p), &any, 0))) {
            text whole(name, sizeof name);
            whole << outside(o.text(o.grants[0].source), p) << shared_by_name;
            if (whole.ok && !failed(kfstatat(at_fdcwd, name, &any, 0))) w.add(shared_by_name, name, top_read_only || p.read_only);
        }
    } else if (callers != nullptr) {
        for (okl_u32 i = 0; i < callers->count; ++i) w.add(callers->text(callers->all[i].name), callers->text(callers->all[i].source), callers->all[i].read_only != 0 || (callers->all[i].n == 0 && top_read_only));
    } else {
        w.add("/", "/", top_read_only);
        // What the caller finds as `/etc' (fs.cpp, `KAL_ETC') its Linux programs find there too.
        for (char** e = envp; *e != nullptr; ++e)
            if (starts_with(*e, "KAL_ETC=/")) {
                kstat any{};
                if (!failed(kfstatat(at_fdcwd, *e + 8, &any, 0)) && (any.mode & 0170000) == 0040000) w.add("/etc", *e + 8, false);
                break;
            }
    }

    // The sources are the caller's names, and the names the program's: the one is asked of the caller's start, the other of this one.
    for (okl_u32 i = given ? 1 : 0; i < o.count; ++i) {
        const view::shown& g = o.grants[i];
        static constinit place at{};
        const char* const source = outside(o.text(g.source), at);
        kstat held{}, named{};    // as with a namespace: it is found by its name, and is to be the same
        if (failed(kfstat(g.directory, &held)) || failed(kfstatat(at_fdcwd, source, &named, 0)) || !same(held, named)) stop(-e_opnotsupp);
        // There is a directory at its name, which may go through a link: what is meant is where that leads.
        use(&b);
        p.found = name;
        const okl_long r = find(at_fdcwd, o.text(g.name), last::followed, p);
        p.found = nullptr;
        kstat there{};
        if (failed(r)) stop(r);
        if (failed(kfstatat(at_fdcwd, p.at, &there, 0)) || (there.mode & 0170000) != 0040000) stop(-e_noent);
        if (callers != nullptr) use(const_cast<book*>(callers));
        // One that is found there already changes nothing there, nor what lies over a part of it (rule 2): whoever starts a program in all it
        // finds itself gives it `/' behind the others.
        if (g.read_only == 0 && !p.read_only && same(held, there)) continue;
        static char given_name[kName];
        copy(given_name, name, length(name) + 1);
        give(given_name, o.text(g.source), g.read_only != 0);
    }
    static char program_outside[kName], work_outside[kName];
    if (const char* const q = outside(o.text(o.work_name), p); true) copy(work_outside, q, length(q) + 1);
    // The program may be found at no name: it is started by its descriptor then.
    if (callers == nullptr) copy(program_outside, o.text(o.program_name), length(o.text(o.program_name)) + 1);
    else if (!failed(find(at_fdcwd, o.text(o.program_name), last::kept, p))) copy(program_outside, p.at, p.n + 1);
    use(&b);
    b.size = w.at;
    b.several = w.several();
    // A filter that holds already may follow less than this start needs: one more is laid over it.
    if (b.several != 0 && callers != nullptr && callers->several == 0) b.held = 0;
    b.end = static_cast<okl_u64>(bytes);
    b.guarded = confined ? 2 : network ? 1 : callers != nullptr ? callers->guarded : 0;
    b.network = network ? 1 : callers != nullptr ? callers->network : 0;

    // A part that is only read, where the directory it is a part of is written: Landlock gives a place what any rule above it gives.
    if (confined) for (okl_u32 i = 0; i < b.count; ++i)
        for (okl_u32 k = 0; k < b.count; ++k) {
            const grant &part = b.all[i], &whole = b.all[k];
            if (part.read_only == 0 || whole.read_only != 0 || part.m - whole.m != part.n - whole.n || part.m <= whole.m) continue;
            const char *const at = b.text(part.source), *const as_named = b.text(part.name);
            if (starts_with(at, b.text(whole.source)) && at[whole.m] == '/' && starts_with(as_named, b.text(whole.name)) && equal(at + whole.m, as_named + whole.n)) stop(-e_opnotsupp);
        }

    // THE PROGRAM IS THE ONE THE CALLER NAMES, whether or not a grant holds it: by the name it was asked for; or, where that goes through a
    // link outside, by the one its file has; or by its descriptor.
    static char program[kName], file[kName];
    char link[32];
    if (program_outside[0] == 0 || failed(told(program_outside, program, sizeof program))) {
        text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(o.program);
        const okl_long n = must(ask(nr_readlinkat, at_fdcwd, as(link), as(file), sizeof file - 1));
        file[n] = 0;
        if (failed(told(file, program, sizeof program)) || !finds(program, o.program)) copy(program, link, length(link) + 1);
    }
    {
        static char work[kName];
        if (failed(told(work_outside, work, sizeof work))) stop(-e_noent);    // rule 3
    }
    must(ask(nr_fchdir, o.work));
    must(view::settle(o.flags, o.report, 0, o.mask & ~(okl_u64{1} << 30)));    // SIGSYS is held by no program of the start
    view::stamp(envp);
    if (confined || network) {
        static constinit covered parts{};
        if (confined) must(find_covered(b, parts));
        must(begin_guard(b, parts, made_top[0] != 0 ? made_top : nullptr));
        made_top[0] = 0;
        must(hold_to_grants(b, parts));
    }
    stop(start(program, argv, envp));
    for (;;) { }
}

}  // namespace okl::lnx
#endif
