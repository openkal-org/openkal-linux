// The first program of a start that finds names of its own by this (program.h): what it finds is written down, and it is started as
// each program after it is.
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "program.h"
#include "../view.h"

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

// The grants as they are found, one after the other: a name beneath an earlier one is looked for in what that one shows.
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
    // `name' in which nothing is a link; `source' outside.
    void add(const char* name, const char* source, bool read_only) {
        grant& g = b.all[b.count];
        g.name = text(name, g.n);
        g.source = text(source, g.m);
        g.read_only = read_only;
        ++b.count;
    }
};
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
    const auto stop = [&](okl_long why) {
        ask(nr_write, o.report, as(&why), sizeof why);
        ask(nr_exit_group, 127);
        for (;;) { }
    };
    const auto must = [&](okl_long r) { if (failed(r)) stop(r); return r; };
    constexpr okl_long bytes = kBookBytes;
    // THE CALLER MAY BE AN IMAGE IN SUCH A START ITSELF: what it finds is what its own start shows, and the filter it has holds for this one,
    // with the descriptors it knows.
    const book* const callers = g_image ? &shared() : nullptr;
    const auto outside = [&](const char* name, place& p) -> const char* {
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
    kstat top{}, theirs{};
    const bool given = o.count != 0 && is_top(o.text(o.grants[0].name));
    must(kfstatat(at_fdcwd, outside("/", p), &theirs, 0));
    if (given) must(kfstat(o.grants[0].directory, &top));
    const bool own_top = given && !same(top, theirs), top_read_only = given && o.grants[0].read_only != 0;
    if (own_top) {
        w.add("/", outside(o.text(o.grants[0].source), p), top_read_only);
        w.add("/dev", outside("/dev", p), false);
        w.add("/proc", outside("/proc", p), false);
        // Memory that is shared by a name is a file there. Where the system has no such place, as Android, it is the top's own.
        constexpr char shared_by_name[] = "/dev/shm";
        kstat any{};
        if (failed(kfstatat(at_fdcwd, outside(shared_by_name, p), &any, 0))) {
            text whole(name, sizeof name);
            whole << outside(o.text(o.grants[0].source), p) << shared_by_name;
            if (whole.ok && !failed(kfstatat(at_fdcwd, name, &any, 0))) w.add(shared_by_name, name, top_read_only);
        } else if (callers != nullptr) w.add(shared_by_name, p.at, false);    // the caller's may be such a one
    } else if (callers != nullptr) {
        for (okl_u32 i = 0; i < callers->count; ++i) w.add(callers->text(callers->all[i].name), callers->text(callers->all[i].source), callers->all[i].read_only != 0 || (i == 0 && top_read_only));
    } else {
        w.add("/", "/", top_read_only);
        // What the caller finds as `/etc' (fs.cpp, `KAL_ETC') its Linux programs find there too.
        for (char** e = envp; *e != nullptr; ++e)
            if (starts_with(*e, "KAL_ETC=/")) { w.add("/etc", *e + 8, false); break; }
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
        if (b.count == kGrants) stop(-e_opnotsupp);
        w.add(name, source, g.read_only != 0);
        if (callers != nullptr) use(const_cast<book*>(callers));
    }
    static char program_outside[kName], work_outside[kName];
    if (const char* const q = outside(o.text(o.work_name), p); true) copy(work_outside, q, length(q) + 1);
    // The program may be found at no name: it is started by its descriptor then.
    if (callers == nullptr) copy(program_outside, o.text(o.program_name), length(o.text(o.program_name)) + 1);
    else if (!failed(find(at_fdcwd, o.text(o.program_name), last::kept, p))) copy(program_outside, p.at, p.n + 1);
    use(&b);
    b.size = w.at;
    b.end = static_cast<okl_u64>(bytes);

    // THE PROGRAM IS THE ONE THE CALLER NAMES, whether or not a grant holds it: by the name it was asked for; or, where that goes through a
    // link outside, by the one its file has; or by its descriptor.
    static char program[kName], file[kName];
    char link[32];
    if (program_outside[0] == 0 || failed(told(program_outside, program, sizeof program))) {
        text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(o.program);
        const okl_long n = must(ask(nr_readlinkat, at_fdcwd, as(link), as(file), sizeof file - 1));
        file[n] = 0;
        if (failed(told(file, program, sizeof program))) copy(program, link, length(link) + 1);
    }
    {
        static char work[kName];
        if (failed(told(work_outside, work, sizeof work))) stop(-e_noent);    // rule 3
    }
    must(ask(nr_fchdir, o.work));
    must(view::settle(o.flags, o.report, 0, o.mask & ~(okl_u64{1} << 30)));    // SIGSYS is held by no program of the start
    view::stamp(envp);
    stop(start(program, argv, envp));
    for (;;) { }
}

}  // namespace okl::lnx
#endif
