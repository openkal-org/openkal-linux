// The first program of a start that finds names of its own by this (program.h): what it finds is written down, and it is started as
// each program after it is.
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
        k = sys(nr_seccomp, 2 /* SECCOMP_GET_ACTION_AVAIL */, 0, as(&trap)) == 0 ? 1 : 2;
        __atomic_store_n(&known, k, __ATOMIC_RELEASE);
    }
    return k == 1;
}

void begin(const view::order& o, char** argv, char** envp) {
    const auto stop = [&](okl_long why) {
        sys(nr_write, o.report, as(&why), sizeof why);
        sys(nr_exit_group, 127);
        for (;;) { }
    };
    const auto must = [&](okl_long r) { if (failed(r)) stop(r); return r; };
    constexpr okl_long bytes = sizeof(book) + 2 * kGrants * kName;    // of which there is as much as is written
    const okl_long made = must(sys(nr_memfd_create, as("names"), 1 /* MFD_CLOEXEC */));
    must(sys(nr_ftruncate, made, bytes));
    okl_long kept = sys(nr_fcntl, made, 0 /* F_DUPFD */, kAbove);
    if (failed(kept)) kept = must(sys(nr_fcntl, made, 0, 200));    // where a process has fewer
    // This image's own file, by a descriptor: a name in `/proc' is made anew for every process that asks for it.
    const okl_long self = must(openat(at_fdcwd, as("/proc/self/exe"), o_rdonly | o_cloexec));
    must(sys(nr_dup3, self, kept + 1, 0));
    book& b = *reinterpret_cast<book*>(must(mmap(0, bytes, prot_read | prot_write, map_shared, kept, 0)));
    b.version = kVersion;
    b.kept = static_cast<int>(kept);
    use(&b);
    written w{ b };

    // WHAT IS FOUND WITHOUT A GRANT (openkal, clause 7.27, rules 2 and 5): all that the caller finds; under a top of the program's own, the
    // caller's devices and what is told of programs.
    kstat top{}, callers{};
    const bool given = o.count != 0 && is_top(o.text(o.grants[0].name));
    must(fstatat(at_fdcwd, "/", &callers, 0));
    if (given) must(fstat(o.grants[0].directory, &top));
    const bool own_top = given && !same(top, callers);
    if (own_top) {
        w.add("/", o.text(o.grants[0].source), o.grants[0].read_only != 0);
        w.add("/dev", "/dev", false);
        w.add("/proc", "/proc", false);
    } else w.add("/", "/", given && o.grants[0].read_only != 0);

    for (okl_u32 i = given ? 1 : 0; i < o.count; ++i) {
        const view::shown& g = o.grants[i];
        const char* const source = o.text(g.source);
        kstat held{}, named{};    // as with a namespace: it is found by its name, and is to be the same
        if (failed(fstat(g.directory, &held)) || failed(fstatat(at_fdcwd, source, &named, 0)) || !same(held, named)) stop(-e_opnotsupp);
        // There is a directory at its name, which may go through a link: what is meant is where that leads.
        static constinit place p{};
        static char  name[kName];
        p.found = name;
        if (const okl_long r = find(at_fdcwd, o.text(g.name), last::followed, p); failed(r)) stop(r);
        kstat there{};
        if (failed(fstatat(at_fdcwd, p.at, &there, 0)) || (there.mode & 0170000) != 0040000) stop(-e_noent);
        w.add(name, source, g.read_only != 0);
    }
    b.size = w.at;
    b.end = static_cast<okl_u64>(bytes);

    // THE PROGRAM IS THE ONE THE CALLER NAMES, whether or not a grant holds it: by the name it was asked for; or, where that goes through a
    // link outside, by the one its file has; or by its descriptor.
    static char program[kName], file[kName];
    char link[32];
    if (failed(told(o.text(o.program_name), program, sizeof program))) {
        text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(o.program);
        const okl_long n = must(sys(nr_readlinkat, at_fdcwd, as(link), as(file), sizeof file - 1));
        file[n] = 0;
        if (failed(told(file, program, sizeof program))) copy(program, link, length(link) + 1);
    }
    {
        static char work[kName];
        if (failed(told(o.text(o.work_name), work, sizeof work))) stop(-e_noent);    // rule 3
    }
    must(sys(nr_fchdir, o.work));
    must(view::settle(o.flags, o.report, 0, o.mask & ~(okl_u64{1} << 30)));    // SIGSYS is held by no program of the start
    view::stamp(envp);
    stop(start(program, argv, envp));
    for (;;) { }
}

}  // namespace okl::lnx
#endif
