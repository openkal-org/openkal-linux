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
}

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
    okl_uptr bytes = sizeof(book);
    for (okl_u32 i = 0; i < o.count; ++i) bytes += length(o.text(o.grants[i].name)) + length(o.text(o.grants[i].source)) + 2;
    const okl_long made = must(sys(nr_memfd_create, as("names"), 1 /* MFD_CLOEXEC */));
    must(sys(nr_ftruncate, made, static_cast<okl_long>(bytes)));
    okl_long kept = sys(nr_fcntl, made, 0 /* F_DUPFD */, kAbove);
    if (failed(kept)) kept = must(sys(nr_fcntl, made, 0, 200));    // where a process has fewer
    book* const b = reinterpret_cast<book*>(must(mmap(0, static_cast<okl_long>(bytes), prot_read | prot_write, map_shared, kept, 0)));
    b->size = static_cast<okl_u32>(bytes);
    b->version = kVersion;
    b->kept = static_cast<int>(kept);
    b->count = o.count;
    b->end = bytes;
    okl_u32 at = sizeof(book);
    const auto written = [&](const char* s, okl_u32& where, okl_u32& n) {
        okl_uptr k = length(s);
        while (k != 0 && s[k - 1] == '/') --k;
        where = at;
        n = static_cast<okl_u32>(k);
        copy(reinterpret_cast<char*>(b) + at, s, k);
        at += n + 1;
    };
    for (okl_u32 i = 0; i < o.count; ++i) {
        grant& g = b->all[i];
        written(o.text(o.grants[i].name), g.name, g.n);
        written(o.text(o.grants[i].source), g.source, g.m);
        g.read_only = o.grants[i].read_only != 0;
        kstat held{}, named{};    // as with a namespace: it is found by its name, and is to be the same
        if (failed(fstat(o.grants[i].directory, &held)) || failed(fstatat(at_fdcwd, o.text(o.grants[i].source), &named, 0)) || held.dev != named.dev || held.ino != named.ino)
            stop(-e_opnotsupp);
    }
    // WHAT IS ABOVE A NAME IS FOUND AS WELL. A mount needs a directory to lie on, and so does a program that goes through a name part by
    // part. Where what is given has none it is made there; where that does not go, the name itself is found all the same.
    for (okl_u32 i = 0; i < b->count; ++i) {
        const grant& g = b->all[i];
        const grant* above = nullptr;
        for (okl_u32 k = 0; k < b->count; ++k) {
            const grant& h = b->all[k];
            if (h.n >= g.n || (above != nullptr && h.n < above->n)) continue;
            okl_u32 same = 0;
            while (same < h.n && b->text(h.name)[same] == b->text(g.name)[same]) ++same;
            if (same == h.n && b->text(g.name)[same] == '/') above = &h;
        }
        if (above == nullptr || above->read_only) continue;
        char name[2 * kName];
        text t(name, sizeof name);
        t << b->text(above->source) << (b->text(g.name) + above->n);
        kstat there{};
        if (t.ok && failed(fstatat(at_fdcwd, name, &there, 0))) view::make_directories(name);
    }
    // By the name it was asked for, or, where that goes through a link outside, by the one its file has.
    char program[kName], file[kName], link[32];
    use(b);
    if (failed(told(o.text(o.program_name), program, sizeof program))) {
        text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(o.program);
        const okl_long n = must(sys(nr_readlinkat, at_fdcwd, as(link), as(file), sizeof file - 1));
        file[n] = 0;
        if (failed(told(file, program, sizeof program))) stop(-e_noent);
    }
    must(sys(nr_fchdir, o.work));
    must(view::settle(o.flags, o.report, 0, o.mask & ~(okl_u64{1} << 30)));    // SIGSYS is held by no program of the start
    view::stamp(envp);
    stop(start(program, argv, envp));
    for (;;) { }
}

}  // namespace okl::lnx
#endif
