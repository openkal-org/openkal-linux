// How a name of the program's becomes one outside (names.h).
//
// THE KERNEL FOLLOWS A LINK FROM ITS OWN ROOT, AND THE PROGRAM MEANT ITS. So a name is gone through here, part by
// part: a link's target is a name of the program's again, and `..' leads to what the program finds above.
//
// WHAT THAT COSTS. Each directory of a name is asked once whether it is a link, and remembered as none by a number
// made of its name. A remembered one is forgotten by every program of the start as soon as one of them makes a link
// or moves a directory (`changed'). What a program outside of the start does meanwhile is not seen: a directory that
// is replaced by a link from outside is followed by the kernel then, from its own root.
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "names.h"
#include "held.h"

namespace okl::lnx {
namespace {

book* g_book = nullptr;
const char* g_program = "";
const char* g_beside = "";

constexpr okl_uptr kSeen = 512;
okl_u64 g_seen[kSeen];

// Of the name of a directory, and of how many links were made until then.
okl_u64 number_of(const char* s, okl_uptr n) {
    okl_u64 h = 0x9e3779b97f4a7c15ull ^ __atomic_load_n(&g_book->links, __ATOMIC_ACQUIRE);
    while (n >= 8) {
        okl_u64 w;
        __builtin_memcpy(&w, s, 8);
        h = (h ^ w) * 0xff51afd7ed558ccdull;
        h ^= h >> 32;
        s += 8, n -= 8;
    }
    for (; n != 0; --n) h = (h ^ static_cast<unsigned char>(*s++)) * 0x100000001b3ull;
    h ^= h >> 29;
    h *= 0xc4ceb9fe1a85ec53ull;
    return (h ^ (h >> 32)) | 1;
}
bool seen(okl_u64 h) { return __atomic_load_n(&g_seen[h % kSeen], __ATOMIC_RELAXED) == h; }
void see(okl_u64 h) { __atomic_store_n(&g_seen[h % kSeen], h, __ATOMIC_RELAXED); }

bool begins(const char* s, okl_uptr n, const char* with, okl_uptr m) {
    if (n < m) return false;
    for (okl_uptr i = 0; i < m; ++i) if (s[i] != with[i]) return false;
    return n == m || s[m] == '/' || m == 0;
}

// Of `name', whole and gone through: the grant with the longest name it is at or beneath.
const grant* of(const char* name, okl_uptr n) {
    const grant* best = nullptr;
    for (okl_u32 i = 0; i < g_book->count; ++i) {
        const grant& g = g_book->all[i];
        if (begins(name, n, g_book->text(g.name), g.n) && (best == nullptr || g.n > best->n)) best = &g;
    }
    return best;
}

// Names are put together in these; one that grows beyond its room makes the whole too long.
struct line {
    char*    at;
    okl_uptr room, n = 0;
    bool     whole = true;
    void add(const char* s, okl_uptr k) {
        if (n + k + 1 > room) { whole = false; return; }
        copy(at + n, s, k);
        n += k;
        at[n] = 0;
    }
};

okl_long outside(const char* name, okl_uptr n, place& out) {
    out.by = -1;
    if (n != 0 && equal(name, g_beside)) {
        copy(out.at, name, n + 1);
        out.n = n;
        out.read_only = true;
        if (out.found != nullptr) copy(out.found, name, n + 1);
        return 0;
    }
    const grant* const g = of(name, n);
    if (g == nullptr) return -e_noent;
    out.by = static_cast<int>(g - g_book->all);
    line l{out.at, sizeof out.at};
    l.add(g_book->text(g->source), g->m);
    l.add(name + g->n, n - g->n);
    if (l.n == 0) l.add("/", 1);
    out.n = l.n;
    out.read_only = g->read_only != 0;
    if (out.found != nullptr) copy(out.found, name, n + 1);
    return l.whole ? 0 : -e_nametoolong;
}

decltype(place::point) point_of(const char* name, okl_uptr n) {
    while (n != 0 && name[n - 1] == '/') --n;
    auto is = place::none;
    for (okl_u32 i = 0; i < g_book->count; ++i) {
        const grant& g = g_book->all[i];
        if (!begins(g_book->text(g.name), g.n, name, n)) continue;
        if (g.n == n) return place::at_it;
        is = place::above_it;
    }
    return is;
}

bool digits(const char* s, okl_uptr n) {
    for (okl_uptr i = 0; i < n; ++i) if (s[i] < '0' || s[i] > '9') return false;
    return n != 0;
}
// What `/proc' says of a process: a name beneath its directory; nullptr: `name' is none of these. A task's directory
// has the same.
const char* of_a_process(const char* name, okl_uptr n) {
    if (!begins(name, n, "/proc", 5) || n < 7) return nullptr;
    const char* s = name + 6;
    const char* const end = name + n;
    const char* e = s;
    while (e < end && *e != '/') ++e;
    if (!digits(s, static_cast<okl_uptr>(e - s)) || e == end) return nullptr;
    ++e;
    if (begins(e, static_cast<okl_uptr>(end - e), "task", 4) && end - e > 5) {
        e += 5;
        while (e < end && *e != '/') ++e;
        return e == end ? nullptr : e + 1;
    }
    return e;
}

// --- by which grant ------------------------------------------------------------------------

constexpr okl_uptr kOf = 1024;
unsigned char g_of[kOf];
okl_u32       g_here = 0;
// A PROCESS THAT SHARES THIS MEMORY for a while (vfork) may go elsewhere before it becomes another program, and this one stays where it is.
// The kernel gives a copy of this memory without what is in `g_owner', and so whoever finds nothing there has the memory to itself.
int*          g_owner = nullptr;
struct { okl_long process; okl_u32 whose; } g_guest;

bool owns(okl_long me) {
    if (g_owner == nullptr) return true;
    if (*g_owner == 0) *g_owner = static_cast<int>(me);
    return *g_owner == me;
}
okl_u32 told_apart(int by, const char* outside) {
    char name[kName];
    int first = -1;
    if (by < 0 || failed(told(outside, name, sizeof name, 0, &first))) return 0;
    return first == by ? 0 : static_cast<okl_u32>(by) + 1;
}
okl_u64 number_in(const char*& s) {
    okl_u64 v = 0;
    for (; *s >= '0' && *s <= '9'; ++s) v = v * 10 + static_cast<okl_u64>(*s - '0');
    return v;
}

// The process that made it; 0: it is not known.
okl_u64 before(okl_u64 process) {
    char b[256];
    text t(b, sizeof b);
    t << "/proc/" << process << "/stat";
    okl_long f = ask(nr_openat, at_fdcwd, reinterpret_cast<okl_long>(b), o_rdonly | o_cloexec);
    if (f == -e_acces && g_book->guarded == 2) f = guarded_proc(b, o_rdonly | o_cloexec);
    if (failed(f)) return 0;
    const okl_long n = ask(nr_read, f, reinterpret_cast<okl_long>(b), sizeof b - 1);
    ask(nr_close, f);
    if (n <= 0) return 0;
    b[n] = 0;
    const char* s = b;
    for (const char* p = b; *p != 0; ++p) if (*p == ')') s = p;    // its own name may have one
    for (int spaces = 0; *s != 0 && spaces < 2; ++s) spaces += *s == ' ';
    return number_in(s);
}

}  // namespace

void use(book* b) { g_book = b; }
void called(const char* name) { g_program = name; }
void beside(const char* name) { g_beside = name; }
const char* own_name() { return g_program; }
book& shared() { return *g_book; }
void changed() { __atomic_fetch_add(&g_book->links, 1, __ATOMIC_ACQ_REL); }

okl_long told(const char* outer, char* name, okl_uptr room, okl_u32 whose, int* by) {
    const okl_uptr n = length(outer);
    const auto by_this = [&](const grant& g) {
        line l{name, room};
        l.add(g_book->text(g.name), g.n);
        l.add(outer + g.m, n - g.m);
        return l;
    };
    // A name that another grant lies over finds what that one shows.
    const auto finds = [&](const grant& g) {
        if (!begins(outer, n, g_book->text(g.source), g.m)) return false;
        const line l = by_this(g);
        return !l.whole || of(name, l.n) == &g;
    };
    const grant* best = nullptr;
    if (whose != 0 && whose <= g_book->count && finds(g_book->all[whose - 1])) best = &g_book->all[whose - 1];
    else for (okl_u32 i = 0; i < g_book->count; ++i) {
        const grant& g = g_book->all[i];
        if ((best == nullptr || g.m > best->m) && finds(g)) best = &g;
    }
    if (best == nullptr) return -e_noent;
    if (by != nullptr) *by = static_cast<int>(best - g_book->all);
    line l = by_this(*best);
    if (l.n == 0) l.add("/", 1);
    return l.whole ? static_cast<okl_long>(l.n) : -e_range;
}

void is_here(int by, const char* outside) {
    if (g_book->several == 0) return;
    const okl_long me = ask(nr_getpid);
    const okl_u32 whose = by < 0 ? 0 : told_apart(by, outside);
    if (owns(me)) g_here = whose;
    else g_guest = { me, whose };
}
okl_u32 whose_here() {
    if (g_book->several == 0) return 0;
    const okl_long me = ask(nr_getpid);
    return !owns(me) && g_guest.process == me ? g_guest.whose : g_here;
}
void is_of_the_same(okl_long descriptor, okl_long other) {
    if (g_book->several != 0 && static_cast<okl_ulong>(descriptor) < kOf) __atomic_store_n(&g_of[descriptor], static_cast<unsigned char>(whose_is(other)), __ATOMIC_RELAXED);
}
void is_where(okl_long descriptor) {
    if (g_book->several == 0) return;
    const okl_long me = ask(nr_getpid);
    const okl_u32 whose = whose_is(descriptor);
    if (owns(me)) g_here = whose;
    else g_guest = { me, whose };
}
okl_u32 whose_link(const char* name) {
    const char* what = of_a_process(name, length(name));
    const char* s = name + 6;
    if (what == nullptr || static_cast<okl_long>(number_in(s)) != ask(nr_getpid)) return 0;
    if (equal(what, "cwd")) return whose_here();
    if (what[0] != 'f' || what[1] != 'd' || what[2] != '/') return 0;
    what += 3;
    return whose_is(static_cast<okl_long>(number_in(what)));
}
void is_of(okl_long descriptor, int by, const char* outside) {
    if (g_book->several != 0 && static_cast<okl_ulong>(descriptor) < kOf) __atomic_store_n(&g_of[descriptor], static_cast<unsigned char>(told_apart(by, outside)), __ATOMIC_RELAXED);
}
okl_u32 whose_is(okl_long descriptor) {
    const auto d = static_cast<unsigned>(descriptor);
    return d < kOf ? __atomic_load_n(&g_of[d], __ATOMIC_RELAXED) : 0;
}
void began_here(okl_u32 whose) {
    if (g_book->several == 0) return;
    g_here = whose;
    const okl_long page = ask(nr_mmap, 0, 4096, prot_read | prot_write, map_private | map_anonymous, -1, 0);
    if (failed(page)) return;
    if (failed(ask(nr_madvise, page, 4096, 18 /* MADV_WIPEONFORK */))) { ask(nr_munmap, page, 4096); return; }
    g_owner = reinterpret_cast<int*>(page);
    *g_owner = static_cast<int>(ask(nr_getpid));
}
bool leads_to_read_only(const char* outer) {
    const char* const what = of_a_process(outer, length(outer));
    if (what == nullptr || !(equal(what, "cwd") || (what[0] == 'f' && what[1] == 'd' && what[2] == '/'))) return false;
    char is[kName], name[kName];
    const okl_long r = ask(nr_readlinkat, at_fdcwd, reinterpret_cast<okl_long>(outer), reinterpret_cast<okl_long>(is), sizeof is - 1);
    if (failed(r) || is[0] != '/') return false;
    is[r] = 0;
    int by = -1;
    return !failed(told(is, name, sizeof name, whose_link(outer), &by)) && g_book->all[by].read_only != 0;
}

void is_run() {
    const okl_u32 me = static_cast<okl_u32>(ask(nr_getpid));
    running& at = g_book->programs[me % kRunning];
    const okl_uptr n = length(g_program);
    __atomic_store_n(&at.number, 0, __ATOMIC_RELEASE);
    if (n >= sizeof at.name) return;
    copy(at.name, g_program, n + 1);
    __atomic_store_n(&at.number, me, __ATOMIC_RELEASE);
}
const char* name_of(okl_u64 number) {
    // One that became no other program since it was made runs what the one before it runs.
    for (int k = 0; k < 8 && number > 1; ++k, number = before(number)) {
        if (static_cast<okl_long>(number) == ask(nr_getpid)) return g_program;
        const running& at = g_book->programs[number % kRunning];
        if (__atomic_load_n(&at.number, __ATOMIC_ACQUIRE) == number) return at.name;
    }
    return nullptr;
}

namespace {

// A name is gone through in as much room as it takes, for the pages of a stack that are touched are paid for by every start and every
// copy of a process: first in little. `kMore': it takes more.
constexpr okl_long kMore = -4095;
constexpr okl_u64 kDirectory = 0x5bd1e995u;    // beside `number_of': that it is one, and not only no link

template <okl_uptr Room>
[[gnu::noinline]] okl_long search(okl_long beneath, const char* name, last how, place& out) {
    const okl_long directory = static_cast<int>(beneath);    // what a register has above it is nothing
    // What is still to be gone through, at the end of its room: a link's target is put before it.
    char  left[2 * Room];
    char* rest = left + sizeof left - 1;
    *rest = 0;
    const auto before = [&](const char* s, okl_uptr n) {
        if (static_cast<okl_uptr>(rest - left) < n) return false;
        rest -= n;
        copy(rest, s, n);
        return true;
    };
    const okl_uptr given = length(name);
    if (given == 0) return -e_noent;
    if (given >= Room) return kMore;
    before(name, given);

    char done[Room];
    line at{done, sizeof done};
    done[0] = 0;
    if (name[0] != '/') {
        char here[Room];
        if (directory == at_fdcwd) {
            if (const okl_long r = ask(nr_getcwd, reinterpret_cast<okl_long>(here), sizeof here); failed(r)) return r == -e_range ? kMore : r;
        } else {
            char link[32];
            text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(static_cast<unsigned>(directory));
            const okl_long r = ask(nr_readlinkat, at_fdcwd, reinterpret_cast<okl_long>(link), reinterpret_cast<okl_long>(here), sizeof here - 1);
            if (failed(r)) return -e_badf;
            if (static_cast<okl_uptr>(r) == sizeof here - 1) return kMore;
            here[r] = 0;
            if (here[0] != '/') return -e_notdir;
        }
        const okl_long r = told(here, done, sizeof done, directory == at_fdcwd ? whose_here() : whose_is(directory));
        if (failed(r)) return r == -e_range ? kMore : r;
        at.n = done[1] == 0 ? 0 : static_cast<okl_uptr>(r);
        done[at.n] = 0;
    }

    bool directory_at_last = false;    // the name ends in `/'
    bool is_directory = true;          // what was gone through until now is known to be one
    for (int links = 0;;) {
        while (*rest == '/') ++rest;
        if (*rest == 0) break;
        const char* end = rest;
        while (*end != 0 && *end != '/') ++end;
        const okl_uptr n = static_cast<okl_uptr>(end - rest);
        const char* const part = rest;
        const char* after = end;
        while (*after == '/') ++after;
        const bool ends = *after == 0;
        directory_at_last = ends && *end == '/';
        rest += n;
        const bool same = n == 1 && part[0] == '.', upward = n == 2 && part[0] == '.' && part[1] == '.';
        if (ends && how == last::itself && (same || upward)) {
            at.add("/", 1);
            at.add(part, n);
            break;
        }
        // Of a file there is neither.
        if ((same || upward) && !is_directory) {
            const okl_u64 known = number_of(done, at.n) ^ kDirectory;
            if (!seen(known)) {
                kstat st{};
                if (const okl_long r = outside(done, at.n, out); failed(r)) return r;
                if (const okl_long r = ask(nr_newfstatat, at_fdcwd, reinterpret_cast<okl_long>(out.at), reinterpret_cast<okl_long>(&st), 0x100 /* AT_SYMLINK_NOFOLLOW */); failed(r)) return r;
                if ((st.mode & 0170000) != 0040000) return -e_notdir;
                see(known);
            }
            is_directory = true;
        }
        if (same) continue;
        if (upward) {
            while (at.n != 0 && done[--at.n] != '/') { }
            done[at.n] = 0;
            continue;
        }
        const okl_uptr above = at.n;
        at.add("/", 1);
        at.add(part, n);
        if (!at.whole) return kMore;
        if (ends && how != last::followed && (!directory_at_last || how == last::itself)) break;
        is_directory = false;

        // Is it a link? Where something is given to the program it is none.
        okl_u64 h = 0;
        if (!ends && seen(h = number_of(done, at.n))) continue;
        const grant* const g = of(done, at.n);
        if (g != nullptr && g->n == at.n) { is_directory = true; continue; }
        const char* const told_of_it = of_a_process(done, at.n);
        bool of_another = false;
        if (told_of_it != nullptr) {
            // Where a process is, and what a descriptor is of: links that say a name outside, or none (a pipe). At the end the kernel
            // follows them; on the way it is the program's name that goes on.
            const okl_uptr n = length(told_of_it);
            if (equal(told_of_it, "root")) { at.n = 0; done[0] = 0; is_directory = true; continue; }
            of_another = equal(told_of_it, "cwd") || (begins(told_of_it, n, "fd", 2) && n > 3);
            if ((of_another && ends) || begins(told_of_it, n, "ns", 2)) continue;
        }
        if (const okl_long r = outside(done, at.n, out); failed(r)) return r;
        char target[Room];
        okl_long r = ask(nr_readlinkat, at_fdcwd, reinterpret_cast<okl_long>(out.at), reinterpret_cast<okl_long>(target), sizeof target);
        if (r == -e_inval) {    // it is none
            if (!ends) see(h);
            continue;
        }
        if (failed(r)) {        // there is none, or it is not to be seen: the kernel says it of the whole name
            out.nowhere = r == -e_noent && !ends;
            at.add(rest, length(rest));
            if (!at.whole) return kMore;
            return outside(done, at.n, out);
        }
        if (++links > 40) return -e_loop;
        if (static_cast<okl_uptr>(r) >= sizeof target) return kMore;
        // The program that runs is this one's to name: the kernel knows the loader.
        if (told_of_it != nullptr && equal(told_of_it, "exe")) {
            char mine[Room];
            const okl_long m = ask(nr_readlinkat, at_fdcwd, reinterpret_cast<okl_long>("/proc/self/exe"), reinterpret_cast<okl_long>(mine), sizeof mine - 1);
            if (failed(m) || static_cast<okl_uptr>(m) == sizeof mine - 1) return kMore;
            mine[m] = target[r] = 0;
            if (!equal(mine, target)) { if (ends) continue; return -e_notdir; }    // a program of no start of this kind: the kernel's to follow
            const char* number = done + 6;
            const char* const is = name_of(number_in(number));
            if (is == nullptr) return -e_noent;
            r = static_cast<okl_long>(length(is));
            if (static_cast<okl_uptr>(r) >= sizeof target) return kMore;
            copy(target, is, static_cast<okl_uptr>(r));
        }
        if (of_another) {
            char named[Room];
            target[r] = 0;
            copy(named, target, static_cast<okl_uptr>(r) + 1);
            if (named[0] != '/') return -e_notdir;
            if (r = told(named, target, sizeof target, whose_link(done)); failed(r)) return r == -e_range ? kMore : r;
        }
        if (!before(target, static_cast<okl_uptr>(r))) return kMore;
        at.n = target[0] == '/' ? 0 : above;
        done[at.n] = 0;
        is_directory = true;
    }
    if (directory_at_last && at.n != 0) at.add("/", 1);
    if (!at.whole) return kMore;
    if (how == last::itself) out.point = point_of(done, at.n);
    return outside(done, at.n, out);
}

}  // namespace

okl_long find(okl_long beneath, const char* name, last how, place& out) {
    okl_long r = search<512>(beneath, name, how, out);
    if (r == kMore) r = search<kName>(beneath, name, how, out);
    return r == kMore ? -e_nametoolong : r;
}

bool finds(const char* name, okl_long descriptor) {
    place p;
    kstat a{}, b{};
    const auto stat = [](okl_long n, okl_long x, okl_long y, okl_long z) { return !failed(ask(n, x, y, z, 0)); };
    return !failed(find(at_fdcwd, name, last::followed, p)) && stat(nr_newfstatat, at_fdcwd, reinterpret_cast<okl_long>(p.at), reinterpret_cast<okl_long>(&a))
        && !failed(ask(nr_fstat, descriptor, reinterpret_cast<okl_long>(&b))) && a.dev == b.dev && a.ino == b.ino;
}

}  // namespace okl::lnx
#endif
