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
    if (n != 0 && equal(name, g_beside)) {
        copy(out.at, name, n + 1);
        out.n = n;
        out.read_only = true;
        if (out.found != nullptr) copy(out.found, name, n + 1);
        return 0;
    }
    const grant* const g = of(name, n);
    if (g == nullptr) return -e_noent;
    line l{out.at, sizeof out.at};
    l.add(g_book->text(g->source), g->m);
    l.add(name + g->n, n - g->n);
    if (l.n == 0) l.add("/", 1);
    out.n = l.n;
    out.read_only = g->read_only != 0;
    if (out.found != nullptr) copy(out.found, name, n + 1);
    return l.whole ? 0 : -e_nametoolong;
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

}  // namespace

void use(book* b) { g_book = b; }
void called(const char* name) { g_program = name; }
void beside(const char* name) { g_beside = name; }
const char* own_name() { return g_program; }
book& shared() { return *g_book; }
void changed() { __atomic_fetch_add(&g_book->links, 1, __ATOMIC_ACQ_REL); }

okl_long told(const char* outer, char* name, okl_uptr room) {
    const okl_uptr n = length(outer);
    const grant* best = nullptr;
    for (okl_u32 i = 0; i < g_book->count; ++i) {
        const grant& g = g_book->all[i];
        if (begins(outer, n, g_book->text(g.source), g.m) && (best == nullptr || g.m > best->m)) best = &g;
    }
    if (best == nullptr) return -e_noent;
    line l{name, room};
    l.add(g_book->text(best->name), best->n);
    l.add(outer + best->m, n - best->m);
    if (l.n == 0) l.add("/", 1);
    return l.whole ? static_cast<okl_long>(l.n) : -e_range;
}

namespace {

// A name is gone through in as much room as it takes, for the pages of a stack that are touched are paid for by every start and every
// copy of a process: first in little. `kMore': it takes more.
constexpr okl_long kMore = -4095;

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
        const okl_long r = told(here, done, sizeof done);
        if (failed(r)) return r == -e_range ? kMore : r;
        at.n = done[1] == 0 ? 0 : static_cast<okl_uptr>(r);
        done[at.n] = 0;
    }

    bool directory_at_last = false;    // the name ends in `/'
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
        if (n == 1 && part[0] == '.') continue;
        if (n == 2 && part[0] == '.' && part[1] == '.') {
            while (at.n != 0 && done[--at.n] != '/') { }
            done[at.n] = 0;
            continue;
        }
        const okl_uptr above = at.n;
        at.add("/", 1);
        at.add(part, n);
        if (!at.whole) return kMore;
        if (ends && how == last::kept && !directory_at_last) break;

        // Is it a link? Where something is given to the program it is none.
        okl_u64 h = 0;
        if (!ends && seen(h = number_of(done, at.n))) continue;
        const grant* const g = of(done, at.n);
        if (g != nullptr && g->n == at.n) continue;
        const char* const told_of_it = of_a_process(done, at.n);
        bool of_another = false;
        if (told_of_it != nullptr) {
            // Where a process is, and what a descriptor is of: links that say a name outside, or none (a pipe). At the end the kernel
            // follows them; on the way it is the program's name that goes on.
            const okl_uptr n = length(told_of_it);
            if (equal(told_of_it, "root")) { at.n = 0; done[0] = 0; continue; }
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
            at.add(rest, length(rest));
            if (!at.whole) return kMore;
            return outside(done, at.n, out);
        }
        if (++links > 40) return -e_loop;
        if (static_cast<okl_uptr>(r) >= sizeof target) return kMore;
        // The program that runs is this one's to name: the kernel knows the loader.
        if (told_of_it != nullptr && equal(told_of_it, "exe")) {
            const okl_long self = ask(nr_getpid);
            char mine[32];
            text(mine, sizeof mine) << "/proc/" << static_cast<okl_u64>(self) << "/";
            if (begins(done, at.n, mine, length(mine) - 1)) {
                r = static_cast<okl_long>(length(g_program));
                if (static_cast<okl_uptr>(r) >= sizeof target) return kMore;
                copy(target, g_program, static_cast<okl_uptr>(r));
            }
        }
        if (of_another) {
            char named[Room];
            target[r] = 0;
            copy(named, target, static_cast<okl_uptr>(r) + 1);
            if (named[0] != '/') return -e_notdir;
            if (r = told(named, target, sizeof target); failed(r)) return r == -e_range ? kMore : r;
        }
        if (!before(target, static_cast<okl_uptr>(r))) return kMore;
        at.n = target[0] == '/' ? 0 : above;
        done[at.n] = 0;
    }
    if (directory_at_last && at.n != 0) at.add("/", 1);
    if (!at.whole) return kMore;
    return outside(done, at.n, out);
}

}  // namespace

okl_long find(okl_long beneath, const char* name, last how, place& out) {
    okl_long r = search<512>(beneath, name, how, out);
    if (r == kMore) r = search<kName>(beneath, name, how, out);
    return r == kMore ? -e_nametoolong : r;
}

}  // namespace okl::lnx
#endif
