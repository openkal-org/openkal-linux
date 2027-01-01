// Files whose calls are replaced already (ready.h).
//
// A program that ends soon asks from many places once or twice, and pays for a signal each time: twenty of them for the smallest one that
// is linked with a C library. All of these places are in two files, the loader and the C library, and those are the same for every program
// of a start. So the executable part of such a file is copied into the file that all of them hold (names.h), its calls are replaced there
// as direct.cpp replaces one, and it is mapped in the place of the original.
//
// WHERE WHAT THEY JUMP TO GOES has to be the same in every program, for the copy is shared. Behind a file that this image lays out there is
// room for it. In a library it is laid between the executable part and the next, where files for aarch64 have some 64 KiB of nothing; where
// there is too little it goes behind the library, for its loader first maps the whole of it, and is given so much more (`mapped').
//
// WHAT IS NO INSTRUCTION is not touched: only sections are looked through that a file says are to be executed.
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "ready.h"
#include "direct.h"
#include "file.h"
#include "numbers.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr okl_u32 kNew = 0, kCounted = 1, kMaking = 2, kReady = 3, kLeft = 4;
// From which time on it is worth it: a copy of a megabyte costs as much as some five programs save by it.
constexpr okl_u32 often(okl_u64 bytes) { return 3 + static_cast<okl_u32>(bytes >> 18); }
constexpr okl_uptr kMost = okl_uptr{8} << 20;         // a longer one is left as it is: a copy of it would be paid for by the first program

struct section { okl_u32 name, type; okl_u64 flags, address, offset, bytes; okl_u32 link, info; okl_u64 align, entry; };
constexpr okl_u64 kExecuted = 4;
constexpr okl_u32 kWithBits = 1;

// The next instruction from `s' on that asks the kernel; `end': there is none. Few are, and so eight bytes are looked at together for one
// that only such an instruction has, or few others do.
#if defined(__x86_64__)
constexpr okl_uptr kCall = 2;
const unsigned char* next_call(const unsigned char* s, const unsigned char* end) {
    constexpr okl_u64 ones = 0x0101010101010101u, tops = ones << 7;
    while (s + 1 < end) {
        okl_u64 w = 0;
        if (s + 8 <= end && (__builtin_memcpy(&w, s, 8), w ^= 0x0f * ones, ((w - ones) & ~w & tops) == 0)) { s += 8; continue; }
        for (const unsigned char* const to = s + 8; s < to && s + 1 < end; ++s) if (s[0] == 0x0f && s[1] == 0x05) return s;
    }
    return end;
}
#else
constexpr okl_uptr kCall = 4;
const unsigned char* next_call(const unsigned char* s, const unsigned char* end) {
    for (; s + 4 <= end; s += 4) if (*reinterpret_cast<const okl_u32*>(s) == 0xd4000001u) return s;
    return end;
}
#endif
// Whether it is replaced: what is always the kernel's to answer is left. A library's own memory is; a loader maps files.
bool wanted(okl_long n, bool loader) {
    if (n < 0) return true;
    return answered_here(static_cast<okl_ulong>(n)) && (loader || (n != c_mmap && n != c_mprotect && n != c_munmap));
}

struct gone { okl_long at; okl_uptr bytes; ~gone() { if (!failed(at)) ask(nr_munmap, at, static_cast<okl_long>(bytes)); } };

// False: it is left as it is.
bool make(okl_long file, bool laid_here, prepared& out) {
    const okl_uptr page = page_size();
    beginning b;
    const part* const all = failed(b.read(file)) ? nullptr : b.parts(file);
    if (all == nullptr) return false;
    const header& h = b.head();
    const part* code = nullptr;
    bool first = true;    // the executable part is, and so its loader maps it as long as the whole
    okl_uptr end = 0, next = ~okl_uptr{0};
    for (int i = 0; i < h.part_count; ++i) {
        const part& p = all[i];
        if (p.type != kLoaded) continue;
        if ((p.flags & 1) != 0) { if (code != nullptr) return false; code = &p; }
        else if (code == nullptr) first = false;
        if (code != nullptr && &p != code && p.at < next) next = p.at & ~static_cast<okl_u64>(page - 1);
        if (p.at + p.in_memory > end) end = (p.at + p.in_memory + page - 1) & ~static_cast<okl_u64>(page - 1);
    }
    if (code == nullptr || code->in_file != code->in_memory || h.section_size != sizeof(section) || h.section_count == 0) return false;
    const okl_uptr before = code->at & (page - 1), bytes = (code->in_file + before + page - 1) & ~(page - 1), from = code->offset - before, start = code->at - before;
    if (bytes > kMost) return false;

    const gone text{ kmmap(0, static_cast<okl_long>(bytes), prot_read, map_private, file, static_cast<okl_i64>(from)), bytes };
    const okl_uptr list_from = h.sections & ~static_cast<okl_u64>(page - 1), list_bytes = h.sections - list_from + h.section_count * sizeof(section);
    const gone list{ kmmap(0, static_cast<okl_long>(list_bytes), prot_read, map_private, file, static_cast<okl_i64>(list_from)), list_bytes };
    if (failed(text.at) || failed(list.at)) return false;
    const auto* const sections = reinterpret_cast<const section*>(list.at + static_cast<okl_long>(h.sections - list_from));

    const auto each = [&](const auto& found) {
        const auto* const bits = reinterpret_cast<const unsigned char*>(text.at);
        for (int i = 0; i < h.section_count; ++i) {
            const section& s = sections[i];
            if (s.type != kWithBits || (s.flags & kExecuted) == 0 || s.offset < from || s.offset + s.bytes > from + before + code->in_file) continue;
            const unsigned char *const first = bits + (s.offset - from), *const last = first + s.bytes;
            for (const unsigned char* at = first; (at = next_call(at, last)) != last;) {
                at += kCall;
                if (const spot it = spot_of(at, first); it.at != nullptr && wanted(it.n, laid_here)) found(it, static_cast<okl_uptr>(at - bits));
            }
        }
    };
    okl_uptr count = 0;
    each([&](const spot&, okl_uptr) { ++count; });
    if (count == 0) return false;
    const okl_uptr parts = (count * kPart + page - 1) & ~(page - 1);
    const bool behind = laid_here || !first || start + bytes + parts > next;
    const okl_uptr near = behind ? end - start : bytes;
    if (near + parts > kFurthest) return false;

    book& all_of_it = shared();
    const okl_uptr at = (__atomic_load_n(&all_of_it.end, __ATOMIC_ACQUIRE) + page - 1) & ~(page - 1);
    if (failed(ask(nr_ftruncate, all_of_it.kept, static_cast<okl_long>(at + bytes + parts)))) return false;
    const gone made{ kmmap(0, static_cast<okl_long>(bytes + parts), prot_read | prot_write, map_shared, all_of_it.kept, static_cast<okl_i64>(at)), bytes + parts };
    if (failed(made.at)) return false;
    char* const to = reinterpret_cast<char*>(made.at);
    // The file ends within its last page, and what is behind it there reads as nothing.
    __builtin_memcpy(to, reinterpret_cast<const void*>(text.at), bytes);
    okl_uptr used = 0;
    each([&](const spot& it, okl_uptr after) {
        const okl_uptr where = static_cast<okl_uptr>(it.at - reinterpret_cast<const unsigned char*>(text.at));
        write_part(to + bytes + used, near + used, after, it);
        write_jump(to + where, where, near + used);
        used += kPart;
    });
    seen_by_instructions(to, bytes + parts);
    out.is = { from, bytes, static_cast<okl_long>(at), parts, near, behind };
    __atomic_store_n(&all_of_it.end, at + bytes + parts, __ATOMIC_RELEASE);
    return true;
}

// The number of a file; -1: it is not known, and, where it is to be `counted', there is no more room.
int number_of(const kstat& st, bool counted) {
    book& b = shared();
    const okl_u64 changed = static_cast<okl_u64>(st.ctime_sec) * 1000000000u + static_cast<okl_u64>(st.ctime_nsec);
    for (okl_u32 i = 0; i < kPrepared; ++i) {
        prepared& p = b.files[i];
        okl_u64 none = 0;
        const okl_u64 id = static_cast<okl_u64>(st.ino) | okl_u64{1} << 63;
        // Whoever takes the place writes the rest of it; one that is read before that is taken for another, and comes the next time.
        if (!counted) none = __atomic_load_n(&p.node, __ATOMIC_ACQUIRE);
        else if (__atomic_compare_exchange_n(&p.node, &none, id, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            p.device = static_cast<okl_u64>(st.dev), p.size = static_cast<okl_u64>(st.size), p.changed = changed;
            __atomic_store_n(&p.state, kCounted, __ATOMIC_RELEASE);
            return static_cast<int>(i);
        }
        if (none == 0) return -1;
        if (none == id && __atomic_load_n(&p.state, __ATOMIC_ACQUIRE) != kNew && p.device == static_cast<okl_u64>(st.dev) && p.size == static_cast<okl_u64>(st.size) && p.changed == changed)
            return static_cast<int>(i);
    }
    return -1;
}

int is_ready(okl_long file, const kstat& st, bool laid_here) {
    const int i = number_of(st, true);
    if (i < 0) return -1;
    prepared& p = shared().files[i];
    const okl_u32 state = __atomic_load_n(&p.state, __ATOMIC_ACQUIRE);
    if (state == kReady) return p.laid_here == laid_here ? i : -1;
    if (state != kCounted || __atomic_add_fetch(&p.met, 1, __ATOMIC_RELAXED) < often(p.size)) return -1;
    // One is made at a time; whoever comes meanwhile goes on without.
    if (__atomic_exchange_n(&shared().making, 1, __ATOMIC_ACQUIRE) != 0) return -1;
    okl_u32 counted = kCounted;
    if (__atomic_compare_exchange_n(&p.state, &counted, kMaking, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        p.laid_here = laid_here;
        __atomic_store_n(&p.state, make(file, laid_here, p) ? kReady : kLeft, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&shared().making, 0, __ATOMIC_RELEASE);
    return __atomic_load_n(&p.state, __ATOMIC_ACQUIRE) == kReady ? i : -1;
}

// Where what a library's calls jump to lies in this program. `library': the one it lies behind, which the loader takes away without it; 0
// where it lies within one.
struct laid_parts { okl_uptr at, bytes, library; };
constexpr okl_uptr kLaid = 64;
laid_parts g_laid[kLaid];    // one that is not used has no bytes
okl_uptr   g_count = 0;      // how many were ever used

laid_parts* laid_at(okl_uptr at) {
    const okl_uptr n = __atomic_load_n(&g_count, __ATOMIC_ACQUIRE);
    for (okl_uptr k = 0; k < n && k < kLaid; ++k) if (__atomic_load_n(&g_laid[k].bytes, __ATOMIC_ACQUIRE) != 0 && g_laid[k].at == at) return &g_laid[k];
    return nullptr;
}
// Something else is mapped there now, or nothing.
void forget(okl_uptr from, okl_uptr bytes) {
    const okl_uptr n = __atomic_load_n(&g_count, __ATOMIC_ACQUIRE);
    for (okl_uptr k = 0; k < n && k < kLaid; ++k) if (g_laid[k].at < from + bytes && from < g_laid[k].at + g_laid[k].bytes) __atomic_store_n(&g_laid[k].bytes, 0, __ATOMIC_RELEASE);
}
bool remember(const laid_parts& parts) {
    for (okl_uptr k = 0; k < kLaid; ++k) {
        okl_uptr none = 0;
        if (!__atomic_compare_exchange_n(&g_laid[k].bytes, &none, parts.bytes, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        __atomic_store_n(&g_laid[k].library, parts.library, __ATOMIC_RELAXED);
        __atomic_store_n(&g_laid[k].at, parts.at, __ATOMIC_RELEASE);
        for (okl_uptr m = __atomic_load_n(&g_count, __ATOMIC_ACQUIRE); m <= k;)
            if (__atomic_compare_exchange_n(&g_count, &m, k + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
        return true;
    }
    return false;
}
okl_uptr whole_pages(okl_long bytes) { return (static_cast<okl_uptr>(bytes) + page_size() - 1) & ~(page_size() - 1); }

}  // namespace

int ready(okl_long file, const kstat& st) { return is_ready(file, st, true); }
const replaced& of_ready(int number) { return shared().files[number].is; }

okl_long mapped(okl_long* x) {
    const int file = static_cast<int>(x[4]);
    const bool of_a_file = (x[3] & map_private) != 0 && (x[3] & map_anonymous) == 0 && file >= 0;
    const bool begins = of_a_file && x[0] == 0 && x[5] == 0, code = of_a_file && (x[2] & (prot_exec | prot_write)) == prot_exec;
    const okl_uptr whole = whole_pages(x[1]);
    kstat st{};
    const bool plain = (begins || code) && !failed(kfstat(file, &st)) && (st.mode & 0170000) == 0100000;
    // A LIBRARY IS MAPPED WHOLE FIRST, wherever the kernel has room for it, and its parts over that. What its calls jump to goes behind it
    // where that is so, and as much more is asked for.
    if (const int i = begins && plain ? number_of(st, false) : -1; i >= 0) {
        const prepared& p = shared().files[i];
        if (__atomic_load_n(&p.state, __ATOMIC_ACQUIRE) == kReady && !p.laid_here && p.is.behind) {
            const okl_uptr more = p.is.parts;
            if (const okl_long r = ask(c_mmap, 0, static_cast<okl_long>(whole + more), x[2], x[3], x[4], 0); !failed(r)) {
                const okl_uptr at = static_cast<okl_uptr>(r);
                forget(at, whole + more);
                if (!remember({ at + whole, more, at })) ask(c_munmap, r + static_cast<okl_long>(whole), static_cast<okl_long>(more));
                return r;
            }
        }
    }
    const int i = code && plain ? is_ready(file, st, false) : -1;
    const replaced* const it = i >= 0 && static_cast<okl_uptr>(x[5]) == of_ready(i).from ? &of_ready(i) : nullptr;
    const auto over = [&](okl_uptr at, okl_uptr bytes, okl_long prot, okl_uptr from) {
        return !failed(kmmap(static_cast<okl_long>(at), static_cast<okl_long>(bytes), prot, map_private | map_fixed, shared().kept, it->at + static_cast<okl_long>(from)));
    };
    // Its place is known, and there is room behind the library.
    if (it != nullptr && it->behind && (x[3] & map_fixed) != 0 && whole == it->bytes) {
        const okl_uptr at = static_cast<okl_uptr>(x[0]);
        const laid_parts* const room = laid_at(at + it->near);
        if (room != nullptr && room->bytes == it->parts && over(room->at, it->parts, prot_read | prot_exec, it->bytes) && over(at, it->bytes, x[2], 0)) return x[0];
    }
    const okl_long r = ask(c_mmap, x[0], x[1], x[2], x[3], x[4], x[5]);
    if (failed(r)) return r;
    const okl_uptr at = static_cast<okl_uptr>(r);
    forget(at, whole);
    // Or behind this part, as the loader of a C library maps one whose first part that is.
    if (it != nullptr && !it->behind && static_cast<okl_uptr>(x[1]) >= it->near + it->parts && remember({ at + it->near, it->parts, 0 }) && over(at + it->near, it->parts, prot_read | prot_exec, it->bytes))
        over(at, it->bytes, x[2], 0);    // or it stays the file's
    return r;
}

okl_long unmapped(okl_long* x) {
    const okl_uptr from = static_cast<okl_uptr>(x[0]);
    okl_uptr bytes = whole_pages(x[1]);
    if (const laid_parts* const behind = laid_at(from + bytes); behind != nullptr && behind->library == from) bytes += behind->bytes;
    else bytes = static_cast<okl_uptr>(x[1]);
    const okl_long r = ask(c_munmap, x[0], static_cast<okl_long>(bytes));
    if (!failed(r)) forget(from, whole_pages(static_cast<okl_long>(bytes)));
    return r;
}

okl_long forbidden(okl_long* x) {
    if (x[2] != prot_none) return ask(c_mprotect, x[0], x[1], x[2]);
    okl_uptr from = static_cast<okl_uptr>(x[0]);
    const okl_uptr to = from + static_cast<okl_uptr>(x[1]);
    const okl_uptr n = __atomic_load_n(&g_count, __ATOMIC_ACQUIRE);
    for (okl_uptr i = 0; i < n && i < kLaid; ++i) {
        const laid_parts& p = g_laid[i];
        if (p.bytes == 0 || p.at < from || p.at + p.bytes > to) continue;
        if (p.at > from) if (const okl_long r = ask(c_mprotect, static_cast<okl_long>(from), static_cast<okl_long>(p.at - from), prot_none); failed(r)) return r;
        from = p.at + p.bytes;
    }
    return from < to ? ask(c_mprotect, static_cast<okl_long>(from), static_cast<okl_long>(to - from), prot_none) : 0;
}

}  // namespace okl::lnx
#endif
