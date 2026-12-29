// How a call comes here without a signal (direct.h).
//
// ON aarch64 the instruction is four bytes, and so is a jump. It reaches 128 MiB, so what it jumps to is laid near.
//
// ON x86_64 it is two bytes. Where `mov $number, %eax' stands before it, which is so in every C library, that is replaced, and the
// instruction itself stays: whoever is between the two at that moment, or jumps there, comes by the signal.
//
// WHAT IS WRITTEN IS NEVER WRITTEN WHERE IT RUNS: a page is copied, changed, made executable and moved over the one it replaces. No
// page can be written and run at once, no thread sees half of a change, and Android forbids changing a file's page in place.
//
// A SIGNAL OF THE PROGRAM'S MAY COME while its call is answered here, and its handler finds the registers as they are then. A program of Go
// has the routine that runs in x28, always, and its handler reads it: on aarch64 a loader is compiled without that register
// (`-ffixed-x28').
//
// THIS UNIT USES NO REGISTER OF THE VECTOR UNIT (mcpp.toml, `-mgeneral-regs-only'): some of it runs before those are kept.
#if defined(OKL_LINUX_PROGRAMS)
#include "direct.h"
#include "numbers.h"

namespace okl { okl_ulong auxval(okl_ulong key); }

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

// --- the stacks ----------------------------------------------------------------------------

constexpr okl_uptr kStacks = 256, kStackBytes = 96 * 1024;
okl_uptr g_stacks = 0;
int      g_taken[kStacks];

okl_uptr of_this_thread() {
    okl_uptr t;
#if defined(__x86_64__)
    __asm__("lea (%%rsp),%0" : "=r"(t));
    t >>= 16;
#else
    __asm__("mrs %0,tpidr_el0" : "=r"(t));
    t >>= 8;
#endif
    return t ^ (t >> 8);
}

// --- the program's signal stacks -----------------------------------------------------------

constexpr okl_uptr kRanges = 128;
struct range { okl_uptr from, to; };
range    g_range[kRanges];
okl_uptr g_ranges = 0;       // how many of them were ever used
bool     g_more = false;     // there are more: no call comes without a signal

bool on_a_signal_stack(okl_uptr at) {
    if (__atomic_load_n(&g_more, __ATOMIC_RELAXED)) return true;
    const okl_uptr n = __atomic_load_n(&g_ranges, __ATOMIC_ACQUIRE);
    for (okl_uptr i = 0; i < n; ++i)
        if (at > __atomic_load_n(&g_range[i].from, __ATOMIC_RELAXED) && at <= __atomic_load_n(&g_range[i].to, __ATOMIC_RELAXED)) return true;
    return false;
}

// --- which calls ---------------------------------------------------------------------------

constexpr okl_uptr kNumbers = 512;
struct set {
    okl_u64 word[kNumbers / 64]{};
    constexpr set() {
        constexpr okl_long all[] = {
            c_openat, c_newfstatat, c_statx, c_faccessat, c_faccessat2, c_readlinkat, c_execve, c_getcwd, c_chdir, c_unlinkat, c_mkdirat,
            c_mknodat, c_renameat, c_renameat2, c_linkat, c_symlinkat, c_fchmodat, c_fchmodat2, c_fchownat, c_utimensat, c_truncate, c_statfs,
            c_getxattr, c_lgetxattr, c_listxattr, c_llistxattr, c_setxattr, c_lsetxattr, c_removexattr, c_lremovexattr, c_inotify_add_watch,
            c_connect, c_bind, c_execveat, c_name_to_handle_at, c_rt_sigaction, c_rt_sigprocmask, c_rt_sigsuspend, c_openat2, c_clone3,
            c_io_uring_setup, c_sigaltstack, c_ppoll, c_epoll_pwait, c_epoll_pwait2, c_pselect6, c_sendto, c_close, c_dup3, c_close_range,
#if defined(__x86_64__)
            c_open, c_stat, c_lstat, c_access, c_readlink, c_creat, c_rename, c_mkdir, c_rmdir, c_link, c_unlink, c_symlink, c_chmod,
            c_chown, c_lchown, c_utime, c_utimes, c_futimesat, c_mknod, c_dup2,
#endif
        };
        for (const okl_long n : all) word[n / 64] |= okl_u64{1} << (n % 64);
    }
};
constexpr set kAnswered;

// --- the pages that are replaced -----------------------------------------------------------

extern "C" [[gnu::visibility("hidden")]] void okl_lnx_enter();

constexpr okl_uptr kPart = 64;       // of one place: what it jumps to
struct near { okl_uptr at, used; };  // a page of them
near     g_near[64];
okl_uptr g_nears = 0;
okl_uptr g_page = 0;
int      g_changing = 0;             // one at a time; whoever comes meanwhile goes on by the signal

struct counted { okl_uptr after; okl_u32 times; };
counted g_counted[256];

void put(char* to, const void* from, okl_uptr n) { for (okl_uptr i = 0; i < n; ++i) to[i] = static_cast<const char*>(from)[i]; }

#if defined(__x86_64__)
constexpr okl_uptr kReach = okl_uptr{1} << 30;
void seen_by_instructions(char*, okl_uptr) {}
// Where the change begins; 0: this place is left as it is.
okl_uptr begins(okl_uptr after, okl_long n) {
    const auto* const s = reinterpret_cast<const unsigned char*>(after - 7);
    if ((after - 7) / g_page != (after - 1) / g_page || s[5] != 0x0f || s[6] != 0x05 || s[0] != 0xb8) return 0;
    const int number = s[1] | s[2] << 8 | s[3] << 16 | s[4] << 24;
    return number == n ? after - 7 : 0;
}
void jump(char* to, okl_uptr from, okl_uptr there) {
    const int by = static_cast<int>(there - (from + 5));
    to[0] = static_cast<char>(0xe9);
    put(to + 1, &by, 4);
}
//  0  mov $n,%eax   5  movabs $okl_lnx_enter,%r11   15  lea 25(here),%rcx   22  jmp *%r11   25  syscall   27  jmp after
void part(char* to, okl_uptr at, okl_uptr after, okl_long n) {
    const int number = static_cast<int>(n), three = 3;
    const okl_uptr enter = reinterpret_cast<okl_uptr>(&okl_lnx_enter);
    put(to, "\xb8", 1); put(to + 1, &number, 4);
    put(to + 5, "\x49\xbb", 2); put(to + 7, &enter, 8);
    put(to + 15, "\x48\x8d\x0d", 3); put(to + 18, &three, 4);
    put(to + 22, "\x41\xff\xe3", 3);
    put(to + 25, "\x0f\x05", 2);
    jump(to + 27, at + 27, after);
}
#else
constexpr okl_uptr kReach = okl_uptr{120} << 20;
void seen_by_instructions(char* at, okl_uptr n) {
    okl_u64 kind;
    __asm__("mrs %0,ctr_el0" : "=r"(kind));
    const okl_uptr data = okl_uptr{4} << ((kind >> 16) & 15), code = okl_uptr{4} << (kind & 15), from = reinterpret_cast<okl_uptr>(at), to = from + n;
    if (!(kind >> 28 & 1)) for (okl_uptr p = from & ~(data - 1); p < to; p += data) __asm__ __volatile__("dc cvau,%0" : : "r"(p) : "memory");
    __asm__ __volatile__("dsb ish" : : : "memory");
    if (!(kind >> 29 & 1)) for (okl_uptr p = from & ~(code - 1); p < to; p += code) __asm__ __volatile__("ic ivau,%0" : : "r"(p) : "memory");
    __asm__ __volatile__("dsb ish\n isb" : : : "memory");
}
okl_uptr begins(okl_uptr after, okl_long) { return *reinterpret_cast<const okl_u32*>(after - 4) == 0xd4000001u ? after - 4 : 0; }
okl_u32 branch(okl_uptr from, okl_uptr there) { return 0x14000000u | (static_cast<okl_u32>(static_cast<okl_long>(there - from) >> 2) & 0x03ffffffu); }
void jump(char* to, okl_uptr from, okl_uptr there) { const okl_u32 b = branch(from, there); put(to, &b, 4); }
void part(char* to, okl_uptr at, okl_uptr after, okl_long) {
    const okl_u32 code[12] = {
        0xd10083ff,               // sub sp,sp,#32
        0xa9007bfd,               // stp x29,x30,[sp]
        0x5800015e,               // ldr x30,48(here)
        0xd63f03c0,               // blr x30
        0xa9407bfd,               // ldp x29,x30,[sp]        answered: the result is in x0
        0x910083ff,               // add sp,sp,#32
        branch(at + 24, after),
        0xa9407bfd,               // ldp x29,x30,[sp]        not to be answered here: as the program asked it
        0x910083ff,               // add sp,sp,#32
        0xd4000001,               // svc #0
        branch(at + 40, after),
        0xd503201f,               // nop
    };
    const okl_uptr enter = reinterpret_cast<okl_uptr>(&okl_lnx_enter);
    put(to, code, sizeof code);
    put(to + 48, &enter, 8);
}
#endif

okl_uptr apart(okl_uptr a, okl_uptr b) { return a > b ? a - b : b - a; }

// A page for the parts of places near `at' that has room for one more.
near* near_to(okl_uptr at) {
    for (okl_uptr i = 0; i < g_nears; ++i) if (apart(g_near[i].at, at) < kReach && g_near[i].used + kPart <= g_page) return &g_near[i];
    if (g_nears == sizeof g_near / sizeof g_near[0]) return nullptr;
    // Where the kernel lays things by itself is near the program's libraries; for what is laid elsewhere some places are tried.
    const okl_uptr here = at & ~(g_page - 1);
    for (int k = 0; k < 9; ++k) {
        const okl_uptr by = static_cast<okl_uptr>((k + 1) / 2) * (kReach / 5);
        const okl_uptr hint = k == 0 ? 0 : k % 2 != 0 ? here + by : here > by ? here - by : 0;
        if (k != 0 && hint == 0) continue;
        const okl_long r = mmap(static_cast<okl_long>(hint), static_cast<okl_long>(g_page), prot_read, map_private | map_anonymous, -1, 0);
        if (failed(r)) return nullptr;
        if (apart(static_cast<okl_uptr>(r), at) < kReach) {
            g_near[g_nears] = { static_cast<okl_uptr>(r), 0 };
            return &g_near[g_nears++];
        }
        sys(nr_munmap, r, static_cast<okl_long>(g_page));
    }
    return nullptr;
}

void change(okl_uptr after, okl_long n) {
    const okl_uptr from = begins(after, n);
    if (from == 0) return;
    near* const p = near_to(from);
    if (p == nullptr) return;
    const okl_uptr page = from & ~(g_page - 1), at = p->at + p->used;
    const okl_long made = mmap(0, static_cast<okl_long>(2 * g_page), prot_read | prot_write, map_private | map_anonymous, -1, 0);
    if (failed(made)) return;
    char* const parts = reinterpret_cast<char*>(made);
    char* const code = parts + g_page;
    __builtin_memcpy(parts, reinterpret_cast<const void*>(p->at), p->used);
    part(parts + p->used, at, after, n);
    for (okl_uptr i = 0; i < g_page / sizeof(okl_uptr); ++i) reinterpret_cast<okl_uptr*>(code)[i] = reinterpret_cast<const okl_uptr*>(page)[i];
    jump(code + (from - page), from, at);
    seen_by_instructions(parts, 2 * g_page);
    constexpr okl_long kOver = 3;    // MREMAP_MAYMOVE | MREMAP_FIXED
    if (failed(sys(nr_mprotect, made, static_cast<okl_long>(2 * g_page), prot_read | prot_exec))
        || failed(sys(c_mremap, as(parts), static_cast<okl_long>(g_page), static_cast<okl_long>(g_page), kOver, static_cast<okl_long>(p->at)))) {
        sys(nr_munmap, made, static_cast<okl_long>(2 * g_page));
        return;
    }
    p->used += kPart;
    if (failed(sys(c_mremap, as(code), static_cast<okl_long>(g_page), static_cast<okl_long>(g_page), kOver, static_cast<okl_long>(page))))
        sys(nr_munmap, as(code), static_cast<okl_long>(g_page));
}

}  // namespace

bool make_stacks() {
    g_page = auxval(6 /* AT_PAGESZ */);
    const okl_long r = mmap(0, static_cast<okl_long>(kStacks * kStackBytes), prot_read | prot_write, map_private | map_anonymous | map_noreserve, -1, 0);
    if (!failed(r)) g_stacks = static_cast<okl_uptr>(r);
    return g_stacks != 0;
}
okl_uptr take_stack() {
    if (g_stacks == 0) return 0;
    // From one that is this thread's as a rule, so that it finds it warm and others find another.
    const okl_uptr first = of_this_thread();
    for (okl_uptr k = 0; k < kStacks; ++k) {
        const okl_uptr i = (first + k) % kStacks;
        if (__atomic_load_n(&g_taken[i], __ATOMIC_RELAXED) == 0 && __atomic_exchange_n(&g_taken[i], 1, __ATOMIC_ACQUIRE) == 0) return g_stacks + (i + 1) * kStackBytes;
    }
    return 0;
}
void give_stack(okl_uptr end) { __atomic_store_n(&g_taken[(end - g_stacks) / kStackBytes - 1], 0, __ATOMIC_RELEASE); }
int* taken_mark(const void* here) {
    const auto at = reinterpret_cast<okl_uptr>(here);
    return g_stacks != 0 && at >= g_stacks && at < g_stacks + kStacks * kStackBytes ? &g_taken[(at - g_stacks) / kStackBytes] : nullptr;
}

void signal_stack(okl_uptr at, okl_uptr bytes, bool is) {
    if (bytes == 0) return;
    const okl_uptr n = __atomic_load_n(&g_ranges, __ATOMIC_ACQUIRE);
    if (!is) {
        for (okl_uptr i = 0; i < n; ++i)
            if (g_range[i].from == at && g_range[i].to == at + bytes) __atomic_store_n(&g_range[i].to, 0, __ATOMIC_RELAXED), __atomic_store_n(&g_range[i].from, 0, __ATOMIC_RELEASE);
        return;
    }
    for (okl_uptr i = 0; i < n; ++i) if (g_range[i].from == at && g_range[i].to == at + bytes) return;
    for (okl_uptr i = 0; i < kRanges; ++i) {
        okl_uptr none = 0;
        if (!__atomic_compare_exchange_n(&g_range[i].from, &none, at, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
        __atomic_store_n(&g_range[i].to, at + bytes, __ATOMIC_RELEASE);
        for (okl_uptr m = __atomic_load_n(&g_ranges, __ATOMIC_ACQUIRE); m <= i;)
            if (__atomic_compare_exchange_n(&g_ranges, &m, i + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) break;
        return;
    }
    __atomic_store_n(&g_more, true, __ATOMIC_RELEASE);
}

bool answered_here(okl_ulong n) { return n < kNumbers && (kAnswered.word[n / 64] >> (n % 64) & 1) != 0; }

void again(okl_uptr after, okl_long n) {
    if (g_page == 0 || !answered_here(static_cast<okl_ulong>(n))) return;
    counted& c = g_counted[(after >> 1 ^ after >> 9) % 256];
    if (__atomic_load_n(&c.after, __ATOMIC_RELAXED) != after) {
        __atomic_store_n(&c.times, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&c.after, after, __ATOMIC_RELAXED);
        return;
    }
    if (__atomic_add_fetch(&c.times, 1, __ATOMIC_RELAXED) != 3) return;
    for (okl_uptr i = 0; i < g_nears; ++i) if (after >= g_near[i].at && after < g_near[i].at + g_page) return;
    if (__atomic_exchange_n(&g_changing, 1, __ATOMIC_ACQUIRE) != 0) { __atomic_store_n(&c.times, 1, __ATOMIC_RELAXED); return; }
    change(after, n);
    __atomic_store_n(&g_changing, 0, __ATOMIC_RELEASE);
}

// --- a call that comes ---------------------------------------------------------------------

// Before anything of the program's but its general registers is kept. The stack this call is answered on; 0: it is to be asked as it is.
extern "C" [[gnu::visibility("hidden")]] okl_uptr okl_lnx_where(okl_ulong n, okl_uptr stack) {
    return !answered_here(n) || on_a_signal_stack(stack) ? 0 : take_stack();
}
extern "C" [[gnu::visibility("hidden")]] void okl_lnx_give(okl_uptr end) { give_stack(end); }

}  // namespace okl::lnx
#endif
