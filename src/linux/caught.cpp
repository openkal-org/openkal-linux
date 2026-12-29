// How a call that carries a name comes here (program.h).
//
// A FILTER of the program's own raises a signal, SIGSYS, at each of these calls that was not made in this image. It is told by where
// the instruction lies: this image is laid at a place of its own. The filter is handed on by every start and cannot be taken back; it
// is put on once.
//
// THE SIGNAL IS ANSWERED ON A STACK OF THIS IMAGE'S. What the program has for its signals may be 8 KiB, and a Go routine's stack less;
// a name alone is 4. The stacks are taken and given back without a lock, for an answer may be interrupted by a signal of the program's
// whose handler asks for a name in turn.
//
// THE PROGRAM'S OTHER SIGNALS ARE HELD MEANWHILE, but where the call may wait: a wait ends by them.
//
// NO SIGNAL IS LAID OVER THIS ONE. The kernel lays the next at the top of the program's own signal stack, for the answer is on none of
// it: where this signal lies there, the kernel is shown the part beneath it (`beneath_this'), and what it was shown before again as this
// signal ends. The next one may be of a call made here that the system refuses.
//
// WHAT THE SYSTEM REFUSES of the program comes the same way, and is answered as a call that is not there. So does what it refuses of
// this image (refused.cpp).
#if defined(OKL_LINUX_PROGRAMS)
#include "numbers.h"
#include "program.h"

extern "C" [[gnu::visibility("hidden")]] const unsigned char __executable_start[], etext[];

namespace okl::lnx {
namespace {

constexpr int kSigsys = 31, kByAFilter = 1 /* SYS_SECCOMP */;

// --- the filter ----------------------------------------------------------------------------

struct step { unsigned short code; unsigned char yes, no; unsigned k; };
constexpr unsigned short kLoad = 0x20, kIs = 0x15, kFrom = 0x35, kEnd = 0x06;    // BPF: a word at `k'; ==; >=; the answer `k'
constexpr unsigned kAllow = 0x7fff0000, kTrap = 0x00030000;
constexpr unsigned kNumber = 0, kMachine = 4, kPlace = 8, kArgument = 16;
#if defined(__x86_64__)
constexpr unsigned kHere = 0xc000003e;
#else
constexpr unsigned kHere = 0xc00000b7;
#endif

constexpr okl_long kAlways[] = {
    c_openat, c_newfstatat, c_statx, c_faccessat, c_faccessat2, c_readlinkat, c_execve, c_getcwd, c_chdir, c_unlinkat, c_mkdirat, c_mknodat,
    c_renameat, c_renameat2, c_linkat, c_symlinkat, c_fchmodat, c_fchmodat2, c_fchownat, c_utimensat, c_truncate, c_statfs,
    c_getxattr, c_lgetxattr, c_listxattr, c_llistxattr, c_setxattr, c_lsetxattr, c_removexattr, c_lremovexattr, c_inotify_add_watch,
    c_connect, c_bind, c_execveat, c_name_to_handle_at, c_rt_sigaction, c_rt_sigprocmask, c_rt_sigsuspend, c_openat2, c_clone3, c_io_uring_setup,
#if defined(__x86_64__)
    c_open, c_stat, c_lstat, c_access, c_readlink, c_creat, c_rename, c_mkdir, c_rmdir, c_link, c_unlink, c_symlink, c_chmod, c_chown, c_lchown,
    c_utime, c_utimes, c_futimesat, c_mknod,
#endif
};
struct where { okl_long call; unsigned argument; };
// With something in an argument, and not else. The set of signals a wait holds; the name a message goes to.
constexpr where kWith[] = { { c_ppoll, 3 }, { c_epoll_pwait, 4 }, { c_epoll_pwait2, 4 }, { c_pselect6, 5 }, { c_sendto, 4 } };
// Of the descriptor that is kept.
constexpr where kKept[] = { { c_close, 0 }, { c_dup3, 1 },
#if defined(__x86_64__)
    { c_dup2, 1 },
#endif
};

struct filter {
    step at[256];
    int  n = 0;
    void add(unsigned short code, unsigned k, int yes = 0, int no = 0) { at[n++] = { code, static_cast<unsigned char>(yes), static_cast<unsigned char>(no), k }; }
};
// The answer's three steps stand behind the rest: allowed; whether it was made here, and then allowed or not.
int compose(filter& f, int kept) {
    const auto from = reinterpret_cast<okl_uptr>(__executable_start), to = reinterpret_cast<okl_uptr>(etext);
    const auto argument = [](unsigned i, bool high) { return kArgument + 8 * i + (high ? 4u : 0u); };
    // Twice: the first time says how long it is.
    int allowed = 0, asked = 0;
    for (int pass = 0; pass < 2; ++pass) {
        f.n = 0;
        const auto to_allowed = [&] { return pass == 0 ? 0 : allowed - f.n - 1; };
        const auto to_asked = [&] { return pass == 0 ? 0 : asked - f.n - 1; };
        f.add(kLoad, kMachine);
        f.add(kIs, kHere, 0, to_allowed());
        f.add(kLoad, kNumber);
        for (const auto& w : kKept) {
            f.add(kIs, static_cast<unsigned>(w.call), 0, 2);
            f.add(kLoad, argument(w.argument, false));
            f.add(kIs, static_cast<unsigned>(kept), to_asked(), to_allowed());
        }
        for (const auto& w : kWith) {
            f.add(kIs, static_cast<unsigned>(w.call), 0, 4);
            f.add(kLoad, argument(w.argument, false));
            f.add(kIs, 0, 0, to_asked());
            f.add(kLoad, argument(w.argument, true));
            f.add(kIs, 0, to_allowed(), to_asked());
        }
        // A range of descriptors that has the kept one in it.
        f.add(kIs, static_cast<unsigned>(c_close_range), 0, 4);
        f.add(kLoad, argument(0, false));
        f.add(kFrom, static_cast<unsigned>(kept) + 1, to_allowed(), 0);
        f.add(kLoad, argument(1, false));
        f.add(kFrom, static_cast<unsigned>(kept), to_asked(), to_allowed());
        for (const okl_long c : kAlways) f.add(kIs, static_cast<unsigned>(c), to_asked(), 0);
        allowed = f.n;
        f.add(kEnd, kAllow);
        asked = f.n;
        f.add(kLoad, kPlace + 4);
        f.add(kIs, static_cast<unsigned>(from >> 32), 0, 3);
        f.add(kLoad, kPlace);
        f.add(kFrom, static_cast<unsigned>(from), 0, 1);
        f.add(kFrom, static_cast<unsigned>(to), 0, 1);
        f.add(kEnd, kTrap);
        f.add(kEnd, kAllow);
    }
    return f.n;
}

// --- the stacks ----------------------------------------------------------------------------

constexpr okl_uptr kSeats = 256, kSeatBytes = 96 * 1024;
char* g_stacks = nullptr;
int   g_taken[kSeats];
okl_long g_process = 0;    // whose memory this was made for

// -1: none is free. A handler of the program's that left an answer by a jump has kept one.
int take() {
    if (g_stacks == nullptr) return -1;
    for (int again = 0; again < 64; ++again) {
        for (okl_uptr i = 0; i < kSeats; ++i)
            if (__atomic_load_n(&g_taken[i], __ATOMIC_RELAXED) == 0 && __atomic_exchange_n(&g_taken[i], 1, __ATOMIC_ACQUIRE) == 0) return static_cast<int>(i);
        sys(nr_sched_yield);
    }
    return -1;
}
void give(int seat) { __atomic_store_n(&g_taken[seat], 0, __ATOMIC_RELEASE); }

struct stack { void* at; int flags; okl_uptr size; };    // stack_t
constexpr int kOff = 2;                                  // SS_DISABLE

struct asked {
    okl_long  n;
    okl_long* x;
    ksigset*  mask;
    const stack* own;    // the program's signal stack
};

bool may_wait(okl_long n) {
    switch (n) {
        case c_openat: case c_connect: case c_sendto: case c_execve: case c_execveat: case c_rt_sigsuspend: case c_ppoll: case c_pselect6:
        case c_epoll_pwait: case c_epoll_pwait2: return true;
#if defined(__x86_64__)
        case c_open: case c_creat: return true;
#endif
        default: return false;
    }
}
// `a' lies in the frame that called: 1 KiB beneath it is more than that takes.
void beneath_this(const asked& a) {
    const auto here = reinterpret_cast<okl_uptr>(&a), from = reinterpret_cast<okl_uptr>(a.own->at);
    if ((a.own->flags & kOff) != 0 || here <= from || here >= from + a.own->size) return;
    stack left{ a.own->at, 0, here - from > 1024 ? (here - from - 1024) & ~okl_uptr{15} : 0 };
    if (!failed(sys(nr_sigaltstack, reinterpret_cast<okl_long>(&left), 0))) return;
    left.flags = kOff;    // too little for the kernel: on this stack then
    sys(nr_sigaltstack, reinterpret_cast<okl_long>(&left), 0);
}
okl_long answered(void* p) {
    const auto& a = *static_cast<asked*>(p);
    beneath_this(a);
    if (may_wait(a.n)) {
        const ksigset set = *a.mask & ~(ksigset{1} << (kSigsys - 1));
        sys(nr_rt_sigprocmask, 2 /* SIG_SETMASK */, reinterpret_cast<okl_long>(&set), 0, sizeof set);
    }
    return answer(a.n, a.x, a.mask);
}

// `does(with)' on another stack, which ends at `top'.
extern "C" okl_long okl_lnx_upon(void* top, okl_long (*does)(void*), void* with);
#if defined(__x86_64__)
__asm__(
".text\n.hidden okl_lnx_upon\n.globl okl_lnx_upon\n.type okl_lnx_upon,@function\n"
"okl_lnx_upon:\n"
"  push %rbp\n  mov %rsp,%rbp\n  mov %rdi,%rsp\n  mov %rsi,%rax\n  mov %rdx,%rdi\n  call *%rax\n  mov %rbp,%rsp\n  pop %rbp\n  ret\n"
".size okl_lnx_upon,.-okl_lnx_upon\n");
constexpr okl_uptr kResult = 144, kPlaceAfter = 168, kMask = 296;
constexpr okl_uptr kArguments[] = { 104, 112, 136, 56, 40, 48 };
#else
__asm__(
".text\n.hidden okl_lnx_upon\n.globl okl_lnx_upon\n.type okl_lnx_upon,%function\n"
"okl_lnx_upon:\n"
"  stp x29,x30,[sp,#-16]!\n  mov x29,sp\n  mov sp,x0\n  mov x9,x1\n  mov x0,x2\n  blr x9\n  mov sp,x29\n  ldp x29,x30,[sp],#16\n  ret\n"
".size okl_lnx_upon,.-okl_lnx_upon\n");
constexpr okl_uptr kResult = 184, kPlaceAfter = 440, kMask = 40;
constexpr okl_uptr kArguments[] = { 184, 192, 200, 208, 216, 224 };
#endif

constexpr okl_uptr kOwnStack = 16;

extern "C" void okl_lnx_caught(int, void* info, void* context) {
    const auto* const s = static_cast<const unsigned char*>(info);
    auto* const c = static_cast<unsigned char*>(context);
    if (*reinterpret_cast<const int*>(s + si_code_at) != kByAFilter) return;    // sent by somebody: the program's own answer to it is not carried out
    const auto word = [&](okl_uptr at) -> okl_long& { return *reinterpret_cast<okl_long*>(c + at); };
    const auto place = static_cast<okl_uptr>(word(kPlaceAfter));
    if (place >= reinterpret_cast<okl_uptr>(__executable_start) && place <= reinterpret_cast<okl_uptr>(etext)) { word(kResult) = -e_nosys; return; }
    okl_long x[6];
    for (int i = 0; i < 6; ++i) x[i] = word(kArguments[i]);
    const int n = *reinterpret_cast<const int*>(s + si_fields_at + sizeof(void*));    // si_syscall
    asked a{ n, x, reinterpret_cast<ksigset*>(c + kMask), reinterpret_cast<const stack*>(c + kOwnStack) };
    const int seat = take();
    const okl_long r = seat < 0 ? answered(&a) : okl_lnx_upon(g_stacks + static_cast<okl_uptr>(seat + 1) * kSeatBytes, &answered, &a);
    if (seat >= 0) give(seat);
    word(kResult) = r;
}

}  // namespace

okl_long hold(int kept) {
    filter f;
    struct { unsigned short n; const step* at; } program{ static_cast<unsigned short>(compose(f, kept)), f.at };
    if (const okl_long r = sys(nr_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0); failed(r)) return r;
    return sys(nr_prctl, 22 /* PR_SET_SECCOMP */, 2 /* MODE_FILTER */, reinterpret_cast<okl_long>(&program), 0, 0);
}

void listen() {
    g_process = sys(nr_getpid);
    const okl_long r = mmap(0, kSeats * kSeatBytes, prot_read | prot_write, map_private | map_anonymous | 0x4000 /* MAP_NORESERVE */, -1, 0);
    if (!failed(r)) g_stacks = reinterpret_cast<char*>(r);
    k_sigaction act = handler_action(reinterpret_cast<void*>(&okl_lnx_caught), 4 /* SA_SIGINFO */ | 0x08000000 /* SA_ONSTACK */ | 0x40000000 /* SA_NODEFER */);
    act.mask = ~(ksigset{1} << (kSigsys - 1));
    sys(nr_rt_sigaction, kSigsys, reinterpret_cast<okl_long>(&act), 0, sizeof act.mask);
    ksigset none = ksigset{1} << (kSigsys - 1);
    sys(nr_rt_sigprocmask, 1 /* SIG_UNBLOCK */, reinterpret_cast<okl_long>(&none), 0, sizeof none);
}

// A program that is about to become another, and shares this memory with the one it came from (vfork): the kernel writes a zero at this
// address when it leaves the memory, and so gives the stack back. Where the memory is its own there is nobody to give it back to.
void leaves_for_good(bool does) {
    if (sys(nr_getpid) == g_process) return;
    char here;
    const auto at = reinterpret_cast<okl_uptr>(&here), from = reinterpret_cast<okl_uptr>(g_stacks);
    if (at < from || at >= from + kSeats * kSeatBytes) return;
    sys(nr_set_tid_address, does ? reinterpret_cast<okl_long>(&g_taken[(at - from) / kSeatBytes]) : 0);
}

}  // namespace okl::lnx
#endif
