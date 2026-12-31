// How a call that carries a name comes here (program.h).
//
// A FILTER of the program's own raises a signal, SIGSYS, at each of these calls that was not made in this image. It is told by where
// the instruction lies: this image is laid at a place of its own. The filter is handed on by every start and cannot be taken back; it
// is put on once.
//
// THE SIGNAL IS ANSWERED ON A STACK OF THIS IMAGE'S (direct.h). What the program has for its signals may be 8 KiB, and a Go routine's
// stack less; a name alone is 4.
//
// THE PROGRAM'S OTHER SIGNALS ARE HELD MEANWHILE. A wait ends by them, and so what may wait is asked when the answer is worked out and
// this image's stack is left (program.h, `interrupted').
//
// NO SIGNAL IS LAID OVER THIS ONE. The kernel lays the next at the top of the program's own signal stack, for the answer is on none of
// it: where this signal lies there, the kernel is shown the part beneath it (`beneath_this'), and what it was shown before again as this
// signal ends. The next one may be of a call made here that the system refuses.
//
// WHAT THE SYSTEM REFUSES of the program comes the same way, and is answered as a call that is not there. So does what it refuses of
// this image (refused.cpp).
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "direct.h"
#include "numbers.h"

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
    c_connect, c_bind, c_getsockname, c_getpeername, c_sendmsg, c_sendmmsg, c_fchdir, c_execveat, c_name_to_handle_at, c_rt_sigaction, c_rt_sigprocmask, c_rt_sigsuspend, c_sigaltstack, c_openat2, c_clone3, c_io_uring_setup,
    c_open_tree, c_open_tree_attr, c_fspick, c_fanotify_mark, c_setxattrat, c_getxattrat, c_listxattrat, c_removexattrat, c_file_getattr, c_file_setattr,
    c_chroot, c_mount, c_umount2, c_pivot_root,
#if defined(__x86_64__)
    c_open, c_stat, c_lstat, c_access, c_readlink, c_creat, c_rename, c_mkdir, c_rmdir, c_link, c_unlink, c_symlink, c_chmod, c_chown, c_lchown,
    c_utime, c_utimes, c_futimesat, c_mknod,
#endif
};
// Where the kernel holds the program (held.h), what the guard is asked.
constexpr okl_long kGuarded[] = { c_listen, c_socketpair, c_fchmod, c_fchown, c_fsetxattr, c_fremovexattr };
// Of the descriptors that are kept.
constexpr where kKeeps[] = { { c_close, 0 }, { c_dup3, 1 },
#if defined(__x86_64__)
    { c_dup2, 1 },
#endif
};

struct filter {
    step at[256];
    int  n = 0;
    void add(unsigned short code, unsigned k, int yes = 0, int no = 0) { at[n++] = { code, static_cast<unsigned char>(yes), static_cast<unsigned char>(no), k }; }
};
// A number, and what is looked at then: where the call was made, or first an argument (`tests').
struct listed { unsigned call; int test; };
constexpr int kNone = -1, kFew = 10;
constexpr int kTests = sizeof kKeeps / sizeof kKeeps[0] + sizeof kWith / sizeof kWith[0] + 3;
constexpr int kListed = sizeof kAlways / sizeof kAlways[0] + sizeof kGuarded / sizeof kGuarded[0] + 1 + kTests;
static_assert(3 + kListed + 2 * kListed / kFew + 5 * kTests + 9 < 256);    // a step is no further away than it can be said

// EVERY CALL OF THE PROGRAM'S PAYS FOR THIS, and every one of this image's: the number is looked for by halves, and among a few one by one.
// Behind that are the tests, and then three answers: allowed; whether it was made here, and then allowed or not.
int compose(filter& f, const book& b) {
    const int kept = b.kept;
    const bool several = b.several != 0;
    const auto from = reinterpret_cast<okl_uptr>(__executable_start), to = reinterpret_cast<okl_uptr>(etext);
    const auto argument = [](unsigned i, bool high) { return kArgument + 8 * i + (high ? 4u : 0u); };
    listed all[kListed];
    int count = 0;
    const auto put = [&](okl_long call, int test) {
        int i = count++;
        for (; i > 0 && all[i - 1].call > static_cast<unsigned>(call); --i) all[i] = all[i - 1];
        all[i] = { static_cast<unsigned>(call), test };
    };
    int test = 0;
    for (const okl_long c : kAlways) put(c, kNone);
    if (b.guarded != 0) for (const okl_long c : kGuarded) put(c, kNone);
    for (const auto& w : kKeeps) put(w.call, several && w.call != c_close ? kNone : test), ++test;
    for (const auto& w : kWith) put(w.call, test++);
    put(c_close_range, test++);
    if (several) put(c_dup, kNone), put(c_fcntl, test);
    put(c_ioctl, ++test);
    // Twice: the first time says where each part is.
    int allowed = 0, asked = 0, tests[kTests]{};
    for (int pass = 0; pass < 2; ++pass) {
        f.n = 0;
        const auto over = [&](int there) { return pass == 0 ? 0 : there - f.n - 1; };
        f.add(kLoad, kMachine);
        f.add(kIs, kHere, 0, over(allowed));
        f.add(kLoad, kNumber);
        const auto look = [&](auto&& again, int first, int last) -> void {
            if (last - first <= kFew) {
                for (int i = first; i < last; ++i) f.add(kIs, all[i].call, over(all[i].test == kNone ? asked : tests[all[i].test]), i + 1 == last ? over(allowed) : 0);
                return;
            }
            const int middle = (first + last) / 2, here = f.n;
            f.add(kFrom, all[middle].call);
            again(again, first, middle);
            f.at[here].yes = static_cast<unsigned char>(f.n - here - 1);
            again(again, middle, last);
        };
        look(look, 0, count);
        test = 0;
        for (const auto& w : kKeeps) {
            tests[test++] = f.n;
            f.add(kLoad, argument(w.argument, false));
            f.add(kFrom, static_cast<unsigned>(kept) + okl::lnx::kKept, over(allowed), 0);
            f.add(kFrom, static_cast<unsigned>(kept), over(asked), over(allowed));
        }
        for (const auto& w : kWith) {
            tests[test++] = f.n;
            f.add(kLoad, argument(w.argument, false));
            f.add(kIs, 0, 0, over(asked));
            f.add(kLoad, argument(w.argument, true));
            f.add(kIs, 0, over(allowed), over(asked));
        }
        // A range of descriptors that has one of the kept in it.
        tests[test++] = f.n;
        f.add(kLoad, argument(0, false));
        f.add(kFrom, static_cast<unsigned>(kept) + okl::lnx::kKept, over(allowed), 0);
        f.add(kLoad, argument(1, false));
        f.add(kFrom, static_cast<unsigned>(kept), over(asked), over(allowed));
        tests[test++] = f.n;
        f.add(kLoad, argument(1, false));
        for (const int c : kDuplicates) f.add(kIs, static_cast<unsigned>(c), over(asked), c == kDuplicates[1] ? over(allowed) : 0);
        tests[test++] = f.n;
        f.add(kLoad, argument(1, false));
        for (const unsigned c : kTerminal) f.add(kIs, c, over(asked), c == kTerminal[3] ? over(allowed) : 0);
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

// --- the answer ----------------------------------------------------------------------------

constexpr int kOff = 2;    // SS_DISABLE
okl_long g_process = 0;    // whose memory this is

struct asked {
    okl_long     n;
    okl_long*    x;
    interrupted* by;
};

// `a' lies in the frame that called: 1 KiB beneath it is more than that takes.
void beneath_this(const asked& a) {
    const stack& own = *a.by->signals;
    const auto here = reinterpret_cast<okl_uptr>(&a), from = reinterpret_cast<okl_uptr>(own.at);
    if ((own.flags & kOff) != 0 || here <= from || here >= from + own.bytes) return;
    stack left{ own.at, 0, here - from > 1024 ? (here - from - 1024) & ~okl_uptr{15} : 0 };
    if (!failed(ask(nr_sigaltstack, reinterpret_cast<okl_long>(&left), 0))) return;
    left.flags = kOff;    // too little for the kernel: on this stack then
    ask(nr_sigaltstack, reinterpret_cast<okl_long>(&left), 0);
}
okl_long answered(void* p) {
    const auto& a = *static_cast<asked*>(p);
    beneath_this(a);
    return answer(a.n, a.x, a.by);
}

// `does(with)' on another stack, which ends at `top'.
extern "C" okl_long okl_lnx_upon(void* top, okl_long (*does)(void*), void* with);
#if defined(__x86_64__)
__asm__(
".text\n.hidden okl_lnx_upon\n.globl okl_lnx_upon\n.type okl_lnx_upon,@function\n"
"okl_lnx_upon:\n"
"  push %rbp\n  mov %rsp,%rbp\n  mov %rdi,%rsp\n  mov %rsi,%rax\n  mov %rdx,%rdi\n  call *%rax\n  mov %rbp,%rsp\n  pop %rbp\n  ret\n"
".size okl_lnx_upon,.-okl_lnx_upon\n");
constexpr okl_uptr kResult = 144, kStackAt = 160, kPlaceAfter = 168, kMask = 296;
constexpr okl_uptr kArguments[] = { 104, 112, 136, 56, 40, 48 };
#else
__asm__(
".text\n.hidden okl_lnx_upon\n.globl okl_lnx_upon\n.type okl_lnx_upon,%function\n"
"okl_lnx_upon:\n"
"  stp x29,x30,[sp,#-16]!\n  mov x29,sp\n  mov sp,x0\n  mov x9,x1\n  mov x0,x2\n  blr x9\n  mov sp,x29\n  ldp x29,x30,[sp],#16\n  ret\n"
".size okl_lnx_upon,.-okl_lnx_upon\n");
constexpr okl_uptr kResult = 184, kStackAt = 432, kPlaceAfter = 440, kMask = 40;
constexpr okl_uptr kArguments[] = { 184, 192, 200, 208, 216, 224 };
#endif

constexpr okl_uptr kOwnStack = 16;

// On the stack that ends at `top', or, where that is 0, on this one.
[[gnu::noinline]] void upon(okl_uptr top, interrupted& by, okl_long n, okl_long* x, unsigned char* c) {
    by.held = reinterpret_cast<ksigset*>(c + kMask);
    by.signals = reinterpret_cast<stack*>(c + kOwnStack);
    by.at = *reinterpret_cast<const okl_uptr*>(c + kStackAt);
    by.waits = -1;
    asked a{ n, x, &by };
    okl_long r = top == 0 ? answered(&a) : okl_lnx_upon(reinterpret_cast<void*>(top), &answered, &a);
    if (by.waits >= 0) {
        const ksigset set = *by.held & ~(ksigset{1} << (kSigsys - 1));
        ask(nr_rt_sigprocmask, 2 /* SIG_SETMASK */, reinterpret_cast<okl_long>(&set), 0, sizeof set);
        r = ask(by.waits, by.x[0], by.x[1], by.x[2], by.x[3], by.x[4], by.x[5]);
    }
    *reinterpret_cast<okl_long*>(c + kResult) = r;
}

// Apart, for what it takes is taken from the program's stack.
[[gnu::noinline]] void without_a_stack(okl_long n, okl_long* x, unsigned char* c) {
    interrupted here;
    upon(0, here, n, x, c);
}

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
    const okl_uptr on = take_stack();
    if (on == 0) without_a_stack(n, x, c);
    else upon(on - kDirect, reinterpret_cast<direct*>(on - kDirect)->by, n, x, c);
    if (on != 0) give_stack(on);
    again(place, n);
}

}  // namespace

// --- a call that comes without a signal (direct.h) -----------------------------------------

extern "C" [[gnu::visibility("hidden")]] okl_long okl_lnx_answer(okl_long* x, okl_long n, direct* a) {
    okl_long y[6] = { x[0], x[1], x[2], x[3], x[4], x[5] };
    a->by.held = nullptr;
    if (may_be_interrupted()) {
        const ksigset every = ~(ksigset{1} << (kSigsys - 1));
        ask(nr_rt_sigprocmask, 2 /* SIG_SETMASK */, reinterpret_cast<okl_long>(&every), reinterpret_cast<okl_long>(&a->mask), sizeof every);
        a->by.held = &a->mask;
    }
    a->by.signals = nullptr;
    a->by.waits = -1;
    return answer(n, y, &a->by);
}

#if defined(__x86_64__)
// The kernel leaves every register as it is but %rax, %rcx and %r11. 128 bytes beneath the stack's end are the program's. %rcx: where the
// call is asked as it is; what comes after an answer lies two bytes on.
__asm__(
".text\n.hidden okl_lnx_enter\n.globl okl_lnx_enter\n.type okl_lnx_enter,@function\n"
"okl_lnx_enter:\n"
"  lea -128(%rsp),%rsp\n"
"  push %rbx\n  push %rcx\n  push %rax\n  push %r9\n  push %r8\n  push %r10\n  push %rdx\n  push %rsi\n  push %rdi\n"
"  mov %rsp,%rbx\n"
"  mov %rax,%rdi\n  lea 200(%rbx),%rsi\n  mov %rbx,%rdx\n"
"  and $-16,%rsp\n  call okl_lnx_where\n"
"  cmp $1,%rax\n  jb 1f\n  je 2f\n"
"  lea -4608(%rax),%rdx\n  mov %rdx,%rsp\n  sub $272,%rsp\n  mov %rax,256(%rsp)\n"
"  movaps %xmm0,(%rsp)\n  movaps %xmm1,16(%rsp)\n  movaps %xmm2,32(%rsp)\n  movaps %xmm3,48(%rsp)\n"
"  movaps %xmm4,64(%rsp)\n  movaps %xmm5,80(%rsp)\n  movaps %xmm6,96(%rsp)\n  movaps %xmm7,112(%rsp)\n"
"  movaps %xmm8,128(%rsp)\n  movaps %xmm9,144(%rsp)\n  movaps %xmm10,160(%rsp)\n  movaps %xmm11,176(%rsp)\n"
"  movaps %xmm12,192(%rsp)\n  movaps %xmm13,208(%rsp)\n  movaps %xmm14,224(%rsp)\n  movaps %xmm15,240(%rsp)\n"
"  mov %rbx,%rdi\n  mov 48(%rbx),%rsi\n  call okl_lnx_answer\n"
"  mov %rax,%rsi\n"
"  movaps (%rsp),%xmm0\n  movaps 16(%rsp),%xmm1\n  movaps 32(%rsp),%xmm2\n  movaps 48(%rsp),%xmm3\n"
"  movaps 64(%rsp),%xmm4\n  movaps 80(%rsp),%xmm5\n  movaps 96(%rsp),%xmm6\n  movaps 112(%rsp),%xmm7\n"
"  movaps 128(%rsp),%xmm8\n  movaps 144(%rsp),%xmm9\n  movaps 160(%rsp),%xmm10\n  movaps 176(%rsp),%xmm11\n"
"  movaps 192(%rsp),%xmm12\n  movaps 208(%rsp),%xmm13\n  movaps 224(%rsp),%xmm14\n  movaps 240(%rsp),%xmm15\n"
"  mov 256(%rsp),%rdi\n"
"  mov %rbx,%rsp\n  and $-16,%rsp\n  call okl_lnx_end\n"
"  mov %rax,48(%rbx)\n"
"2: addq $2,56(%rbx)\n"
"1: mov %rbx,%rsp\n"
"  pop %rdi\n  pop %rsi\n  pop %rdx\n  pop %r10\n  pop %r8\n  pop %r9\n  pop %rax\n  pop %rcx\n  pop %rbx\n"
"  lea 128(%rsp),%rsp\n  jmp *%rcx\n"
".size okl_lnx_enter,.-okl_lnx_enter\n");
#else
// The kernel leaves every register as it is but x0. x29 and x30 are kept by the part this comes from, 32 bytes above. x30: where an answer
// goes on; where the call is asked as it is lies twelve bytes on.
__asm__(
".text\n.hidden okl_lnx_enter\n.globl okl_lnx_enter\n.type okl_lnx_enter,%function\n"
"okl_lnx_enter:\n"
"  sub sp,sp,#176\n"
"  stp x0,x1,[sp]\n  stp x2,x3,[sp,#16]\n  stp x4,x5,[sp,#32]\n  stp x6,x7,[sp,#48]\n  stp x8,x9,[sp,#64]\n"
"  stp x10,x11,[sp,#80]\n  stp x12,x13,[sp,#96]\n  stp x14,x15,[sp,#112]\n  stp x16,x17,[sp,#128]\n"
"  mrs x9,nzcv\n  stp x18,x9,[sp,#144]\n  str x30,[sp,#160]\n"
"  mov x0,x8\n  add x1,sp,#208\n  mov x2,sp\n  bl okl_lnx_where\n"
"  cbz x0,1f\n  cmp x0,#1\n  b.eq 2f\n"
"  mov x9,sp\n  sub x2,x0,#1,lsl #12\n  sub x2,x2,#512\n  mov sp,x2\n  sub sp,sp,#528\n  str x0,[sp,#512]\n  str x9,[sp,#520]\n"
"  stp q0,q1,[sp]\n  stp q2,q3,[sp,#32]\n  stp q4,q5,[sp,#64]\n  stp q6,q7,[sp,#96]\n"
"  stp q8,q9,[sp,#128]\n  stp q10,q11,[sp,#160]\n  stp q12,q13,[sp,#192]\n  stp q14,q15,[sp,#224]\n"
"  stp q16,q17,[sp,#256]\n  stp q18,q19,[sp,#288]\n  stp q20,q21,[sp,#320]\n  stp q22,q23,[sp,#352]\n"
"  stp q24,q25,[sp,#384]\n  stp q26,q27,[sp,#416]\n  stp q28,q29,[sp,#448]\n  stp q30,q31,[sp,#480]\n"
"  ldr x1,[x9,#64]\n  mov x0,x9\n  bl okl_lnx_answer\n"
"  ldp q0,q1,[sp]\n  ldp q2,q3,[sp,#32]\n  ldp q4,q5,[sp,#64]\n  ldp q6,q7,[sp,#96]\n"
"  ldp q8,q9,[sp,#128]\n  ldp q10,q11,[sp,#160]\n  ldp q12,q13,[sp,#192]\n  ldp q14,q15,[sp,#224]\n"
"  ldp q16,q17,[sp,#256]\n  ldp q18,q19,[sp,#288]\n  ldp q20,q21,[sp,#320]\n  ldp q22,q23,[sp,#352]\n"
"  ldp q24,q25,[sp,#384]\n  ldp q26,q27,[sp,#416]\n  ldp q28,q29,[sp,#448]\n  ldp q30,q31,[sp,#480]\n"
"  ldr x10,[sp,#512]\n  ldr x9,[sp,#520]\n  mov sp,x9\n  mov x1,x0\n  mov x0,x10\n  bl okl_lnx_end\n  str x0,[sp]\n"
"  b 2f\n"
"1: ldr x30,[sp,#160]\n  add x30,x30,#12\n  str x30,[sp,#160]\n"
"2: ldr x30,[sp,#160]\n  ldp x18,x9,[sp,#144]\n  msr nzcv,x9\n"
"  ldp x0,x1,[sp]\n  ldp x2,x3,[sp,#16]\n  ldp x4,x5,[sp,#32]\n  ldp x6,x7,[sp,#48]\n  ldp x8,x9,[sp,#64]\n"
"  ldp x10,x11,[sp,#80]\n  ldp x12,x13,[sp,#96]\n  ldp x14,x15,[sp,#112]\n  ldp x16,x17,[sp,#128]\n"
"  add sp,sp,#176\n  ret\n"
".size okl_lnx_enter,.-okl_lnx_enter\n");
#endif

okl_long hold(const book& b) {
    filter f;
    struct { unsigned short n; const step* at; } program{ static_cast<unsigned short>(compose(f, b)), f.at };
    if (const okl_long r = ask(nr_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0); failed(r)) return r;
    return ask(nr_prctl, 22 /* PR_SET_SECCOMP */, 2 /* MODE_FILTER */, reinterpret_cast<okl_long>(&program), 0, 0);
}

void listen() {
    g_process = ask(nr_getpid);
    k_sigaction act = handler_action(reinterpret_cast<void*>(&okl_lnx_caught), 4 /* SA_SIGINFO */ | 0x08000000 /* SA_ONSTACK */ | 0x40000000 /* SA_NODEFER */);
    act.mask = ~(ksigset{1} << (kSigsys - 1));
    ask(nr_rt_sigaction, kSigsys, reinterpret_cast<okl_long>(&act), 0, sizeof act.mask);
}

// A program that is about to become another, and shares this memory with the one it came from (vfork): the kernel writes a zero at this
// address when it leaves the memory, and so gives the stack back. Where the memory is its own there is nobody to give it back to.
void leaves_for_good(bool does) {
    if (ask(nr_getpid) == g_process) return;
    const char here = 0;
    if (int* const mark = taken_mark(&here)) ask(nr_set_tid_address, does ? reinterpret_cast<okl_long>(mark) : 0);
}

}  // namespace okl::lnx
#endif
