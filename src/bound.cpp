#include "bound.h"
#include "lent.h"
#include "view.h"

// Gives the memory at `base' back, the stack this context stands on among it, and ends the context: after the first call
// there is no stack, so the two are written here and not in C++.
extern "C" [[noreturn]] void __okl_leave(void* base, okl_uptr size);
__asm__(
".text\n"
".globl __okl_leave\n"
".hidden __okl_leave\n"
".type __okl_leave,%function\n"
"__okl_leave:\n"
#if defined(__x86_64__)
"  mov $11,%eax\n"         // SYS_munmap, rdi=base rsi=size
"  syscall\n"
"  xor %edi,%edi\n"
"  mov $60,%eax\n"         // SYS_exit, this context only
"  syscall\n"
"  hlt\n"
#elif defined(__i386__)
"  mov 4(%esp),%ebx\n"
"  mov 8(%esp),%ecx\n"
"  mov $91,%eax\n"
"  int $0x80\n"
"  xor %ebx,%ebx\n"
"  mov $1,%eax\n"
"  int $0x80\n"
"  hlt\n"
#elif defined(__aarch64__)
"  mov x8,#215\n"          // x0=base x1=size
"  svc #0\n"
"  mov x0,#0\n"
"  mov x8,#93\n"
"  svc #0\n"
#elif defined(__riscv)
"  li a7,215\n"            // a0=base a1=size
"  ecall\n"
"  li a0,0\n"
"  li a7,93\n"
"  ecall\n"
#endif
".size __okl_leave,.-__okl_leave\n"
);

namespace okl {

namespace {

// What the context has: the words it and the caller meet at, and above them its stack.
constexpr okl_uptr kContext = 16 * 1024;
constexpr int kSharesEverything = 0x100 /* CLONE_VM */ | 0x200 /* CLONE_FS */ | 0x400 /* CLONE_FILES */
                                | 0x800 /* CLONE_SIGHAND */ | 0x10000 /* CLONE_THREAD */ | 0x40000 /* CLONE_SYSVSEM */;

void await(okl_u32& word) {
    while (__atomic_load_n(&word, __ATOMIC_ACQUIRE) == 0)
        sys(nr_futex, reinterpret_cast<okl_long>(&word), futex_wait | futex_private, 0, 0, 0, 0);
}
void tell(okl_u32& word) {
    __atomic_store_n(&word, 1u, __ATOMIC_RELEASE);
    sys(nr_futex, reinterpret_cast<okl_long>(&word), futex_wake | futex_private, 1, 0, 0, 0);
}

}  // namespace

struct keeper::shared {
    int      (*fn)(void*);
    void*    stack;
    int      flags;
    void*    arg;
    okl_long child;       // what `clone_on_stack' answered
    okl_long program;
    okl_u32  created;     // `child' is there
    okl_u32  decided;     // `program' is there
};

bool in_the_first_context() { return !lent() && sys(nr_gettid) == sys(nr_getpid); }

int keeper::run(void* p) {
    shared& s = *static_cast<shared*>(p);
    sys(nr_prctl, 15 /* PR_SET_NAME */, reinterpret_cast<okl_long>("openkal bound"), 0, 0, 0);
    s.child = clone_on_stack(s.fn, s.stack, s.flags, s.arg);
    tell(s.created);
    await(s.decided);
    if (s.program > 0) {
        // Its end is looked at and left to whoever waits for the program; it may have been taken already.
        alignas(16) char what[128];
        while (sys(nr_waitid, 1 /* P_PID */, s.program, reinterpret_cast<okl_long>(what),
                   4 /* WEXITED */ | 0x1000000 /* WNOWAIT */, 0) == -e_intr) { }
    }
    __okl_leave(&s, kContext);
}

okl_long keeper::start(int (*fn)(void*), void* stack, int flags, void* arg) {
    const okl_long at = mmap(0, static_cast<okl_long>(kContext), prot_read | prot_write, map_private | map_anonymous, -1, 0);
    if (failed(at)) return at;
    s_ = reinterpret_cast<shared*>(at);
    *s_ = shared{ fn, stack, flags, arg, 0, 0, 0, 0 };
    const okl_long context = clone_on_stack(&run, reinterpret_cast<char*>(at) + kContext, kSharesEverything, s_);
    if (failed(context)) {
        sys(nr_munmap, at, static_cast<okl_long>(kContext));
        s_ = nullptr;
        return context;
    }
    await(s_->created);
    return s_->child;
}

void keeper::keep(okl_long program) {
    if (s_ == nullptr) return;
    s_->program = program;
    tell(s_->decided);   // from here on the memory is the context's to give back
    s_ = nullptr;
}

}  // namespace okl
