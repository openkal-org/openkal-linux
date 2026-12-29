// A CALL THE SYSTEM REFUSES BY ENDING THE PROGRAM IS ANSWERED AS ONE IT DOES NOT HAVE.
//
// A seccomp filter may refuse a call with a signal, SIGSYS, whose default ends the program: Android does so
// to an application for every call that is not on its release's list, and `mseal', `mount_setattr' or
// `landlock_restrict_self' is on few of them. This implementation asks a kernel for what it may not have
// and does without it where the answer is ENOSYS; so that is what a refused call answers here. No list of
// calls is kept, and no system is named.
//
// It is so for the calls of this module alone, told by the address each was made at. Those of a C library
// beside it, and of the program, go to whoever had the signal before, or end the program as they would have.
//
// In another's process nothing is installed (clause 10.2).
#include "sys.h"
#include "lent.h"
#include "refused.h"

extern "C" [[gnu::weak, gnu::visibility("hidden")]] const unsigned char __ehdr_start[];

namespace {

constexpr int kSigsys = okl::refused::signal;
constexpr int kByAFilter = 1;    // SYS_SECCOMP

okl::k_sigaction g_before{};
okl_uptr g_from = 0, g_to = 0;    // the executable parts of this module

// From its own headers, which the link places in its first part.
void find_this_module() {
    const unsigned char* const h = __ehdr_start;
    if (h == nullptr || h[0] != 0x7f || h[1] != 'E') return;
    const auto word = [](const unsigned char* at) { return *reinterpret_cast<const okl_uptr*>(at); };
    const auto half = [](const unsigned char* at) { return *reinterpret_cast<const unsigned short*>(at); };
    constexpr bool wide = sizeof(void*) == 8;
    const unsigned char* const parts = h + word(h + (wide ? 32 : 28));
    const okl_uptr size = half(h + (wide ? 54 : 42)), count = half(h + (wide ? 56 : 44));
    okl_uptr low = ~okl_uptr{0}, from = ~okl_uptr{0}, to = 0;
    for (okl_uptr i = 0; i < count; ++i) {
        const unsigned char* const p = parts + i * size;
        if (*reinterpret_cast<const unsigned*>(p) != 1 /* PT_LOAD */) continue;
        const unsigned flags = *reinterpret_cast<const unsigned*>(p + (wide ? 4 : 24));
        const okl_uptr at = word(p + (wide ? 16 : 8)), bytes = word(p + (wide ? 40 : 20));
        if (at < low) low = at;
        if (!(flags & 1)) continue;
        if (at < from) from = at;
        if (at + bytes > to) to = at + bytes;
    }
    if (to == 0) return;
    const okl_uptr moved = reinterpret_cast<okl_uptr>(h) - low;
    g_from = from + moved;
    g_to   = to + moved;
}

void answer(void* context) {
    constexpr okl_long absent = -okl::e_nosys;
    auto* const c = static_cast<unsigned char*>(context);
#if defined(__x86_64__)
    *reinterpret_cast<okl_long*>(c + 144) = absent;      // rax
#elif defined(__i386__)
    *reinterpret_cast<okl_long*>(c + 64) = absent;       // eax
#elif defined(__aarch64__)
    *reinterpret_cast<okl_long*>(c + 184) = absent;      // x0
#elif defined(__riscv)
    *reinterpret_cast<okl_long*>(c + 176 + 80) = absent; // a0
#endif
}

}  // namespace

extern "C" void okl_refused_handler(int signo, void* info, void* context) {
    const auto* const s = static_cast<const unsigned char*>(info);
    const int code = *reinterpret_cast<const int*>(s + okl::si_code_at);
    const okl_uptr at = *reinterpret_cast<const okl_uptr*>(s + okl::si_fields_at);
    if (code == kByAFilter && at >= g_from && at < g_to) { answer(context); return; }
    if (g_before.handler != nullptr && g_before.handler != reinterpret_cast<void*>(1)) {
        if (g_before.flags & 4 /* SA_SIGINFO */) reinterpret_cast<void (*)(int, void*, void*)>(g_before.handler)(signo, info, context);
        else reinterpret_cast<void (*)(int)>(g_before.handler)(signo);
        return;
    }
    // What was refused is not this module's: the program ends as it would have. The signal is held while its
    // handler runs, and is delivered at the return.
    okl::k_sigaction standard{};
    okl::sys(okl::nr_rt_sigaction, signo, reinterpret_cast<okl_long>(&standard), 0, sizeof standard.mask);
    okl::sys(okl::nr_tgkill, okl::sys(okl::nr_getpid), okl::sys(okl::nr_gettid), signo);
}

bool okl::refused::is_answered_by(const void* handler) { return handler == reinterpret_cast<const void*>(&okl_refused_handler); }

void okl::refused::answer_from_now_on() {
    if (g_to != 0 || okl::lent()) return;
    find_this_module();
    if (g_to == 0) return;
    okl::k_sigaction act = okl::handler_action(reinterpret_cast<void*>(&okl_refused_handler), 4 /* SA_SIGINFO */ | 0x08000000 /* SA_ONSTACK */);
    okl::sys(okl::nr_rt_sigaction, kSigsys, reinterpret_cast<okl_long>(&act), reinterpret_cast<okl_long>(&g_before), sizeof act.mask);
}

// Where a C library starts the program; `_start' has done it already where there is none (start.cpp).
[[gnu::constructor(101)]] static void answer_what_is_refused() { okl::refused::answer_from_now_on(); }
