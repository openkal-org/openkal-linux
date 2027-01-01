// A function in another context (openkal 0.27.12, kal_task_interrupt).
//
// A SIGNAL TO ONE CONTEXT, WHICH IS WHAT THIS KERNEL HAS FOR IT. Its handler runs on the context's own stack, beneath the part a function
// may use without saying so, and its return has every register as it was.
//
// A REAL-TIME ONE, BECAUSE THE KERNEL KEEPS EACH OF THOSE, in the order they were sent. An ordinary signal that is sent twice before it
// is taken is taken once; then one function would have to run what two were sent for, and might leave without returning.
//
// WHAT IT IS TO RUN LIES HERE, and the signal carries the number of its place: two addresses are more than a signal has room for on every
// architecture. The place is free again as the function begins. That of a context that ended before is had again when there is no other
// (`gone').
//
// NOTHING IS HELD BACK WHILE ONE RUNS (SA_NODEFER): a function that left without returning would have the signal held for good.
#include "sys.h"
#include "interface.h"
#include "lent.h"
#include <openkal/task.h>

namespace {

struct place {
    int    of;            // whose it is; 0 nobody's, -1 while it is written
    void (*fn)(void*);
    void*  arg;
};
constexpr int kPlaces = 64;
place g_places[kPlaces];

// siginfo_t, as the kernel has it for a signal a program sent with a value.
struct told {
    int signo, error, code;
    struct { int pid; unsigned uid; union { int number; void* word; } value; } by;
    okl_uptr rest[16];
};
constexpr int kFromAProgram = -1;    // SI_QUEUE

void taken(int, const told* t, void*) {
    if (t->code != kFromAProgram || t->by.value.number < 0 || t->by.value.number >= kPlaces) return;
    place& p = g_places[t->by.value.number];
    if (__atomic_load_n(&p.of, __ATOMIC_ACQUIRE) != static_cast<int>(okl::sys(okl::nr_gettid))) return;
    void (*const fn)(void*) = p.fn;
    void* const arg = p.arg;
    __atomic_store_n(&p.of, 0, __ATOMIC_RELEASE);
    fn(arg);
}

// The place of a context that ended before it took what was for it; or of one of the program this is a copy of.
bool gone(place& p) {
    int of = __atomic_load_n(&p.of, __ATOMIC_RELAXED);
    return of > 0 && okl::sys(okl::nr_tgkill, okl::sys(okl::nr_getpid), of, 0) == -okl::e_srch
        && __atomic_compare_exchange_n(&p.of, &of, -1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

place* one_to_write() {
    for (place& p : g_places) {
        int nobody = 0;
        if (__atomic_compare_exchange_n(&p.of, &nobody, -1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return &p;
    }
    for (place& p : g_places) if (gone(p)) return &p;
    return nullptr;
}

// THE SIGNAL, CHOSEN AT THE FIRST USE: the highest that nobody has arranged anything for, and none of the three that the C libraries of
// this system keep. 0 while none is chosen, -1 where there is none.
int g_signal = 0;

int signal_of_ours() {
    if (const int chosen = __atomic_load_n(&g_signal, __ATOMIC_ACQUIRE); chosen != 0) return chosen;
    for (int signo = 63; signo > 34; --signo) {
        okl::k_sigaction had{};
        if (okl::failed(okl::sys(okl::nr_rt_sigaction, signo, 0, reinterpret_cast<okl_long>(&had), sizeof had.mask))) continue;
        // Another context that chooses at this moment has put this very handler there.
        if (had.handler != nullptr && had.handler != reinterpret_cast<void*>(&taken)) continue;
        const auto act = okl::handler_action(reinterpret_cast<void*>(&taken), 0x10000000u /* SA_RESTART */ | 0x40000000u /* SA_NODEFER */ | 4u /* SA_SIGINFO */);
        if (okl::failed(okl::sys(okl::nr_rt_sigaction, signo, reinterpret_cast<okl_long>(&act), 0, sizeof act.mask))) continue;
        __atomic_store_n(&g_signal, signo, __ATOMIC_RELEASE);
        return signo;
    }
    __atomic_store_n(&g_signal, -1, __ATOMIC_RELEASE);
    return -1;
}

}  // namespace

extern "C" int kal_task_interrupt(kal_uintptr task, void (*fn)(void*), void* arg) {
    // In a process that is another's its signals are (clause 10.2).
    if (okl::lent()) return kal_err_not_supported;
    if (fn == nullptr || task == 0 || task > 0x7fffffffu) return kal_err_invalid;
    const int signo = signal_of_ours();
    if (signo < 0) return kal_err_not_supported;
    place* const p = one_to_write();
    if (p == nullptr) return kal_err_again;
    p->fn  = fn;
    p->arg = arg;
    const int context = static_cast<int>(task);
    __atomic_store_n(&p->of, context, __ATOMIC_RELEASE);
    told t{};
    t.signo = signo;
    t.code  = kFromAProgram;
    t.by    = {static_cast<int>(okl::sys(okl::nr_getpid)), static_cast<unsigned>(okl::sys(okl::nr_getuid)), {static_cast<int>(p - g_places)}};
    const okl_long r = okl::sys(okl::nr_rt_tgsigqueueinfo, t.by.pid, context, signo, reinterpret_cast<okl_long>(&t));
    if (!okl::failed(r)) return kal_ok;
    __atomic_store_n(&p->of, 0, __ATOMIC_RELEASE);
    return r == -okl::e_srch ? kal_err_invalid : r == -okl::e_again ? kal_err_again : okl::translate(r);
}
