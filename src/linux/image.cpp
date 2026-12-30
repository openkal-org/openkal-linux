// AN IMAGE IN A START THAT FINDS NAMES OF ITS OWN (program.h).
//
// An image asks its loader, and the loader is this program, which the filter lets ask the kernel. So nothing is mapped and nothing is
// caught: the loader starts as it does otherwise, and what it asks by a name is answered as a Linux program's is (sys.h, `sys').
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "numbers.h"
#include "program.h"

namespace okl::lnx {

constinit bool g_image = false;

bool runs_image(long* stack, const char* told) {
    // As `run' reads it: the kept file's descriptor, then a zero where `run' has the program's, and by which grant it is where it is.
    const auto number = [&] {
        okl_uptr v = 0;
        for (; *told >= '0' && *told <= '9'; ++told) v = v * 10 + static_cast<okl_uptr>(*told - '0');
        if (*told == ' ') ++told;
        return v;
    };
    const int kept = static_cast<int>(number());
    if (number() != 0) return false;
    const okl_u32 whose = static_cast<okl_u32>(number());
    const okl_long b = kmmap(0, kBookBytes, prot_read | prot_write, map_shared, kept, 0);
    if (failed(b)) { ask(nr_exit_group, 127); for (;;) { } }
    use(reinterpret_cast<book*>(b));
    static char own[kName];
    const okl_long n = ask(nr_readlinkat, at_fdcwd, reinterpret_cast<okl_long>("/proc/self/exe"), reinterpret_cast<okl_long>(own), sizeof own - 1);
    own[failed(n) ? 0 : n] = 0;
    called(own);
    beside(own);
    began_here(whose);
    is_run();
    g_image = true;
    ask(nr_prctl, 15 /* PR_SET_NAME */, reinterpret_cast<okl_long>(told), 0, 0, 0);
    if (!shared().held) {
        if (const okl_long r = hold(kept, shared().several != 0); failed(r)) { ask(nr_exit_group, 127); for (;;) { } }
        shared().held = 1;
    }
    out_of_the_environment(stack);
    return true;
}

okl_long asked_by_the_image(okl_long n, six x) { return answer(n, x.x, nullptr); }

}  // namespace okl::lnx
#endif
