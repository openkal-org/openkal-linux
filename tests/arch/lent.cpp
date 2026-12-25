// The calls a write in another's process makes (src/lent.cpp), whose numbers and records are each
// architecture's: a write that nobody reads is reported, and the signal it raises neither ends
// this program, which has it at its default, nor is left waiting; one that waits already is the
// program's. Built and run beside tests/arch/runs.cpp by tools/arch-check.sh.
#include <openkal/abort.h>
#include <openkal/env.h>
#include <openkal/process.h>
#include <openkal/stream.h>
#include <openkal/version.h>
#include "../../src/sys.h"

extern "C" const int openkal_process_lent = 1;

static int failures = 0;
static void say(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; kal_stream_write(kal_stdout(), s, n); }
static void check(bool ok, const char* what) { say(ok ? "  ok   " : "  FAIL "); say(what); say("\n"); if (!ok) ++failures; }

static const okl::ksigset pipe_signal = okl::ksigset{1} << 12;
static okl_long as(const void* p) { return reinterpret_cast<okl_long>(p); }
static bool waits() {
    okl::ksigset now = 0;
    okl::sys(okl::nr_rt_sigpending, as(&now), sizeof now);
    return (now & pipe_signal) != 0;
}

extern "C" int main(int, char**, char** envp) {
    say("another's process\n");
    check((kal_props(KAL_IFACE_PROCESS) & KAL_PROCESS_PROP_LENT) != 0, "the statement is kept to");
    kal_uintptr given = 0;
    while (envp != nullptr && envp[given] != nullptr) ++given;
    check(kal_env_var_count() == given, "without a C library, the named values are those of the start");
    // At its default, whatever this program was started with: one signal ends it.
    okl::k_sigaction at_its_default{};
    check(!okl::failed(okl::sys(okl::nr_rt_sigaction, 13, as(&at_its_default), 0, sizeof at_its_default.mask)), "the signal ends this program");
    int fds[2] = { -1, -1 };
    okl::sys(okl::nr_pipe2, as(fds), okl::o_cloexec);
    okl::sys(okl::nr_close, fds[0]);
    const kal_stream unread{ static_cast<kal_uintptr>(fds[1]) };
    check(kal_stream_write(unread, "x", 1) == -kal_err_closed, "a write that nobody reads is reported");
    okl::sys(okl::nr_rt_sigprocmask, 0 /* SIG_BLOCK */, as(&pipe_signal), 0, sizeof pipe_signal);
    check(kal_stream_write(unread, "x", 1) < 0 && !waits(), "no signal is left waiting by it");
    okl::sys(okl::nr_write, fds[1], as("x"), 1);
    check(waits() && kal_stream_write(unread, "x", 1) < 0 && waits(), "one the program has waiting is left to it");
    say(failures ? "FAILED\n" : "all held\n");
    return failures;
}
