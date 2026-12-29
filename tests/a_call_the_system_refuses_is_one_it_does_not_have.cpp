// A system that refuses a call by ending the program (src/refused.cpp).
//
// Android ends an application at a call beside its release's list. Here the list of each release is put on a
// process of this test, and this implementation works in it: it finds files, and it starts a program and hears
// how that ended. Before, the first call for what an older kernel has not ended the process, and in the start of
// a program nothing answered the refusal, since every handler was gone and every signal held there.
#include <cstddef>
#include <cstdio>
#include <iterator>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openkal/fs.h>
#include <openkal/stream.h>
#include <openkal/process.h>
#include <openkal/version.h>
#include "android_calls.h"
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

struct call { long number; unsigned releases; };
constexpr int kReleases[] = { 10, 12, 14, 15, 16, 17 };

constexpr call kCalls[] = {
#define OF(name) { SYS_##name, 0x3f },
    ANDROID_CALLS_ALL(OF)
#undef OF
#define OF(name, releases) { okl_number_##name, releases },
#define okl_number_mseal 462
#define okl_number_bpf SYS_bpf
#define okl_number_clone3 435
#define okl_number_close_range 436
#define okl_number_epoll_pwait2 441
#define okl_number_faccessat2 439
#define okl_number_fchmodat2 452
#define okl_number_landlock_create_ruleset 444
#define okl_number_landlock_add_rule 445
#define okl_number_landlock_restrict_self 446
#define okl_number_openat2 437
#define okl_number_pidfd_getfd 438
#define okl_number_pidfd_open 434
#define okl_number_pidfd_send_signal 424
#define okl_number_process_madvise 440
#define okl_number_statx SYS_statx
#define okl_number_userfaultfd SYS_userfaultfd
    ANDROID_CALLS_SOME(OF)
#undef OF
    // The program that is started has a C library, which asks for these two of its own.
    { SYS_set_robust_list, 0x3f }, { 334 /* rseq, x86_64 */, 0x3f }, { 293 /* rseq, elsewhere */, 0x3f },
#if defined(__x86_64__)
    // What arm64 never had, and is made here in place of a call it has.
    { SYS_open, 0x3f }, { SYS_stat, 0x3f }, { SYS_lstat, 0x3f }, { SYS_poll, 0x3f }, { SYS_access, 0x3f }, { SYS_pipe, 0x3f },
    { SYS_dup2, 0x3f }, { SYS_fork, 0x3f }, { SYS_vfork, 0x3f }, { SYS_readlink, 0x3f }, { SYS_arch_prctl, 0x3f },
    { SYS_getpgrp, 0x3f }, { SYS_epoll_wait, 0x3f }, { SYS_time, 0x3f },
#endif
};

bool hold_to(unsigned release) {
    static sock_filter code[2 * std::size(kCalls) + 2];
    unsigned short n = 0;
    code[n++] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr));
    for (const auto& c : kCalls) {
        if (!(c.releases & release)) continue;
        code[n++] = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(c.number), 0, 1);
        code[n++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    }
    code[n++] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
    sock_fprog program{ n, code };
    return ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return kal_dir{};
}

// What a program of openkal asks at its beginning, and a start with what is asked for a program that is held to
// its grants. The number of the first step that did not go; 0: all did.
int work() {
    const kal_dir r = root();
    if (kal_props(KAL_IFACE_PROCESS) == 0) return 1;
    kal_file f{};
    if (kal_fs_open(r, "etc/passwd", 10, KAL_OPEN_READ, &f) != kal_ok) return 2;
    char byte = 0;
    if (kal_fs_read_at(f, &byte, 1, 0) != 1) return 3;
    kal_close(kal_handle{ KAL_KIND_FILE, f.h });
    const char* argv[] = { "sh", "-c", "exit 7" };
    const kal_uintptr lens[] = { 2, 2, 6 };
    for (const bool in_a_unit : { false, true }) {
        kal_job unit{};
        const kal_spawn how{ r, r, in_a_unit ? &unit : nullptr, nullptr, 0, 0 };
        kal_process p{};
        if (kal_process_spawn(&how, "bin/sh", 6, argv, lens, 3, nullptr, nullptr, 0, nullptr, &p) != kal_ok) return 4;
        int status = -1, terminated = 0;
        if (kal_process_wait(p, &status, &terminated) != kal_ok) return 5;
        if (terminated != 0) return 6;
        if (status != 7) return 7;
    }
    return 0;
}

// How a process of this test that is held to a release's list ends: its status, or 1000 and the signal.
template <class What>
int held(unsigned release, What what) {
    std::fflush(nullptr);
    const pid_t child = ::fork();
    if (child == 0) ::_exit(hold_to(release) ? what() : 125);
    int status = 0;
    if (::waitpid(child, &status, 0) != child) return -1;
    return WIFSIGNALED(status) ? 1000 + WTERMSIG(status) : WEXITSTATUS(status);
}

UTest a_call_the_system_refuses{"a_call_the_system_refuses_is_one_it_does_not_have", [] {
    if (held(1, [] { return 0; }) == 125) { skip("seccomp is not available here; nothing to observe"); return; }
    for (unsigned i = 0; i < std::size(kReleases); ++i)
        expect(eq(held(1u << i, &work), 0)) << "Android" << kReleases[i] << ": the step that did not go; 1031: ended by SIGSYS";
}};

// A C library's call is that library's: nothing here answers for it.
UTest anothers_call{"a_refused_call_of_another_module_ends_the_program", [] {
    if (held(1, [] { return 0; }) == 125) { skip("seccomp is not available here; nothing to observe"); return; }
    expect(eq(held(1, [] { ::syscall(SYS_swapoff, ""); return 0; }), 1031));
}};

}  // namespace
