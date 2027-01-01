// A helper leaves its unit, and the unit is seen empty, also where it cannot enter the unit of the program that goes on
// (SPEC.md clause 7.18, openkal 0.27.9).
//
// The unit of a program is a process group. That of one in another session cannot be entered; and where the one that goes on
// was started from outside of a process space, its group has no number inside. The state was then unknown for good, and a
// builder that waited for `empty` ended the unit and its helper with it.
#include <cstdio>
#include <csignal>
#include <sched.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>
import openkal.types;
import openkal.process;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

bool identity_of(kal_u64 id, kal_program_identity& out) {
    kal_process p{};
    if (kal_process_open_id(id, &p) != kal_ok) return false;
    kal_program_info info{};
    info.self_size = sizeof info;
    const bool is = kal_process_info(p, 0xffffffffu, &info) == kal_ok && info.started_ns != 0;
    kal::process::close(p);
    out = {info.id, info.started_ns};
    return is;
}

// What a helper of the program `goes_on` finds: 0 where its unit is empty once it left it.
int helps(pid_t goes_on) {
    const pid_t helper = ::fork();
    if (helper == 0) {
        kal_job     job{};
        char        reference[256];
        kal_uintptr used = 0;
        kal_u32     state = kal::process::job_state::unknown;
        kal_program_identity anchor{};
        if (kal_process_job_create(&job, reference, sizeof reference, &used) != kal_ok) ::_exit(2);
        if (!identity_of(static_cast<kal_u64>(goes_on), anchor)) ::_exit(3);
        if (::getpgid(0) != ::getpid()) ::_exit(4);
        const int rc = kal_process_job_retire(job, reference, used, &anchor, &state);
        if (rc != kal_ok) ::_exit(5);
        if (state != kal::process::job_state::empty) ::_exit(6);
        // It is a program as before: in a group of this session, with no child left.
        if (::getpgid(0) == ::getpid() || ::getpgid(0) <= 0) ::_exit(7);
        if (::waitpid(-1, nullptr, __WALL | WNOHANG) != -1) ::_exit(8);
        // The unit is over: nothing is ended with it.
        static_cast<void>(kal_process_job_terminate(job));
        ::_exit(0);
    }
    int status = 0;
    ::waitpid(helper, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 100 + WTERMSIG(status);
}

}  // namespace

UTest of_another_session{"a_unit_is_left_where_the_continuation_is_out_of_reach.in_another_session", [] {
    const pid_t goes_on = ::fork();
    if (goes_on == 0) {
        ::setsid();
        ::pause();
        ::_exit(0);
    }
    while (::getpgid(goes_on) != goes_on) ::usleep(1000);
    expect(eq(helps(goes_on), 0));
    ::kill(goes_on, SIGKILL);
    ::waitpid(goes_on, nullptr, 0);
}};

UTest of_another_space{"a_unit_is_left_where_the_continuation_is_out_of_reach.its_group_has_no_number_here", [] {
    std::fflush(nullptr);
    const pid_t outer = ::fork();
    if (outer == 0) {
        if (::unshare(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS) != 0) ::_exit(77);
        const pid_t first = ::fork();
        if (first == 0) {
            if (::mount("proc", "/proc", "proc", 0, nullptr) != 0) ::_exit(77);
            ::_exit(::getpgid(0) != 0 ? 9 : helps(::getpid()));
        }
        int status = 0;
        ::waitpid(first, &status, 0);
        ::_exit(WIFEXITED(status) ? WEXITSTATUS(status) : 100 + WTERMSIG(status));
    }
    int status = 0;
    ::waitpid(outer, &status, 0);
    const int is = WIFEXITED(status) ? WEXITSTATUS(status) : 100 + WTERMSIG(status);
    if (is == 77) return skip("no process space is to be had here");
    expect(eq(is, 0));
}};
