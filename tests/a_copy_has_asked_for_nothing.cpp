// A copy of a program that took its requests to end over has taken none over
// itself (0.28.19; openkal 0.17, process.h: "from the first call of this
// operation in a program").
//
//   1. a request ends the copy, as it ends any program that never asked;
//   2. a copy that asks is given a word of its own, zero until a request comes;
//   3. a request the starter arranged not to deliver stays undelivered in it;
//   4. what the program arranged itself after the word is the copy's as well;
//   5. the program's own word is not touched by any of this.
#include <csignal>
#include <spawn.h>
#include <unistd.h>
#include <sys/wait.h>
import std;
import openkal.types;
import openkal.process;
import openkal.space;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

alignas(16) std::byte stack[1 << 16];

// Started in a copy; `ready' tells this program when it may be asked.
int ready[2];
void says_ready() { const char one = 1; static_cast<void>(::write(ready[1], &one, 1)); }
[[noreturn]] void stays(int otherwise) {
    for (int i = 0; i < 5000; ++i) ::usleep(1000);
    ::_exit(otherwise);
}

// How a copy that runs `entry' ends once it is ready and has been sent `signo'.
int asked(void (*entry)(void*), int signo) {
    expect(fatal(::pipe(ready) == 0));
    kal_process copy {};
    expect(fatal(eq(kal_space_start(entry, nullptr, stack + sizeof stack, &copy), kal_ok)));
    ::close(ready[1]);    // one that ends at once is heard of
    char one = 0;
    expect(eq(::read(ready[0], &one, 1), 1)) << "it began";
    ::kill(static_cast<pid_t>(copy.h), signo);
    int status = 0;
    ::waitpid(static_cast<pid_t>(copy.h), &status, 0);
    ::close(ready[0]);
    return status;
}

volatile std::sig_atomic_t heard = 0;

// The requests are taken over by another context just as copies are made, as a loader's is.
child taken_meanwhile{"taken-meanwhile", [](std::vector<std::string>) {
    std::jthread takes {[] { static_cast<void>(kal_process_stop_requested()); }};
    for (int i = 0; i < 20; ++i) {
        kal_process copy {};
        if (kal_space_start([](void*) { stays(3); }, nullptr, stack + sizeof stack, &copy) != kal_ok) return 90;
        ::kill(static_cast<pid_t>(copy.h), SIGTERM);
        int status = 0;
        ::waitpid(static_cast<pid_t>(copy.h), &status, 0);
        if (!WIFSIGNALED(status)) return 91;
    }
    return 0;
}};

}  // namespace

UTest a_copy_has_asked_for_nothing{"a_copy_has_asked_for_nothing", [] {
    for (int i = 0; i < 100; ++i) {
        const std::vector<std::string> command = child_command("taken-meanwhile");
        std::vector<char*> argv;
        for (const auto& a : command) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        pid_t  one = 0;
        int    status = 0;
        extern char** environ;
        expect(fatal(::posix_spawn(&one, argv[0], nullptr, nullptr, argv.data(), environ) == 0));
        ::waitpid(one, &status, 0);
        expect(fatal(WIFEXITED(status) && WEXITSTATUS(status) == 0)) << "made while the requests were taken over: " << status << " in round " << i;
    }

    std::signal(SIGHUP, SIG_IGN);
    const kal_u32* word = kal_process_stop_requested();
    expect(fatal(word != nullptr));
    ::kill(::getpid(), SIGINT);
    for (int i = 0; i < 1000 && *word == 0; ++i) ::usleep(1000);
    const kal_u32 had = *word;
    expect(had != 0) << "the program has been asked, and goes on";

    const int ended = asked([](void*) { says_ready(), stays(3); }, SIGTERM);
    expect(WIFSIGNALED(ended) && WTERMSIG(ended) == SIGTERM) << "a request ends a copy that asked for nothing: " << ended;

    // One that comes while it is being made is not lost.
    for (int i = 0; i < 200; ++i) {
        kal_process copy {};
        expect(fatal(eq(kal_space_start([](void*) { stays(3); }, nullptr, stack + sizeof stack, &copy), kal_ok)));
        ::kill(static_cast<pid_t>(copy.h), SIGTERM);
        int status = 0;
        ::waitpid(static_cast<pid_t>(copy.h), &status, 0);
        expect(fatal(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM)) << "the copy " << i << " that was asked at once: " << status;
    }

    const int told = asked([](void*) {
        const kal_u32* its = kal_process_stop_requested();
        if (its == nullptr || *its != 0) ::_exit(4);
        says_ready();
        for (int i = 0; i < 5000 && *its == 0; ++i) ::usleep(1000);
        ::_exit(*its != 0 ? 7 : 5);
    }, SIGTERM);
    expect(WIFEXITED(told) && WEXITSTATUS(told) == 7) << "a copy that asks is told of its own requests: " << told;

    const int ignored = asked([](void*) {
        says_ready();
        ::usleep(100000);
        ::_exit(8);
    }, SIGHUP);
    expect(WIFEXITED(ignored) && WEXITSTATUS(ignored) == 8) << "what its starter had ignored is ignored: " << ignored;

    std::signal(SIGTERM, [](int) { heard = 1; });
    const int its_own = asked([](void*) {
        says_ready();
        for (int i = 0; i < 5000 && !heard; ++i) ::usleep(1000);
        ::_exit(heard ? 9 : 5);
    }, SIGTERM);
    expect(WIFEXITED(its_own) && WEXITSTATUS(its_own) == 9) << "what the program arranged itself since is the copy's: " << its_own;

    expect(eq(*word, had)) << "the program's own word is as it was";
}};
