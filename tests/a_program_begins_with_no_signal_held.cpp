// A program started through `kal_process_spawn' holds no signal, whatever its caller holds (0.28.14): an application of
// Android holds SIGUSR1 in every thread, and what it starts would never hear it. What the caller holds stays as it was.
#include <csignal>
#include <string>
#include <vector>
import openkal.types;
import openkal.env;
import openkal.fs;
import openkal.process;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

child held{"held", [](std::vector<std::string>) {
    sigset_t now;
    ::sigprocmask(SIG_BLOCK, nullptr, &now);
    int n = 0;
    for (int s = 1; s < 32; ++s) n += ::sigismember(&now, s) == 1;
    return n;
}};

UTest a_program_begins_with_no_signal_held{"a_program_begins_with_no_signal_held", [] {
    char self[4096];
    const kal_intptr n = kal_env_image(self, sizeof self);
    kal_dir root{};
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char name[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, name, sizeof name, &l) == kal_ok && l == 1 && name[0] == '/') root = d;
    }
    if (n <= 0 || root.h == 0) { fail("the program's own image is named"); return; }
    const std::vector<std::string> command = child_command("held");
    std::vector<const char*> words;
    std::vector<kal_uintptr> lengths;
    for (const auto& a : command) { words.push_back(a.c_str()); lengths.push_back(a.size()); }

    sigset_t some, before, after;
    ::sigemptyset(&some);
    ::sigaddset(&some, SIGUSR1), ::sigaddset(&some, SIGCHLD);
    ::sigprocmask(SIG_BLOCK, &some, &before);
    const kal_spawn how{ root, root, nullptr, nullptr, 0, 0 };
    kal_process p{};
    int status = -1, terminated = 0;
    const int started = kal_process_spawn(&how, self + 1, static_cast<kal_uintptr>(n) - 1, words.data(), lengths.data(), words.size(),
                                          nullptr, nullptr, 0, nullptr, &p);
    if (started == kal_ok) kal_process_wait(p, &status, &terminated);
    ::sigprocmask(SIG_SETMASK, &before, &after);
    expect(eq(started, kal_ok));
    expect(eq(status, 0)) << "the program holds a signal its caller held";
    expect(::sigismember(&after, SIGUSR1) == 1) << "the caller still holds what it held";
}};
