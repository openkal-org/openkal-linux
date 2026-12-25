// A program of this system that uses a library written above openkal (openkal 0.27.5,
// clause 10.2): it states that the process is its own by defining `openkal_process_lent',
// and what it arranged is found as it left it.
//
//   1. nothing is arranged before the program begins: no treatment of a signal, no stack for
//      handlers, no policy of the process's memory;
//   2. a write that nobody reads is reported, by eight contexts at once, and no SIGPIPE
//      reaches the program: not where the write moved some bytes first, not where the
//      program withholds the signal, and one of the program's own that waits is left to it;
//   3. the first directory is the one the program works in, and the second its root,
//      whenever a name beneath them is used; neither is held;
//   4. the named values are those the program has now;
//   5. a started program begins with SIGPIPE as this program has it;
//   6. what needs the program's signals is not claimed, and refused.
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
import openkal.macros;
import openkal.types;
import openkal.env;
import openkal.fs;
import openkal.process;
import openkal.prof;
import openkal.stream;
import openkal.debug;
import openkal.version;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;

extern "C" const int openkal_process_lent = 1;

namespace {
constexpr int kArranged[] = { SIGPIPE, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTERM, SIGINT, SIGHUP, SIGPROF };

struct treatment { struct sigaction act; bool operator==(const treatment& o) const { return act.sa_handler == o.act.sa_handler; } };
using treatments = std::vector<treatment>;
treatments now() {
    treatments all;
    for (const int s : kArranged) { treatment t{}; ::sigaction(s, nullptr, &t.act); all.push_back(t); }
    return all;
}
// Before any initialiser of openkal's (its first is of priority 101).
struct sigaction g_started[std::size(kArranged)];
[[gnu::constructor(100)]] void observe() { for (std::size_t i = 0; i < std::size(kArranged); ++i) ::sigaction(kArranged[i], nullptr, &g_started[i]); }

std::atomic<int> g_signals = 0;
void count(int) { ++g_signals; }

// A pipe whose reader is gone, as openkal's stream.
struct unread {
    int fd = -1;
    unread() { int p[2]; if (::pipe2(p, O_CLOEXEC) == 0) { ::close(p[0]); fd = p[1]; } }
    ~unread() { ::close(fd); }
    kal_stream stream() const { return kal_stream{ static_cast<kal_uintptr>(fd) }; }
};

bool waits(int signo) { sigset_t s; ::sigpending(&s); return ::sigismember(&s, signo) == 1; }

kal_dir granted(kal_uintptr index, std::string* name = nullptr) {
    kal_dir d{}; char n[4096]; kal_uintptr len = 0;
    if (kal_fs_preopen(index, &d, n, sizeof n, &len) != kal_ok) return kal_dir{};
    if (name) name->assign(n, len);
    return d;
}

std::string read_beneath(kal_dir d, const std::string& name) {
    kal_file f{}; char text[256];
    if (kal_fs_open(d, name.data(), name.size(), kal::macros::KAL_OPEN_READ_M, &f) != kal_ok) return "<refused>";
    const kal_intptr n = kal_fs_read_at(f, text, sizeof text, 0);
    kal_close(kal_handle{ kal::macros::KAL_KIND_FILE_M, f.h });
    return n < 0 ? "<unread>" : std::string(text, static_cast<std::size_t>(n));
}

int descriptors() {
    int n = 0;
    for ([[maybe_unused]] auto const& e : fs::directory_iterator("/proc/self/fd")) ++n;
    return n;
}

struct scratch {
    fs::path at, before = fs::current_path();
    scratch() {
        std::string form = (fs::temp_directory_path() / "okl-lent-XXXXXX").string();
        at = ::mkdtemp(form.data());
        for (const char* d : { "one", "two" }) { fs::create_directory(at / d); std::ofstream(at / d / "name") << d; }
    }
    ~scratch() { fs::current_path(before); fs::remove_all(at); }
};

std::string variable(const char* name) {
    char v[256]; const kal_intptr n = kal_env_var(name, std::strlen(name), v, sizeof v);
    return n < 0 ? "<none>" : std::string(v, static_cast<std::size_t>(n));
}

// This program again, as the child `mode', through openkal, working in `work'; its status.
int started(const char* mode, kal_dir work) {
    const std::vector<std::string> command = child_command(mode);
    std::vector<const char*> argv; std::vector<kal_uintptr> lens;
    for (auto const& a : command) { argv.push_back(a.c_str()); lens.push_back(a.size()); }
    const std::string self = fs::read_symlink("/proc/self/exe").string();
    const kal_dir root = granted(1);
    const kal_spawn how{ root, work, nullptr, nullptr, 0, 0 };
    kal_process p{}; int status = -1, terminated = 0;
    if (kal_process_spawn(&how, self.c_str() + 1, self.size() - 1, argv.data(), lens.data(), argv.size(),
                          nullptr, nullptr, 0, nullptr, &p) != kal_ok) return -1;
    kal_process_wait(p, &status, &terminated);
    kal_close(kal_handle{ kal::macros::KAL_KIND_PROCESS_M, p.h });
    return terminated ? 128 + status : status;
}
}  // namespace

child treats_sigpipe{"treats-sigpipe", [](std::vector<std::string>) { return g_started[0].sa_handler == SIG_IGN ? 7 : 0; }};
child works_in{"works-in", [](std::vector<std::string>) { return fs::current_path().filename() == "two" ? 0 : 5; }};
child economical{"economical", [](std::vector<std::string>) {
    return kal_env_resources() != 2 ? 4 : ::prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) == 0 ? 0 : 5;
}};
child in_a_root{"in-a-root", [](std::vector<std::string> at) {
    // 77: this system lets no ordinary program change its root.
    if (::unshare(CLONE_NEWUSER) != 0) return 77;
    const kal_dir root = granted(1);
    if (::chroot(at.at(0).c_str()) != 0 || ::chdir("/") != 0) return 77;
    std::string name;
    if (read_beneath(root, "one/name") != "one") return 1;
    if (read_beneath(granted(0, &name), "two/name") != "two") return 2;
    return name == "/." ? 0 : 3;
}};
child faults{"faults", [](std::vector<std::string>) { *static_cast<volatile int*>(nullptr) = 1; return 0; }};

UTest nothing_is_arranged{"nothing_is_arranged_before_the_program_begins", [] {
    treatments started;
    for (auto const& a : g_started) started.push_back(treatment{ a });
    expect(started == now()) << "every signal is treated as this program was started with";
    stack_t alternate{};
    ::sigaltstack(nullptr, &alternate);
    expect((alternate.ss_flags & SS_DISABLE) != 0) << "no stack for handlers";
    ::setenv("KAL_RESOURCES", "economy", 1);
    const std::vector<std::string> command = child_command("economical");
    std::vector<char*> argv;
    for (auto const& a : command) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    const pid_t p = ::fork();
    if (p == 0) { ::execv("/proc/self/exe", argv.data()); ::_exit(93); }
    int st = 0; ::waitpid(p, &st, 0);
    ::unsetenv("KAL_RESOURCES");
    expect(WIFEXITED(st) && WEXITSTATUS(st) == 0) << "a preference is answered and applied to nothing" << st;
}};

UTest a_fault_is_the_programs{"a_fault_is_ended_as_the_program_has_it", [] {
    int err[2];
    expect(::pipe2(err, O_CLOEXEC) == 0) << "a pipe";
    const std::vector<std::string> command = child_command("faults");
    std::vector<char*> argv;
    for (auto const& a : command) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    const pid_t p = ::fork();
    if (p == 0) { ::dup2(err[1], 2); ::execv("/proc/self/exe", argv.data()); ::_exit(93); }
    ::close(err[1]);
    std::string said; char b[512];
    for (ssize_t n; (n = ::read(err[0], b, sizeof b)) > 0; ) said.append(b, static_cast<std::size_t>(n));
    ::close(err[0]);
    int st = 0; ::waitpid(p, &st, 0);
    expect(said.find("openkal: fault") == std::string::npos) << "no report is made of it" << said;
}};

UTest a_write_nobody_reads{"a_write_nobody_reads_is_reported", [] {
    const treatments before = now();
    struct sigaction mine{}, was{};
    mine.sa_handler = count;
    ::sigaction(SIGPIPE, &mine, &was);
    {
        const unread p;
        expect(kal_stream_write(p.stream(), "x", 1) == -static_cast<kal_intptr>(kal_err_closed)) << "the condition is reported";
        std::vector<std::thread> all;
        std::atomic<int> reported = 0;
        for (int t = 0; t < 8; ++t)
            all.emplace_back([&] {
                const unread q;
                for (int i = 0; i < 2000; ++i) reported += kal_stream_write(q.stream(), "x", 1) < 0;
            });
        for (auto& t : all) t.join();
        expect(eq(reported.load(), 16000)) << "by eight contexts at once";
        expect(eq(g_signals.load(), 0)) << "and no signal reaches the program";
        expect(::write(p.fd, "x", 1) < 0 && g_signals.load() == 1) << "the program's own write raises it as before";
    }
    {   // The reader leaves while the write waits for room.
        int p[2];
        expect(::pipe2(p, O_CLOEXEC) == 0) << "a pipe";
        g_signals = 0;
        std::vector<char> much(1 << 20, 'x');
        kal_intptr moved = 0;
        std::thread writer([&] { moved = kal_stream_write(kal_stream{ static_cast<kal_uintptr>(p[1]) }, much.data(), much.size()); });
        char some[65536];
        for (int i = 0; i < 4; ++i) (void)!::read(p[0], some, sizeof some);
        ::close(p[0]);
        writer.join();
        ::close(p[1]);
        expect(moved > 0 && moved < static_cast<kal_intptr>(much.size())) << "the bytes it moved" << moved;
        expect(eq(g_signals.load(), 0)) << "and no signal";
    }
    ::sigaction(SIGPIPE, &was, nullptr);
    {   // Withheld by the program itself.
        const unread p;
        sigset_t pipe, mask;
        ::sigemptyset(&pipe); ::sigaddset(&pipe, SIGPIPE);
        ::pthread_sigmask(SIG_BLOCK, &pipe, &mask);
        expect(kal_stream_write(p.stream(), "x", 1) < 0 && !waits(SIGPIPE)) << "none is left waiting by our write";
        expect(::write(p.fd, "x", 1) < 0 && waits(SIGPIPE)) << "one of the program's own waits";
        expect(kal_stream_write(p.stream(), "x", 1) < 0 && waits(SIGPIPE)) << "and is left to it";
        const timespec none{};
        ::sigtimedwait(&pipe, nullptr, &none);
        sigset_t after;
        ::pthread_sigmask(SIG_SETMASK, &mask, &after);
        expect(::sigismember(&after, SIGPIPE) == 1) << "the program's mask is the program's";
    }
    expect(before == now()) << "every signal is treated as before";
}};

UTest directories{"the_directories_are_the_programs_when_they_are_used", [] {
    const scratch s;
    const int held = descriptors();
    std::string name;
    fs::current_path(s.at / "one");
    const kal_dir first = granted(0, &name);
    expect(eq(kal_fs_preopen_count(), kal_uintptr{ 2 })) << "two are granted";
    expect(eq(name, (s.at / "one").string())) << "the first has the name of the directory";
    expect(eq(read_beneath(first, "name"), std::string("one"))) << "a name beneath it";
    fs::current_path(s.at / "two");
    expect(eq(read_beneath(first, "name"), std::string("two"))) << "the same handle after the program works elsewhere";
    granted(0, &name);
    expect(eq(name, (s.at / "two").string())) << "and its name";
    expect(eq(started("works-in", first), 0)) << "a program started in it";

    kal_uintptr it = 0; char entry[64]; kal_uintptr n = 0; int kind = 0, seen = 0;
    if (kal_fs_list_begin(first, &it) == kal_ok)
        while (kal_fs_list_next(first, &it, entry, sizeof entry, &n, &kind) == kal_ok && n != 0) seen += std::string_view(entry, n) == "name";
    expect(eq(seen, 1)) << "it is listed";
    kal_dir own{};
    expect(kal_fs_open_dir(first, ".", 1, &own) == kal_ok) << "a directory opened from it";
    fs::current_path(s.at / "one");
    expect(eq(read_beneath(own, "name"), std::string("two"))) << "is that directory from then on";
    kal_close(kal_handle{ kal::macros::KAL_KIND_DIR_M, own.h });
    kal_close(kal_handle{ kal::macros::KAL_KIND_DIR_M, first.h });
    expect(eq(read_beneath(first, "name"), std::string("one"))) << "a granted directory is not the caller's to release";

    fs::current_path("/");
    const kal_dir root = granted(1);
    granted(0, &name);
    expect(eq(name, std::string("/."))) << "at the root the two names are distinct";
    expect(eq(read_beneath(root, (s.at / "two/name").relative_path().string()), std::string("two"))) << "a name beneath the root";
    expect(eq(descriptors(), held)) << "no descriptor is held";

    const std::vector<std::string> at{ s.at.string() };
    const std::vector<std::string> command = child_command("in-a-root", at);
    std::vector<char*> argv;
    for (auto const& a : command) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    const pid_t p = ::fork();
    if (p == 0) { ::execv("/proc/self/exe", argv.data()); ::_exit(93); }
    int st = 0; ::waitpid(p, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) std::puts("note: this system lets no ordinary program change its root; not observed");
    else expect(WIFEXITED(st) && WEXITSTATUS(st) == 0) << "after the program changed its root, names begin at that root" << st;
}};

UTest values{"the_named_values_are_the_programs_now", [] {
    expect(eq(variable("OKL_LENT"), std::string("<none>"))) << "not there yet";
    for (int i = 0; i < 200; ++i) ::setenv(("OKL_LENT_" + std::to_string(i)).c_str(), "x", 1);   // the vector moves
    ::setenv("OKL_LENT", "one", 1);
    expect(eq(variable("OKL_LENT"), std::string("one"))) << "set by the program";
    ::setenv("OKL_LENT", "two", 1);
    expect(eq(variable("OKL_LENT"), std::string("two"))) << "changed by the program";
    ::unsetenv("OKL_LENT");
    expect(eq(variable("OKL_LENT"), std::string("<none>"))) << "taken away by the program";
    char** const all = environ;
    environ = nullptr;      // what clearenv leaves
    expect(eq(kal_env_var_count(), kal_uintptr{ 0 })) << "none, where the program has none";
    environ = all;
}};

UTest started_programs{"a_started_program_begins_as_this_one_treats_the_signal", [] {
    struct sigaction was{};
    ::sigaction(SIGPIPE, nullptr, &was);
    ::signal(SIGPIPE, SIG_DFL);
    expect(eq(started("treats-sigpipe", granted(0)), 0)) << "at its default";
    ::signal(SIGPIPE, SIG_IGN);
    expect(eq(started("treats-sigpipe", granted(0)), 7)) << "ignored by this program";
    ::sigaction(SIGPIPE, &was, nullptr);
}};

UTest claims{"what_needs_the_programs_signals_is_not_claimed", [] {
    const kal_uintptr process = kal_props(kal::macros::KAL_IFACE_PROCESS_M);
    expect((process & kal::macros::KAL_PROCESS_PROP_LENT_M) != 0) << "the statement is kept to";
    expect((process & kal::macros::KAL_PROCESS_PROP_STOP_REQUESTED_M) == 0 && kal_process_stop_requested() == nullptr) << "requests to end";
    expect(kal_props(kal::macros::KAL_IFACE_PROF_M) == 0 && kal_prof_sample_begin(100) == kal_err_not_supported) << "samples";
    expect(kal_props(kal::macros::KAL_IFACE_DEBUG_M) == 0) << "the report of a fault";
}};
