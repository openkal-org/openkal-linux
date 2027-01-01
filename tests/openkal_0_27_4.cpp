// What openkal-linux 0.28.7 does for openkal 0.27.4, as this kernel does it, observed with programs that know
// nothing of openkal: the system's shell and what it starts.
//
// A GRANT IS FOUND AT ITS NAME (clause 7.27) by a shell, over a directory whose changes are kept apart
// (clause 7.30): it works on the project at the project's own path, and the project does not change.
//
// A CONFINED PROGRAM FINDS NOTHING ELSE, is the second program of a process space whose first is not to be
// read, ends as any child does, and leaves what it started in the background running.
//
// A SHELL STARTS AN IMAGE AS IT STARTS A PROGRAM (clause 7.29), confined or not. The loader is this test: a note
// of its file says that it is one, and started with an image it says which.
//
// A NETWORK OF ITS OWN (clause 7.28) is the loopback. A KEPT UNIT (clause 7.26) is a control group: a program
// that left its group and session is listed, paused, limited and ended with it.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <ranges>
#include <sstream>
#include <string>
#include <vector>
#include <fcntl.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
import openkal.types;
import openkal.fs;
import openkal.process;
import openkal.stream;
import openkal.time;
import openkal.conn;
import openkal.version;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;

__asm__(".pushsection .note.openkal.loader, \"a\", %note\n .balign 4\n .long 8, 0, 7\n .asciz \"OPENKAL\"\n .popsection");
[[gnu::constructor]] static void run_an_image(int argc, char** argv, char**) {
    if (argc < 2 || std::strstr(argv[1], "openkal-image") == nullptr) return;
    std::printf("loaded %s with %s\n", argv[1], argc > 2 ? argv[2] : "nothing");
    std::fflush(stdout);
    ::_exit(3);
}

namespace {

kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return kal_dir{};
}
kal_dir open_dir(const std::string& path) {
    kal_dir d{};
    const std::string rest = path == "/" ? "." : path.substr(1);
    kal_fs_open_dir(root(), rest.data(), rest.size(), &d);
    return d;
}
std::string text_of(const fs::path& p) {
    std::ifstream f(p);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}
void put(const fs::path& p, const std::string& text) { std::ofstream(p) << text; }

// A directory of this test's own, removed with what is in it.
struct scratch {
    fs::path at;
    scratch() {
        char t[] = "/tmp/openkal-0-27-4-XXXXXX";
        at = fs::path(::mkdtemp(t));
    }
    ~scratch() { std::error_code e; fs::remove_all(at, e); }
};

struct outcome {
    int         spawned = -1, status = -1, terminated = -1;
    std::string said;
};
struct granted { kal_dir dir; std::string name; };

// Runs a line of the system's shell with the given grants, and gathers what it wrote until nobody holds
// its output any more.
struct shell {
    std::vector<granted> grants;
    kal_uintptr flags = 0;
    kal_dir     work{};
    kal_job*    unit = nullptr;
    int         input = -1;

    int start(const std::string& line, kal_process& out, kal_stream& mine) const {
        kal_stream theirs{};
        kal_process_pipe(&mine, &theirs);
        std::vector<kal_preopen> g;
        for (const auto& x : grants) g.push_back({ x.dir, x.name.data(), x.name.size() });
        const char* argv[3] = { "sh", "-c", line.c_str() };
        const kal_uintptr lens[3] = { 2, 2, line.size() };
        const char* env[1] = { "PATH=/usr/bin:/bin" };
        const kal_uintptr env_lens[1] = { 18 };
        const kal_spawn how{ root(), work.h != 0 ? work : root(), unit, g.empty() ? nullptr : g.data(), g.size(),
                             flags | (input < 0 ? kal::process::null_in_flag.bits : 0) };
        const kal_spawn_streams s{ { input < 0 ? 0u : static_cast<kal_uintptr>(input) }, theirs, theirs };
        const int e = kal_process_spawn(&how, "bin/sh", 6, argv, lens, 3, env, env_lens, 1, &s, &out);
        kal::process::close_pipe(theirs);
        return e;
    }
    outcome run(const std::string& line) const {
        outcome o;
        kal_process p{};
        kal_stream mine{};
        o.spawned = start(line, p, mine);
        char b[4096];
        for (kal_intptr n; o.spawned == kal_ok && (n = kal_stream_read(mine, b, sizeof b)) > 0;) o.said.append(b, static_cast<std::size_t>(n));
        kal::process::close_pipe(mine);
        if (o.spawned != kal_ok) return o;
        kal_process_wait(p, &o.status, &o.terminated);
        kal::process::close(p);
        return o;
    }
};

// What a program of this system needs in order to start, read-only as the system has it.
std::vector<granted> system_directories() {
    std::vector<granted> g;
    for (const char* n : { "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc" })
        if (fs::is_directory(n)) {
            kal_dir_rights r{};
            r.self_size = sizeof r;
            r.flags = kal::fs::dir_read_only.bits;
            kal_dir less{};
            const kal_dir d = open_dir(n);
            kal_fs_dir_attenuate(d, &r, &less);
            kal::fs::close(d);
            g.push_back({ less, n });
        }
    return g;
}

constexpr auto confined = kal::process::grant_names_flag | kal::process::confine_flag;

}  // namespace

UTest names{"a_shell_works_on_a_branch_at_the_projects_own_path", [] {
    if (!kal::process::has(kal::process::grant_names)) { skip("this system lets no program of this user show another one a name"); return; }
    scratch t;
    fs::create_directories(t.at / "project" / "deep");
    fs::create_directories(t.at / "kept");
    put(t.at / "project" / "a.txt", "base\n");
    put(t.at / "project" / "deep" / "gone.txt", "base\n");
    const kal_dir base = open_dir(t.at / "project"), kept = open_dir(t.at / "kept");
    if ((kal_fs_props(kept) & kal::fs::apart.bits) == 0) { skip("the volume of /tmp keeps no changes apart"); return; }
    kal_dir branch{};
    expect(fatal(kal_fs_dir_apart(base, kept, &branch) == kal_ok)) << "a branch of the project is made";

    shell sh;
    sh.flags = kal::process::grant_names_flag.bits;
    sh.grants = { { branch, t.at / "project" } };
    sh.work = branch;
    const outcome o = sh.run("pwd; cat a.txt; echo changed > a.txt; echo new > " + (t.at / "project" / "new.txt").string() + "; rm deep/gone.txt; mv deep moved || echo a directory is not moved; id -u");
    expect(o.spawned == kal_ok && o.status == 0) << "the shell is started and ends well (" << o.spawned << ", " << o.status << ")";
    expect(o.said.starts_with((t.at / "project").string() + "\nbase\n")) << "it is in the project's own path and reads its files: " << o.said;
    expect(o.said.ends_with(std::to_string(::getuid()) + "\n")) << "as the user its starter is";
    expect(text_of(t.at / "project" / "a.txt") == "base\n" && !fs::exists(t.at / "project" / "new.txt") && fs::exists(t.at / "project" / "deep" / "gone.txt"))
        << "the project does not change";
    char b[16];
    kal_file f{};
    expect(kal::fs::open_file(branch, "a.txt", 5, kal::fs::open::read, &f) == kal_ok && kal_stream_read(kal::fs::stream_of(f), b, sizeof b) == 8 && std::memcmp(b, "changed\n", 8) == 0)
        << "and the branch's holder reads what the shell wrote";
    kal::fs::close(f);

    // Held by whoever still has it, and by nobody afterwards.
    kal_process p{};
    kal_stream mine{};
    expect(sh.start("read line; echo done", p, mine) == kal_ok);
    kal::fs::close(branch);
    kal_dir again{};
    outcome waiting;
    // `read' ends at once (its input is the null device), so the program itself is the holder for a moment only;
    // a longer one is asked for with a sleep.
    kal_process_wait(p, &waiting.status, &waiting.terminated);
    kal::process::close(p);
    kal::process::close_pipe(mine);
    int e = kal_err_again;
    for (int i = 0; i < 200 && e == kal_err_again; ++i) { e = kal_fs_dir_apart(base, kept, &again); if (e == kal_err_again) kal_time_sleep(5000000); }
    expect(e == kal_ok) << "once its holder and the program have let it go, it is made again (" << e << ")";
    sh.grants[0].dir = again;
    sh.work = again;
    expect(sh.start("sleep 30", p, mine) == kal_ok);
    kal::fs::close(again);
    expect(kal_fs_dir_apart(base, kept, &again) == kal_err_again) << "a program that finds it at its name holds it, although no handle is left";
    kal_process_terminate(p);
    kal_process_wait(p, &waiting.status, &waiting.terminated);
    expect(waiting.terminated == 1 && waiting.status == SIGTERM) << "it ends by the request to end";
    kal::process::close(p);
    kal::process::close_pipe(mine);
    kal::fs::close(base);
    kal::fs::close(kept);
}};

// What the first directory of this program is called, for one that is started in it.
child first_name{"first-name", [](std::vector<std::string>) {
    kal_dir d{};
    char n[256];
    kal_uintptr len = 0;
    if (kal_fs_preopen(0, &d, n, sizeof n, &len) != kal_ok) return 1;
    std::printf("%.*s\n", static_cast<int>(len), n);
    return 0;
}};

// THE MOUNT BEHIND SUCH A HANDLE IS ATTACHED NOWHERE, so no name leads to it from a program's root, and the
// kernel has none to answer (`getcwd'). A start that asks for its grants at their names gives it one.
UTest unnamed{"a_program_started_in_a_branch_has_a_name_for_it_where_its_start_gives_one", [] {
    scratch t;
    fs::create_directories(t.at / "project");
    fs::create_directories(t.at / "kept");
    put(t.at / "project" / "a.txt", "base\n");
    const kal_dir base = open_dir(t.at / "project"), kept = open_dir(t.at / "kept");
    kal_dir branch{};
    if (kal_fs_dir_apart(base, kept, &branch) != kal_ok) { skip("no changes are kept apart here"); return; }
    fs::copy_file("/proc/self/exe", t.at / "self");
    std::string self = (t.at / "self").string();
    for (const std::string& a : child_command("first-name") | std::views::drop(1)) self += " '" + a + "'";

    shell sh;
    sh.work = branch;
    const outcome without = sh.run("cat a.txt; /bin/pwd 2> /dev/null || echo no name; " + self);
    expect(without.spawned == kal_ok && without.said.ends_with("base\nno name\n.\n"))
        << "it reads the files, has no name for the directory, and is told none that leads nowhere: " << without.said;
    if (kal::process::has(kal::process::grant_names)) {
        sh.grants = { { branch, t.at / "project" } };
        sh.flags = kal::process::grant_names_flag.bits;
        const outcome with = sh.run("/bin/pwd; " + self);
        const std::string at = (t.at / "project").string() + "\n";
        expect(with.spawned == kal_ok && with.said == at + at) << "at the name it is granted by, that is its name: " << with.said;
    }
    kal::fs::close(branch);
    kal::fs::close(base);
    kal::fs::close(kept);
}};

UTest confinement{"a_confined_shell_finds_its_grants_and_no_program_outside", [] {
    if (!kal::process::has(kal::process::confine_programs)) { skip("this system lets no program of this user confine another"); return; }
    scratch t;
    fs::create_directories(t.at / "work");
    put(t.at / "work" / "a.txt", "granted\n");
    put(t.at / "secret.txt", "secret\n");
    shell sh;
    sh.grants = system_directories();
    const kal_dir work = open_dir(t.at / "work");
    sh.grants.push_back({ work, "/work" });
    sh.work = work;
    sh.flags = confined.bits;

    outcome o = sh.run("ls /; echo --; pwd; cat a.txt; echo $$; cat /proc/1/comm");
    expect(o.spawned == kal_ok && o.status == 0) << "the shell is started (" << o.spawned << ", " << o.status << "): " << o.said;
    std::string expected;
    std::vector<std::string> top{ "dev", "proc", "work" };
    for (std::size_t i = 0; i + 1 < sh.grants.size(); ++i) top.push_back(sh.grants[i].name.substr(1));
    std::sort(top.begin(), top.end());
    for (const auto& n : top) expected += n + "\n";
    expect(o.said == expected + "--\n/work\ngranted\n2\nopenkal-reaper\n") << "it finds its grants, /dev and /proc, and runs beside a reaper: " << o.said;

    o = sh.run("cat " + (t.at / "secret.txt").string() + "; echo x > /x; echo x > /usr/x; cat /proc/1/maps; ls /proc/1/fd; ls -d /sys");
    expect(o.status != 0 && o.said.find("secret\n") == std::string::npos) << "it does not find what was not granted: " << o.said;
    expect(o.said.find("Read-only file system") != std::string::npos) << "it is told that nothing is written elsewhere: " << o.said;
    o = sh.run("cat /proc/1/maps && echo readable; echo written > /dev/null && echo null; test -w /dev/shm && echo shared; test -r /dev/urandom && echo random");
    expect(o.said.find("readable") == std::string::npos && o.said.ends_with("null\nshared\nrandom\n")) << "the reaper is not to be read, and the devices serve: " << o.said;

    // Its preopens are the directories as IT finds them: nothing is reached upward from one.
    o = sh.run("readlink /proc/self/fd/3; test -e /proc/self/fd/3/../../../../../.." + (t.at / "secret.txt").string() + " && echo reached; exit 7");
    expect(o.said == "/usr\n" && o.status == 7 && o.terminated == 0) << "a grant's descriptor is of the program's own names, and its status is its own: " << o.said << " " << o.status;

    kal_process outside{};
    kal_stream unread{};
    shell plain;
    expect(plain.start("sleep 30", outside, unread) == kal_ok);
    kal_program_info info{};
    info.self_size = sizeof info;
    kal_process_info(outside, kal::process::info::id, &info);
    o = sh.run("kill -0 " + std::to_string(info.id) + " && echo reached; kill -9 -1; echo unharmed");
    expect(o.said.find("reached") == std::string::npos) << "no program outside is reached: " << o.said;
    kal_process_info(outside, kal::process::info::id, &info);
    expect(info.ended == 0) << "nor ended by a signal to every program";
    kal_process_terminate(outside);
    int st = 0, te = 0;
    kal_process_wait(outside, &st, &te);
    kal::process::close(outside);
    kal::process::close_pipe(unread);

    // The computer has the name it had, and it is the start's own: whoever started it may give another without renaming this one.
    char here[256]{};
    const auto names = ::readlink("/proc/self/ns/uts", here, sizeof here - 1);
    o = sh.run("cat /proc/sys/kernel/hostname; readlink /proc/self/ns/uts");
    expect(o.said.starts_with(text_of("/proc/sys/kernel/hostname")) && names > 0 && !o.said.ends_with(std::string{here} + "\n")) << o.said << here;

    o = sh.run("kill -TERM $$; echo not reached");
    expect(o.terminated == 1 && o.status == SIGTERM && o.said.empty()) << "a program ended by a signal is reported so (" << o.terminated << ", " << o.status << ")";

    // The shell ends at once, the reader sees the end of what it wrote, and what it left goes on.
    const kal_u64 before = kal_time_monotonic();
    o = sh.run("(sleep 0.4; echo later > /work/later.txt) > /dev/null 2>&1 & echo now");
    expect(o.said == "now\n" && kal_time_monotonic() - before < 350000000u) << "nothing of the start holds the program's output";
    for (int i = 0; i < 400 && !fs::exists(t.at / "work" / "later.txt"); ++i) kal_time_sleep(5000000);
    expect(fs::exists(t.at / "work" / "later.txt")) << "a program started in the background outlives the one that started it";
    for (const auto& g : sh.grants) kal::fs::close(g.dir);
}};

UTest terminal{"a_confined_program_puts_no_input_into_the_terminal_it_shares", [] {
    if (!kal::process::has(kal::process::confine_programs)) { skip("this system lets no program of this user confine another"); return; }
    if (!fs::exists("/usr/bin/python3")) { skip("the request is made with python3, which is not here"); return; }
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) { fail("a pseudo-terminal is made"); return; }
    shell sh;
    sh.input = ::open(::ptsname(master), O_RDWR | O_NOCTTY | O_CLOEXEC);
    sh.grants = system_directories();
    sh.work = sh.grants[0].dir;
    sh.flags = confined.bits;
    const outcome o = sh.run("python3 -c 'import fcntl, termios\ntry: fcntl.ioctl(0, termios.TIOCSTI, b\"x\")\nexcept OSError as e: print(e.errno)'");
    expect(o.said == "1\n") << "the request is refused by the filter (EPERM): " << o.said;
    // It has a name, by which it is opened again.
    const outcome named = sh.run("tty && echo written > $(tty)");
    expect(named.said == "/dev/console\n" && named.status == 0) << "the terminal is found by the name it has there: " << named.said;
    ::fcntl(master, F_SETFL, O_NONBLOCK);
    char back[64] = {};
    expect(::read(master, back, sizeof back - 1) > 0 && std::strstr(back, "written") != nullptr) << "what is written to it by that name is on it: " << back;
    // One that is started at no terminal has none by that name.
    ::close(sh.input);
    sh.input = -1;
    expect(sh.run("test -e /dev/console || echo none").said == "none\n");
    ::close(master);
    for (const auto& g : sh.grants) kal::fs::close(g.dir);
}};

UTest images{"a_shell_starts_an_image_as_it_starts_a_program", [] {
    if (!kal::process::has(kal::process::starts_images)) { skip("this system has no program formats of a program's own"); return; }
    scratch t;
    char header[64] = "\x7f" "ELF\2\1\1\0\0" "OPENKAL";
    header[16] = 2;
    std::ofstream(t.at / "openkal-image", std::ios::binary).write(header, sizeof header);
    put(t.at / "openkal-image.oke", "an image by its name's ending\n");
    for (const char* n : { "openkal-image", "openkal-image.oke" }) fs::permissions(t.at / n, fs::perms::owner_all);
    for (const bool alone : { false, true }) {
        if (alone && !kal::process::has(kal::process::confine_programs)) break;
        shell sh;
        sh.work = open_dir(t.at);
        sh.flags = kal::process::starts_images_flag.bits;
        if (alone) {
            sh.flags |= confined.bits;
            sh.grants = system_directories();
            // What this test needs to run as the loader: its own libraries, wherever they are.
            for (const char* n : { "/home", "/opt", "/root" }) if (fs::is_directory(n) && t.at.string().find(n) != 0) sh.grants.push_back({ open_dir(n), n });
            sh.grants.push_back({ sh.work, "/work" });
        }
        const outcome o = sh.run("./openkal-image.oke one; echo $?; ./openkal-image; id -u");
        expect(o.said == "loaded ./openkal-image.oke with one\n3\nloaded ./openkal-image with nothing\n" + std::to_string(::getuid()) + "\n")
            << (alone ? "confined: " : "with the system's names: ") << "both are run by their loader, as the same user (" << o.spawned << ", " << o.status << "): " << o.said;
        kal::fs::close(sh.work);
    }
}};

UTest network{"a_shell_with_a_network_of_its_own_has_the_loopback", [] {
    if (!kal::process::has(kal::process::own_network)) { skip("this system gives no program of this user a network"); return; }
    shell sh;
    sh.flags = kal::process::own_network_flag.bits;
    const outcome o = sh.run("tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '; cat /proc/net/fib_trie | grep -c 127.0.0.1");
    expect(o.said.starts_with("lo\n") && !o.said.ends_with("\n0\n")) << "it has one device, which is up: " << o.said;
}};

UTest units{"a_kept_unit_holds_what_left_its_group_and_session", [] {
    if (!kal::process::has(kal::process::keep_unit)) { skip("this system hands no control group to this user's programs"); return; }
    kal_job unit{};
    shell sh;
    sh.unit = &unit;
    sh.flags = kal::process::keep_unit_flag.bits;
    outcome o = sh.run("for i in 1 2; do setsid sh -c 'while :; do :; done' > /dev/null 2>&1 & done; echo $$");
    if (o.spawned == kal_err_not_supported) { skip("the service manager gave this start no control group"); return; }
    expect(o.spawned == kal_ok && o.status == 0) << "a kept unit is formed (" << o.spawned << ")";
    kal_uintptr n = 0;
    kal_u64 ids[8]{};
    const auto members = [&] { kal_process_job_members(unit, ids, 8, &n); return n; };
    expect(members() == 2) << "the two that left the shell's session are its programs, and the shell is not any more: " << n;

    kal_process one{};
    char name[32]{};
    expect(kal_process_open_id(ids[0], &one) == kal_ok);
    // Until it is a shell again it is the program that left the session for it.
    std::string called;
    for (int i = 0; i < 400 && called != "sh"; ++i) {
        const kal_intptr l = kal_process_name(one, name, sizeof name);
        called.assign(name, l > 0 ? static_cast<std::size_t>(l) : 0);
        if (called != "sh") kal_time_sleep(5000000);
    }
    expect(called == "sh") << "one is asked for its name: " << called;
    const auto spent = [&] { kal_program_info i{}; i.self_size = sizeof i; kal_process_info(one, kal::process::info::cpu, &i); return i.cpu_ns; };
    expect(kal_process_job_pause(unit) == kal_ok) << "the unit is paused";
    const kal_u64 at = spent();
    kal_time_sleep(100000000);
    expect(spent() == at) << "none of its programs runs";
    expect(kal_process_job_resume(unit) == kal_ok);
    kal_time_sleep(100000000);
    expect(spent() > at) << "and they go on";

    char reference[256];
    kal_uintptr used = 0;
    kal_job seen{};
    kal_u32 state = 0;
    expect(kal_process_job_reference(unit, reference, sizeof reference, &used) == kal_ok && kal_process_job_open(reference, used, &seen) == kal_ok
           && kal_process_job_observe(seen, reference, used, &state) == kal_ok && state == kal::process::job_state::occupied) << "its reference observes it";

    // Joined by a later start, and carried by a message with the right to end it.
    kal_process later{};
    kal_stream mine{};
    shell into;
    into.unit = &unit;
    expect(into.start("exec sleep 30", later, mine) == kal_ok && members() == 3) << "a later start joins it: " << n;
    kal::process::close_pipe(mine);
    const auto pair = kal::conn::pair(kal::conn::messages_with_handles);
    kal_handle sent{ kal::kind::job, unit.h }, got{};
    char byte = 'u';
    kal_message out{ sizeof(kal_message), &byte, 1, &sent, 1 }, in{ sizeof(kal_message), &byte, 1, &got, 1 };
    kal_uintptr wrote = 0;
    expect(kal_conn_send(pair.a, &out, &wrote) == kal_ok && kal_conn_recv(pair.b, &in) == kal_ok && got.kind == kal::kind::job) << "it is carried in a message";
    kal::process::close(unit);
    expect(kal_process_job_terminate(kal_job{ got.h }) == kal_ok) << "and its receiver ends it";
    int st = 0, te = 0;
    kal_process_wait(later, &st, &te);
    expect(te == 1) << "with all its programs";
    for (int i = 0; i < 400 && state != kal::process::job_state::empty; ++i) { kal_process_job_observe(seen, reference, used, &state); kal_time_sleep(5000000); }
    expect(state == kal::process::job_state::empty) << "its reference says that it is empty";
    kal::process::close(later);
    kal::process::close(one);
    kal_close(got);
    kal::conn::close(pair.a);
    kal::conn::close(pair.b);

    // With a process space and a network of its own beside it: the reaper is no program of the unit, and the
    // identifiers are the caller's.
    if (kal::process::has(kal::process::confine_programs)) {
        kal_job both{};
        shell apart;
        apart.unit = &both;
        apart.flags = (kal::process::keep_unit_flag | confined | kal::process::own_network_flag).bits;
        apart.grants = system_directories();
        apart.work = apart.grants[0].dir;
        kal_process p{};
        expect(apart.start("setsid sleep 30 > /dev/null 2>&1 & exec sleep 30", p, mine) == kal_ok) << "a confined program starts in a unit of its own";
        for (int i = 0; i < 400 && (kal_process_job_members(both, ids, 8, &n) != kal_ok || n != 2); ++i) kal_time_sleep(5000000);
        kal_program_info info{};
        info.self_size = sizeof info;
        kal_process_info(p, kal::process::info::id, &info);
        expect(n == 2 && (ids[0] == info.id || ids[1] == info.id)) << "it and what it left in the background are its programs: " << n;
        expect(kal_process_job_terminate(both) == kal_ok);
        kal_process_wait(p, &st, &te);
        expect(te == 1) << "and end with it";
        for (int i = 0; i < 400 && (kal_process_job_members(both, ids, 8, &n) != kal_ok || n != 0); ++i) kal_time_sleep(5000000);
        expect(n == 0) << "none is left: " << n;
        kal::process::close_pipe(mine);
        kal::process::close(p);
        kal::process::close(both);
        for (const auto& g : apart.grants) kal::fs::close(g.dir);
    }

    // A limit is the kernel's as well where it accounts for memory, so a program that takes its memory at once
    // does not get far. EACH OF SEVERAL IS SAID TO HAVE BEEN ENDED FOR IT, though the manager removes a unit's group,
    // and with it the count of what the kernel ended there, as soon as its last program has gone; and one that was
    // ended by a signal, or by its holder, is not.
    if (fs::exists("/usr/bin/python3") && text_of("/sys/fs/cgroup/cgroup.controllers").find("memory") != std::string::npos) {
        struct limited { kal_job unit{}; kal_process program{}; kal_stream says{}; };
        const auto begin = [&](limited& l, const std::string& what) {
            shell s;
            s.unit = &l.unit;
            s.flags = kal::process::keep_unit_flag.bits;
            return s.start(what, l.program, l.says) == kal_ok
                && kal_process_job_limit(l.unit, kal::process::limit_memory, 64u << 20) == kal_ok;
        };
        const auto end = [&](limited& l) {
            st = te = -1;
            kal_process_wait(l.program, &st, &te);
            kal::process::close_pipe(l.says);
            kal::process::close(l.program);
            kal::process::close(l.unit);
        };
        limited takers[8];
        for (auto& l : takers) expect(begin(l, "sleep 0.5; exec python3 -c 'b = [b\"x\" * (1 << 24) for i in range(16)]; print(len(b))'")) << "a limit is placed";
        for (auto& l : takers) {
            char b[256];
            const kal_intptr n_said = kal_stream_read(l.says, b, sizeof b);
            end(l);
            expect(te == kal::process::terminated_limit && n_said == 0) << "a unit that exceeds it is ended for it, and has not finished (" << te << ", " << st << "): " << std::string(b, n_said > 0 ? static_cast<std::size_t>(n_said) : 0);
        }
        kal_time_sleep(1000000000);   // twice what lies between two looks at the counts
        limited signalled, ended;
        expect(begin(signalled, "sleep 0.7; kill -9 $$") && begin(ended, "sleep 30"));
        expect(kal_process_job_terminate(ended.unit) == kal_ok);
        end(ended);
        expect(te == 1) << "one its holder ended is not: " << te;
        end(signalled);
        expect(te == 1 && st == 9) << "nor one that a signal ended: " << te << ", " << st;
    }
}};

UTest messages{"a_directory_with_less_stays_so_in_a_message", [] {
    scratch t;
    const kal_dir d = open_dir(t.at);
    kal_dir_rights r{};
    r.self_size = sizeof r;
    r.flags = kal::fs::dir_read_only.bits;
    kal_dir less{};
    expect(fatal(kal_fs_dir_attenuate(d, &r, &less) == kal_ok));
    const auto pair = kal::conn::pair(kal::conn::messages_with_handles);
    kal_handle sent{ kal::kind::dir, less.h }, got{};
    char byte = 'd';
    kal_message out{ sizeof(kal_message), &byte, 1, &sent, 1 }, in{ sizeof(kal_message), &byte, 1, &got, 1 };
    kal_uintptr wrote = 0;
    expect(fatal(kal_conn_send(pair.a, &out, &wrote) == kal_ok && kal_conn_recv(pair.b, &in) == kal_ok));
    expect((kal_fs_props(kal_dir{ got.h }) & kal::fs::read_only.bits) != 0 && kal_fs_mkdir(kal_dir{ got.h }, "x", 1) == kal_err_permission)
        << "the receiver's handle has what the sender's had, and no more";
    kal_close(got);
    kal::fs::close(less);
    kal::fs::close(d);
    kal::conn::close(pair.a);
    kal::conn::close(pair.b);
}};
