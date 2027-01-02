// Where whoever starts a program names a directory in `KAL_REPORTS', what ended it is written there too: a fault, which its
// user is told as well, and that it ended itself, of which its user is told nothing but its message.
#include <openkal.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
import std;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

[[gnu::noinline]] void leads_there(bool fault) {
    if (fault) *static_cast<volatile int*>(nullptr) = 1;
    else kal_abort("it cannot go on\n", 16);
}
const child kEnds{"ends", [](std::vector<std::string> a) { leads_there(a.at(0) == "fault"); return 0; }};

struct Ended { std::string said, kept; int files { 0 }; bool by_signal { false }; };
Ended ends(const std::string& how, const std::string& reports) {
    int err[2];
    if (::pipe(err) != 0) return {};
    const std::vector<std::string> how_it_ends{how};
    const auto         command = child_command("ends", how_it_ends);
    std::vector<char*> argv;
    for (const auto& a : command) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    const pid_t p = ::fork();
    if (p == 0) {
        reports.empty() ? ::unsetenv("KAL_REPORTS") : ::setenv("KAL_REPORTS", reports.c_str(), 1);
        ::dup2(err[1], 2), ::execv("/proc/self/exe", argv.data()), ::_exit(93);
    }
    ::close(err[1]);
    Ended out;
    char  b[512];
    for (ssize_t n; (n = ::read(err[0], b, sizeof b)) > 0;) out.said.append(b, static_cast<std::size_t>(n));
    ::close(err[0]);
    int status = 0;
    ::waitpid(p, &status, 0);
    out.by_signal = WIFSIGNALED(status);
    std::error_code none;
    for (const auto& one : std::filesystem::directory_iterator(reports, none)) {
        std::ifstream file(one.path());
        out.kept.assign(std::istreambuf_iterator<char>(file), {}), ++out.files;
        if (one.path().filename() != std::to_string(p) + ".report") out.files = -1;
    }
    return out;
}

}  // namespace

UTest a_report_is_kept{"a_report_is_kept_beside", [] {
    char where[] = "/tmp/openkal-reports-XXXXXX";
    expect(::mkdtemp(where) != nullptr) << "a directory";
    const std::string reports = where;
    const auto fault = ends("fault", reports);
    expect(fault.by_signal && fault.files == 1 && fault.kept == fault.said && fault.kept.starts_with("openkal: fault: ") && fault.kept.contains("leads_there")) << fault.kept << fault.said;
    std::filesystem::remove_all(reports), std::filesystem::create_directory(reports);
    const auto abort = ends("abort", reports);
    expect(abort.by_signal && abort.files == 1 && abort.kept.starts_with("openkal: abort: it cannot go on\nopenkal:   #0 ") && abort.kept.contains("leads_there")) << abort.kept;
    expect(abort.said == "it cannot go on\n") << "its user reads what it says, and no more" << abort.said;
    std::filesystem::remove_all(reports);
    // Nobody asked for it, or it cannot be kept: nothing else changes.
    expect(ends("abort", "").said == "it cannot go on\n" && ends("fault", "/nowhere").said.starts_with("openkal: fault: ") && ends("abort", "/nowhere").by_signal);
}};
