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
// Its name is some hundreds of letters as it is written in the file.
template <class... Any> [[gnu::noinline]] void leads_on(bool fault, const Any&... any) { leads_there(fault); [[maybe_unused]] volatile std::size_t after = (any.size() + ... + 0); }
[[gnu::noinline]] unsigned down(unsigned depth) {
    volatile unsigned char room[2048];
    room[depth % sizeof room] = static_cast<unsigned char>(depth);
    return down(depth + 1) + room[depth % sizeof room];
}
const child kEnds{"ends", [](std::vector<std::string> a) {
    if (a.at(0) == "stack") return static_cast<int>(down(0) & 1);
    leads_on(a.at(0) == "fault", a, std::map<std::string, std::vector<std::string>>{}, std::set<std::pair<std::string, std::string>>{}, std::map<std::wstring, std::vector<std::u16string>>{});
    return 0;
}};
// Who called it is found by the chain of frame pointers, which an optimised program of this system's keeps only where it is asked to.
[[maybe_unused]] bool came_by_it(const std::string& report) {
#if defined(__OPTIMIZE__)
    return report.contains("leads_");
#else
    return report.contains("leads_on");
#endif
}
bool each_line_is_one(const std::string& report) {
    for (const auto line : report | std::views::split('\n'))
        if (const std::string_view one{line}; !one.empty() && (!one.starts_with("openkal: ") || one.size() > 2400)) return false;
    return report.ends_with('\n');
}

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
    expect(fault.by_signal && fault.files == 1 && fault.kept.starts_with(fault.said) && fault.kept.contains("\nopenkal: memory: ") && !fault.said.contains("memory: ") && fault.kept.starts_with("openkal: fault: ") && fault.kept.contains("leads_there") && came_by_it(fault.kept) && each_line_is_one(fault.kept)) << fault.kept << fault.said;
    std::filesystem::remove_all(reports), std::filesystem::create_directory(reports);
    const auto abort = ends("abort", reports);
    expect(abort.by_signal && abort.files == 1 && abort.kept.starts_with("openkal: abort: it cannot go on\nopenkal:   #0 ") && abort.kept.contains("leads_there") && came_by_it(abort.kept) && each_line_is_one(abort.kept)) << abort.kept;
    expect(abort.said == "it cannot go on\n") << "its user reads what it says, and no more" << abort.said;
    std::filesystem::remove_all(reports);
    expect(ends("stack", "").said.starts_with("openkal: fault: the stack is exhausted at ")) << "a stack that is used up is said to be";
    // Nobody asked for it, or it cannot be kept: nothing else changes.
    expect(ends("abort", "").said == "it cannot go on\n" && ends("fault", "/nowhere").said.starts_with("openkal: fault: ") && ends("abort", "/nowhere").by_signal);
}};
