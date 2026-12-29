// What a program reads of the network in `/etc' may lie elsewhere (0.28.14).
//
// Android keeps no name server in a file, and lets an application ask for them. Whoever starts a program there has written them down, and says
// where in `KAL_ETC': that is found as `/etc', as the directory openkal-windows supplies is.
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
import openkal.types;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;

namespace {
// Writes the names of its first directories, each with whether `resolv.conf' of this case is in it.
child lists{"lists", [](std::vector<std::string> into) {
    std::ofstream out(into.at(0));
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[4096]; kal_uintptr l = 0;
        kal_file f{};
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) != kal_ok) continue;
        const bool there = kal::fs::open_file(d, "names-of-this-case", 18, kal::fs::open::read, &f) == kal_ok;
        if (there) kal::fs::close(f);
        out << std::string(n, l) << (there ? " has it" : "") << "\n";
    }
    return 0;
}};

std::string found(const fs::path& scratch, const std::string& variable) {
    const std::vector<std::string> into{(scratch / "said").string()};
    std::vector<std::string> command = child_command("lists", into), env;
    for (char** e = ::environ; *e; ++e) if (!std::string(*e).starts_with("KAL_ETC=")) env.emplace_back(*e);
    if (!variable.empty()) env.push_back("KAL_ETC=" + variable);
    std::vector<char*> argv, envp;
    for (auto& a : command) argv.push_back(a.data());
    for (auto& e : env) envp.push_back(e.data());
    argv.push_back(nullptr), envp.push_back(nullptr);
    pid_t pid = 0;
    int status = -1;
    if (::posix_spawn(&pid, argv[0], nullptr, nullptr, argv.data(), envp.data()) != 0 || ::waitpid(pid, &status, 0) != pid || status != 0) return "not started";
    std::ifstream in(scratch / "said");
    return {std::istreambuf_iterator<char>(in), {}};
}
}

UTest what_etc_has_may_lie_elsewhere{"what_etc_has_may_lie_elsewhere", [] {
    std::string made = (fs::temp_directory_path() / "okl-etc-XXXXXX").string();
    expect(fatal(::mkdtemp(made.data()) != nullptr));
    const fs::path scratch = made;
    fs::create_directory(scratch / "etc");
    std::ofstream(scratch / "etc/names-of-this-case") << "nameserver 192.0.2.1\n";
    expect(found(scratch, (scratch / "etc").string()).contains("\n/etc has it\n"));
    for (const std::string& none : {std::string{}, (scratch / "nothing").string(), std::string{"etc"}}) expect(!found(scratch, none).contains("/etc")) << none;
    fs::remove_all(scratch);
}};
