// A program is told the name it was started by (0.28.7).
//
// The kernel tells a program how it was found (AT_EXECFN). Started through a descriptor for its own file, it was
// told `/dev/fd/<n>'. A program that is several in one compares the last part of that name with the one it is called
// by: the coreutils of Ubuntu 26.04 ended with "Requested utility `21' does not match executable name".
//
// The program here is a copy of this one, named `called' and beside others, and writes what it was told.
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <sys/auxv.h>
import openkal.types;
import openkal.fs;
import openkal.process;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;

namespace {
kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return kal_dir{};
}

child tell{"tell", [](std::vector<std::string> into) {
    std::ofstream(into.at(0)) << reinterpret_cast<const char*>(::getauxval(AT_EXECFN));
    return 0;
}};

// What the program at `name' beneath `base' was told, or why it was not started.
std::string told(kal_dir base, const std::string& name, const fs::path& into) {
    const std::vector<std::string> operands{into.string()};
    std::vector<std::string> command = child_command("tell", operands);
    std::vector<const char*> argv;
    std::vector<kal_uintptr> lens;
    command.front() = fs::path(name).filename();
    for (const std::string& a : command) { argv.push_back(a.data()); lens.push_back(a.size()); }
    const kal_spawn how{ base, base, nullptr, nullptr, 0, 0 };
    kal_process p{};
    if (const int e = kal_process_spawn(&how, name.data(), name.size(), argv.data(), lens.data(), argv.size(), nullptr, nullptr, 0, nullptr, &p); e != kal_ok)
        return "openkal " + std::to_string(e);
    int status = -1, terminated = 0;
    kal_process_wait(p, &status, &terminated);
    if (status != 0) return "ended with " + std::to_string(status);
    std::stringstream s;
    s << std::ifstream(into).rdbuf();
    return s.str();
}
}

UTest a_program_is_told_its_own_name_test{"a_program_is_told_its_own_name", [] {
    char made[] = "/tmp/okl-told-XXXXXX";
    if (::mkdtemp(made) == nullptr) { fail("a scratch directory"); return; }
    const fs::path dir = made;
    fs::copy_file("/proc/self/exe", dir / "called");
    fs::create_symlink("called", dir / "another");

    const std::string rest = (dir / "called").string().substr(1);
    expect(eq(fs::path(told(root(), rest, dir / "told")).filename().string(), std::string("called"))) << "by a name of several parts";
    kal_dir in{};
    const std::string at = dir.string().substr(1);
    expect(fatal(eq(kal_fs_open_dir(root(), at.data(), at.size(), &in), static_cast<int>(kal_ok))));
    expect(eq(fs::path(told(in, "called", dir / "told")).filename().string(), std::string("called"))) << "beneath a directory that is held";
    expect(eq(fs::path(told(in, "another", dir / "told")).filename().string(), std::string("another"))) << "by the name it was asked for, and not what that leads to";
    kal::fs::close(in);
    fs::remove_all(dir);
}};
