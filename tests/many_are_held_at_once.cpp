// What a program that manages others holds at once has no bound of its own that is near: more branches of a
// project than 128, and more units than 256, more than 64 of them limited, each found again by its handle.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>
#include <sys/resource.h>
import openkal.types;
import openkal.fs;
import openkal.process;
import openkal.stream;
import openkal.version;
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
kal_dir open_dir(const fs::path& path) {
    kal_dir d{};
    const std::string rest = path.string().substr(1);
    kal_fs_open_dir(root(), rest.data(), rest.size(), &d);
    return d;
}

struct scratch {
    fs::path at;
    scratch() {
        char t[] = "/tmp/openkal-many-XXXXXX";
        at = fs::path(::mkdtemp(t));
    }
    ~scratch() { std::error_code e; fs::remove_all(at, e); }
};

// A line of the system's shell, its output read to the end where `said' is given.
int shell(const std::string& line, kal_dir work, kal_uintptr flags, kal_job* unit, kal_process& out, std::string* said) {
    kal_stream mine{}, theirs{};
    if (said != nullptr) kal_process_pipe(&mine, &theirs);
    const char* argv[3] = { "sh", "-c", line.c_str() };
    const kal_uintptr lens[3] = { 2, 2, line.size() };
    const char* env[1] = { "PATH=/usr/bin:/bin" };
    const kal_uintptr env_lens[1] = { 18 };
    if (said == nullptr) flags |= (kal::process::null_out_flag | kal::process::null_err_flag).bits;
    const kal_spawn how{ root(), work, unit, nullptr, 0, flags | kal::process::null_in_flag.bits };
    const kal_spawn_streams s{ {}, theirs, theirs };
    const int e = kal_process_spawn(&how, "bin/sh", 6, argv, lens, 3, env, env_lens, 1, &s, &out);
    if (said == nullptr) return e;
    kal::process::close_pipe(theirs);
    char b[256];
    for (kal_intptr n; e == kal_ok && (n = kal_stream_read(mine, b, sizeof b)) > 0;) said->append(b, static_cast<std::size_t>(n));
    kal::process::close_pipe(mine);
    return e;
}

[[gnu::constructor]] void many_descriptors() {
    rlimit r{};
    ::getrlimit(RLIMIT_NOFILE, &r);
    r.rlim_cur = r.rlim_max < 8192 ? r.rlim_max : 8192;
    ::setrlimit(RLIMIT_NOFILE, &r);
}

UTest branches{"more_branches_of_a_project_than_128_are_held_at_once", [] {
    scratch t;
    fs::create_directories(t.at / "project");
    std::ofstream(t.at / "project" / "a.txt") << "base\n";
    const kal_dir base = open_dir(t.at / "project");
    std::vector<kal_dir> held;
    constexpr int kMany = 150;
    for (int i = 0; i < kMany; ++i) {
        const fs::path at = t.at / ("kept-" + std::to_string(i));
        fs::create_directories(at);
        const kal_dir kept = open_dir(at);
        kal_dir branch{};
        const int e = kal_fs_dir_apart(base, kept, &branch);
        kal::fs::close(kept);
        if (i == 0 && e != kal_ok) { skip("no changes are kept apart here"); kal::fs::close(base); return; }
        if (e != kal_ok) { expect(false) << "branch " << i << " is made: " << e; break; }
        held.push_back(branch);
    }
    expect(held.size() == kMany) << held.size();
    // A program is started in one only where it is known to be one: its namespaces are entered for that.
    for (const std::size_t i : { std::size_t{0}, held.size() / 2, held.size() - 1 }) {
        kal_process p{};
        std::string said;
        int status = -1;
        expect(shell("echo " + std::to_string(i) + " > mine; cat a.txt mine", held[i], 0, nullptr, p, &said) == kal_ok);
        kal_process_wait(p, &status, nullptr);
        kal::process::close(p);
        // The shell may say first that no name leads to where it is (openkal_0_27_4.cpp).
        expect(said.ends_with("base\n" + std::to_string(i) + "\n")) << "branch " << i << " is worked in: " << said;
    }
    expect(!fs::exists(t.at / "project" / "mine")) << "and the project has nothing of it";
    for (const kal_dir d : held) kal::fs::close(d);
    kal::fs::close(base);
}};

UTest units{"more_units_than_256_are_held_at_once_and_more_than_64_limited", [] {
    const bool kept = kal::process::has(kal::process::keep_unit);
    std::vector<kal_job> held;
    std::vector<kal_process> programs;
    std::set<kal_uintptr> words;
    constexpr int kMany = 280;
    for (int i = 0; i < kMany; ++i) {
        kal_job unit{};
        kal_process p{};
        const int e = shell("exec sleep 120", root(), kept ? kal::process::keep_unit_flag.bits : 0, &unit, p, nullptr);
        if (e != kal_ok) { expect(false) << "unit " << i << " is started: " << e; break; }
        held.push_back(unit);
        programs.push_back(p);
        words.insert(unit.h);
    }
    expect(words.size() == kMany) << "each has a word of its own: " << words.size();
    int limited = 0, found = 0;
    for (std::size_t i = 0; i < held.size(); ++i) {
        if (i % 2 == 0) limited += kal_process_job_limit(held[i], kal::process::limit_memory, kal_u64{1} << 30) == kal_ok;
        kal_job_usage u{};
        u.self_size = sizeof u;
        found += kal_process_job_usage(held[i], &u) == kal_ok && u.members == 1;
    }
    expect(limited == static_cast<int>((held.size() + 1) / 2)) << "half of them are limited: " << limited;
    expect(found == static_cast<int>(held.size())) << "each is one program: " << found;
    int ended = 0;
    for (std::size_t i = 0; i < held.size(); ++i) {
        kal_process_job_terminate(held[i]);
        int status = 0, terminated = 0;
        ended += kal_process_wait(programs[i], &status, &terminated) == kal_ok && terminated != 0;
        kal::process::close(programs[i]);
        kal::process::close(held[i]);
    }
    expect(ended == static_cast<int>(held.size())) << "and each is ended by its own handle: " << ended;
}};

}  // namespace
