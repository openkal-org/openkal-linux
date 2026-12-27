// What openkal-linux 0.28.12 does for openkal 0.27.6, as this kernel does it, beside other programs of it.
//
// A NAME THAT LEADS NOWHERE (clause 7.16) while another thread puts a link in its place again and again; and a pipe in the
// place of a file, which opening waits for elsewhere.
//
// WHO MAY USE A FILE (KAL_RENAME_KEEP_ACCESS) are its mode's nine bits, its group and its list of others.
//
// WHETHER A NODE MAY BE WRITTEN (clause 7.11) is its owner's bit of the mode, and all three of a directory's.
//
// A DIRECTORY THAT IS WATCHED AND REMOVED (clause 7.24, item 7): the kernel tells of it once nobody has it open, and
// whoever watches it has.
//
// WHICH NAMES WERE CHANGED (clause 7.30) by a program that would have its own marks believed.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
import openkal.types;
import openkal.event;
import openkal.fs;
import openkal.process;
import openkal.stream;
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
struct directory {
    kal_dir d{};
    explicit directory(const fs::path& at) { const auto rest = at.string().substr(1); kal_fs_open_dir(root(), rest.data(), rest.size(), &d); }
    ~directory() { kal::fs::close(d); }
};
std::string text_of(const fs::path& p) { std::ifstream f(p); std::stringstream s; s << f.rdbuf(); return s.str(); }
void put(const fs::path& p, const std::string& text) { std::ofstream(p) << text; }
unsigned mode_of(const fs::path& p) { struct stat st{}; ::stat(p.c_str(), &st); return st.st_mode & 07777; }

struct scratch {
    fs::path at;
    scratch() { char t[] = "/var/tmp/openkal-0-27-6-XXXXXX"; at = fs::path(::mkdtemp(t)); }
    ~scratch() { std::error_code e; fs::remove_all(at, e); }
};

std::string read_all(kal_file f) {
    char b[64];
    const kal_intptr n = kal_stream_read(kal::fs::stream_of(f), b, sizeof b);
    return n < 0 ? "failed" : std::string(b, static_cast<std::size_t>(n));
}

int renamed(kal_dir d, std::string_view a, std::string_view b) {
    return kal_fs_rename_flags(d, a.data(), a.size(), d, b.data(), b.size(), kal::fs::keep_access.bits);
}

}  // namespace

// Who fetched something for a program closes its directory, as a language's cache does, or everybody's way into it.
UTest a_directory_its_owner_closed_is_the_owners_again{"a_directory_its_owner_closed_is_the_owners_again", [] {
    scratch s;
    const directory d(s.at);
    const auto set = [&](std::string_view name, int writable) { return kal_fs_set_writable_at(d.d, name.data(), name.size(), writable); };
    const auto removed = [&](std::string_view name) { return kal_fs_remove(d.d, name.data(), name.size()); };
    fs::create_directories(s.at / "kept/in");
    put(s.at / "kept/in/file", "x");
    ::chmod((s.at / "kept/in/file").c_str(), 0444);
    ::chmod((s.at / "kept/in").c_str(), 0);
    ::chmod((s.at / "kept").c_str(), 0555);
    expect(eq(set("kept", 1), kal_ok) && eq(set("kept/in", 1), kal_ok));
    expect(eq(mode_of(s.at / "kept"), 0755u) && eq(mode_of(s.at / "kept/in"), 0700u)) << "nobody else gains anything";
    expect(eq(set("kept/in/file", 1), kal_ok) && eq(mode_of(s.at / "kept/in/file"), 0644u));
    ::chmod((s.at / "kept/in/file").c_str(), 0666);
    expect(eq(set("kept/in/file", 0), kal_ok) && eq(mode_of(s.at / "kept/in/file"), 0444u)) << "and nobody writes it then";
    expect(eq(removed("kept/in/file"), kal_ok) && eq(removed("kept/in"), kal_ok) && eq(removed("kept"), kal_ok));
}};

UTest whoever_changes_a_name_meanwhile_leads_nobody_out{"whoever_changes_a_name_meanwhile_leads_nobody_out", [] {
    scratch s;
    fs::create_directories(s.at / "in/dir");
    fs::create_directories(s.at / "out");
    put(s.at / "out/file", "secret");
    put(s.at / "in/dir/file", "plain");
    const directory in{ s.at / "in" };
    kal_dir_rights r{ .self_size = sizeof r, .flags = kal::fs::dir_no_resolve.bits };
    kal_dir d{};
    const int e = kal_fs_dir_attenuate(in.d, &r, &d);
    if (e == kal_err_not_supported) { skip("this kernel has no form of opening that follows no link"); return; }
    expect(fatal(eq(e, kal_ok)));
    std::atomic<bool> over{ false };
    // The directory is one, and a link to the one outside, in turns.
    std::thread other{ [&] {
        const auto dir = s.at / "in/dir", kept = s.at / "in/kept", made = s.at / "in/link";
        while (!over) {
            ::symlink("../out", made.c_str());
            ::rename(dir.c_str(), kept.c_str());
            ::rename(made.c_str(), dir.c_str());
            ::unlink(dir.c_str());
            ::rename(kept.c_str(), dir.c_str());
        }
    } };
    int opened = 0, led = 0, refused = 0, wrote_out = 0;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{ 2 };
    while (std::chrono::steady_clock::now() < until) {
        kal_file f{};
        const int e1 = kal::fs::open_file(d, "dir/file", 8, kal::fs::open::read, &f);
        refused += e1 == kal_err_permission;
        if (e1 == kal_ok) { ++opened; led += read_all(f) != "plain"; kal::fs::close(f); }
        kal_fs_mkdir(d, "dir/made", 8);
        wrote_out += fs::exists(s.at / "out/made");
        kal_fs_remove(d, "dir/made", 8);
    }
    over = true;
    other.join();
    expect(opened > 0 && refused > 0) << opened << " opened, " << refused << " refused: both were met";
    expect(eq(led, 0) && eq(wrote_out, 0));
    kal::fs::close(d);
}};

UTest a_pipe_in_the_place_of_a_file_holds_nobody{"a_pipe_in_the_place_of_a_file_holds_nobody", [] {
    scratch s;
    ::mkfifo((s.at / "pipe").c_str(), 0600);
    const directory in{ s.at };
    kal_dir_rights r{ .self_size = sizeof r, .flags = kal::fs::dir_no_resolve.bits };
    kal_dir d{};
    if (kal_fs_dir_attenuate(in.d, &r, &d) != kal_ok) { skip("this kernel has no form of opening that follows no link"); return; }
    kal_file f{};
    // Each would wait for the pipe's other end for ever.
    expect(eq(kal::fs::open_file(d, "pipe", 4, kal::fs::open::read, &f), kal_err_permission));
    expect(eq(kal::fs::open_file(d, "pipe", 4, kal::fs::open::write, &f), kal_err_permission));
    expect(eq(kal::fs::open_file(d, "pipe", 4, kal::fs::open::write | kal::fs::open::create | kal::fs::open::truncate, &f), kal_err_permission));
    kal::fs::close(d);
}};

UTest the_right_reaches_a_program_it_is_granted_to{"the_right_reaches_a_program_it_is_granted_to", [] {
    scratch s;
    put(s.at / "outside", "secret");
    fs::create_directories(s.at / "in");
    fs::create_symlink("../outside", s.at / "in/link");
    const directory in{ s.at / "in" };
    kal_dir_rights r{ .self_size = sizeof r, .flags = kal::fs::dir_no_resolve.bits };
    kal_dir d{};
    if (kal_fs_dir_attenuate(in.d, &r, &d) != kal_ok) { skip("this kernel has no form of opening that follows no link"); return; }
    // A program beneath it is started, and none that a link names.
    fs::copy_file("/bin/true", s.at / "in/runs");
    fs::create_symlink("runs", s.at / "in/other");
    const auto starts = [&](std::string_view name) {
        const kal_spawn how{ d, d, nullptr, nullptr, 0, 0 };
        const char* argv[1] = { "x" };
        const kal_uintptr len[1] = { 1 };
        kal_process p{};
        const int e = kal_process_spawn(&how, name.data(), name.size(), argv, len, 1, nullptr, nullptr, 0, nullptr, &p);
        int status = -1, terminated = -1;
        if (e == kal_ok) { kal_process_wait(p, &status, &terminated); kal::process::close(p); }
        return e == kal_ok ? status : -e;
    };
    expect(eq(starts("runs"), 0));
    expect(starts("other") < 0);
    kal::fs::close(d);
}};

UTest who_may_use_a_file_goes_to_the_one_that_replaces_it{"who_may_use_a_file_goes_to_the_one_that_replaces_it", [] {
    scratch s;
    const directory in{ s.at };
    for (const unsigned mode : { 0600u, 0400u, 0755u, 0640u, 0000u }) {
        put(s.at / "old", "old");
        put(s.at / "new", "new");
        ::chmod((s.at / "old").c_str(), mode);
        ::chmod((s.at / "new").c_str(), 0666);
        expect(eq(renamed(in.d, "new", "old"), kal_ok)) << std::format("{:o}", mode);
        expect(eq(mode_of(s.at / "old"), mode)) << std::format("{:o}", mode);
        fs::remove(s.at / "old");
    }
    // The bits that make a program another person's are of the old content.
    put(s.at / "old", "old");
    put(s.at / "new", "new");
    ::chmod((s.at / "old").c_str(), 04755);
    expect(eq(renamed(in.d, "new", "old"), kal_ok) && eq(mode_of(s.at / "old"), 0755u));
    // A link that is replaced is no file: nothing is carried, and what it leads to is as it was.
    fs::create_symlink("old", s.at / "link");
    put(s.at / "new", "newer");
    ::chmod((s.at / "new").c_str(), 0600);
    expect(eq(renamed(in.d, "new", "link"), kal_ok) && eq(mode_of(s.at / "link"), 0600u) && eq(text_of(s.at / "old"), "new"));
}};

UTest the_list_of_others_goes_with_it{"the_list_of_others_goes_with_it", [] {
    scratch s;
    const directory in{ s.at };
    put(s.at / "old", "old");
    put(s.at / "new", "new");
    // The owner reads and writes, one user named reads, nobody else does (the kernel's form of the list, version 2).
    struct entry { unsigned short tag, perm; unsigned id; };
    struct { unsigned version; entry e[5]; } list{ 2, { { 0x01, 6, ~0u }, { 0x02, 4, ::getuid() }, { 0x04, 0, ~0u }, { 0x10, 4, ~0u }, { 0x20, 0, ~0u } } };
    if (::setxattr((s.at / "old").c_str(), "system.posix_acl_access", &list, sizeof list, 0) != 0) { skip("the volume keeps no list of others"); return; }
    expect(eq(renamed(in.d, "new", "old"), kal_ok));
    char got[256];
    const auto n = ::getxattr((s.at / "old").c_str(), "system.posix_acl_access", got, sizeof got);
    expect(eq(n, static_cast<ssize_t>(sizeof list)) && std::equal(got, got + n, reinterpret_cast<const char*>(&list)));
    // And one the new file has goes, where the old one had none.
    put(s.at / "plain", "plain");
    ::chmod((s.at / "plain").c_str(), 0600);
    put(s.at / "new", "new");
    ::setxattr((s.at / "new").c_str(), "system.posix_acl_access", &list, sizeof list, 0);
    expect(eq(renamed(in.d, "new", "plain"), kal_ok) && eq(mode_of(s.at / "plain"), 0600u));
    expect(::getxattr((s.at / "plain").c_str(), "system.posix_acl_access", got, sizeof got) < 0 && errno == ENODATA);
}};

UTest a_watched_directory_that_is_removed_is_told{"a_watched_directory_that_is_removed_is_told", [] {
    scratch s;
    for (const char* d : { "in/deep", "in/other" }) fs::create_directories(s.at / d);
    kal_event q{};
    expect(fatal(kal_event_open(&q) == kal_ok));
    const auto told = [&](kal_u64 milliseconds) {
        kal_completion c = kal::event::blank();
        return kal_event_wait(q, &c, 1, milliseconds * 1000000) == 1 ? static_cast<long>(c.tag) : -1L;
    };
    {
        const directory in{ s.at / "in" }, deep{ s.at / "in/deep" };
        expect(eq(kal_event_watch(q, deep.d, 1), kal_ok));
        fs::remove(s.at / "in/other");
        expect(eq(told(100), -1L)) << "another name gone beside it is not its own";
        fs::remove(s.at / "in/deep");
        expect(eq(told(4000), 1L));
        // Gone before it is asked about: at once.
        kal_event_watch(q, deep.d, 2);
        expect(eq(told(4000), 2L));
        // The directory above is watched for its own names as well, by the same queue.
        fs::create_directory(s.at / "in/again");
        const directory again{ s.at / "in/again" };
        expect(eq(kal_event_watch(q, in.d, 3), kal_ok) && eq(kal_event_watch(q, again.d, 4), kal_ok) && eq(kal_event_cancel(q, 4), kal_ok));
        expect(eq(told(1000), 4L)) << "the one that was cancelled";
        put(s.at / "in/file", "x");
        expect(eq(told(4000), 3L)) << "the watch of the one above stands without it";
    }
    kal::event::close(q);
}};

UTest marks_of_a_programs_own_are_not_believed{"marks_of_a_programs_own_are_not_believed", [] {
    scratch s;
    for (const char* d : { "base/kept-dir", "kept" }) fs::create_directories(s.at / d);
    put(s.at / "base/kept-dir/a", "a");
    const directory base{ s.at / "base" }, kept{ s.at / "kept" };
    kal_dir out{};
    if (kal_fs_dir_apart(base.d, kept.d, &out) != kal_ok) { skip("this user may make no such directory"); return; }
    kal_uintptr iter = 0;
    kal_file f{};
    expect(eq(kal::fs::open_file(out, "kept-dir/b", 10, kal::fs::open::write | kal::fs::open::create, &f), kal_ok));
    // What an overlay says of a directory in which nothing is the base's, said by the program itself.
    const auto held = "/proc/self/fd/" + std::to_string(::open((s.at / "kept/changes/kept-dir").c_str(), O_RDONLY | O_DIRECTORY));
    kal::fs::close(f);
    kal::fs::close(out);
    const auto what = [&](const char* at, std::string_view name) {
        char n[64]; kal_uintptr len = 0; int w = 0;
        int e = kal_fs_apart_begin(kept.d, at, std::string_view{ at }.size(), &iter);
        while (e == kal_ok && iter != 0) {
            e = kal_fs_apart_next(kept.d, &iter, n, sizeof n, &len, &w);
            if (e == kal_ok && std::string_view(n, len) == name) { while (iter != 0 && kal_fs_apart_next(kept.d, &iter, n, sizeof n, &len, new int) == kal_ok) {} return w; }
        }
        return -e;
    };
    expect(eq(what("", "kept-dir"), kal::fs::apart_beneath));
    expect(eq(what("kept-dir", "b"), kal::fs::apart_written));
    // A mark this does not know: the caller is sent to compare.
    ::setxattr(held.c_str(), "user.overlay.redirect", "elsewhere", 9, 0);
    expect(eq(what("", "kept-dir"), -kal_err_not_supported));
}};

// That names outlast the loss of power is seen where the power is taken, in a machine (luban's tests/nets). Here: what is
// claimed is done, of a directory that is empty, of one whose name was changed, and beneath a handle with less; and one
// that may not be read is refused and not passed over.
UTest the_names_of_a_directory_are_committed{"the_names_of_a_directory_are_committed", [] {
    scratch s;
    fs::create_directories(s.at / "in/deep");
    const directory d{ s.at / "in" }, deep{ s.at / "in/deep" };
    if (!(kal_fs_props(d.d) & kal::fs::durable_names.bits)) { skip("this volume does not say that its names last"); return; }
    expect(eq(kal_fs_flush_dir(deep.d), kal_ok));
    put(s.at / "in/a", "a");
    fs::rename(s.at / "in/a", s.at / "in/b");
    expect(eq(kal_fs_flush_dir(d.d), kal_ok));
    kal_dir less{};
    kal_dir_rights rights{};
    rights.self_size = sizeof rights;
    rights.flags     = kal::fs::dir_read_only.bits;
    expect(fatal(kal_fs_dir_attenuate(d.d, &rights, &less) == kal_ok));
    expect(eq(kal_fs_flush_dir(less), kal_ok)) << "it changes nothing";
    kal::fs::close(less);
    expect(eq(kal_fs_flush_dir(kal_dir{}), kal_err_invalid));
}};
