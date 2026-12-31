// The names a Linux program uses, where the kernel cannot give it names of its own (src/linux/names.cpp).
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
// Two features of this package that its tests are built without: a loader has them.
#define OKL_LINUX_PROGRAMS
#define OKL_STANDALONE
#include "../src/linux/names.cpp"
namespace okl::lnx { okl_long guarded_proc(const char*, okl_long) { return -e_acces; } }    // nothing is held here
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;
namespace lnx = okl::lnx;

namespace {

struct Given { std::string name, source; bool read_only = false; };

// A program that finds these.
struct Shown {
    std::string root = [] { std::string s = "/tmp/okl-names-XXXXXX"; return std::string{::mkdtemp(s.data())}; }();
    std::vector<char> memory = std::vector<char>(sizeof(lnx::book) + (1 << 16));
    std::string before = fs::current_path().string();

    ~Shown() { fs::current_path(before); fs::remove_all(root); }
    std::string at(const std::string& s) const { return root + s; }
    void file(const std::string& s) const { fs::create_directories(fs::path{at(s)}.parent_path()); std::ofstream{at(s)} << s; }
    void link(const std::string& target, const std::string& s) const { fs::create_directories(fs::path{at(s)}.parent_path()); fs::create_symlink(target, at(s)); }
    void gives(const std::vector<Given>& all) {
        auto* const b = new (memory.data()) lnx::book{};
        okl_u32 end = sizeof(lnx::book);
        const auto put = [&](const std::string& s) { std::memcpy(memory.data() + end, s.c_str(), s.size() + 1); const auto was = end; end += static_cast<okl_u32>(s.size() + 1); return was; };
        for (const auto& g : all) {
            auto& to = b->all[b->count++];
            to = {put(g.name), static_cast<okl_u32>(g.name.size()), 0, 0, g.read_only ? 1u : 0u};
            to.source = put(at(g.source)), to.m = static_cast<okl_u32>(at(g.source).size());
        }
        lnx::use(b);
        lnx::called("/usr/bin/program");
    }
    // Where a name is, from the top of what was made; or the error's number.
    std::string of(const char* name, lnx::last how = lnx::last::followed, long directory = AT_FDCWD) const {
        static lnx::place out;
        const long r = lnx::find(directory, name, how, out);
        if (r < 0) return std::to_string(r);
        const std::string s = out.at;
        return s.starts_with(root) ? s.substr(root.size()) : "outside " + s;
    }
};

UTest a_name_is_gone_through{"a_linux_programs_names_are_its_own", [] {
    Shown t;
    t.file("/top/etc/passwd"), t.file("/data/lib/libc.so"), t.file("/mine/a/b/file"), t.file("/top/deep/x");
    t.link("/usr/lib", "/top/lib");                 // into another thing it is given
    t.link("../../usr/lib/libc.so", "/mine/a/up");  // above the top of what is given at `/work'
    t.link("b", "/mine/a/beside"), t.link("/work/a", "/mine/around"), t.link("self", "/mine/self"), t.link("/nowhere/x", "/mine/dangles");
    t.gives({{"", "/top"}, {"/usr", "/data"}, {"/work", "/mine", true}});
    expect(eq(t.of("/etc/passwd"), std::string{"/top/etc/passwd"}));
    expect(eq(t.of("//etc/./passwd"), std::string{"/top/etc/passwd"}));
    expect(eq(t.of("/"), std::string{"/top"}));
    expect(eq(t.of("/usr"), std::string{"/data"}) && eq(t.of("/usr/"), std::string{"/data/"}));
    expect(eq(t.of("/usrs"), std::string{"/top/usrs"})) << "no part of `/usr'";
    expect(eq(t.of("/lib/libc.so"), std::string{"/data/lib/libc.so"}));
    expect(eq(t.of("/work/a/up"), std::string{"/data/lib/libc.so"}));
    expect(eq(t.of("/work/a/up", lnx::last::kept), std::string{"/mine/a/up"}));
    expect(eq(t.of("/work/a/beside/file"), std::string{"/mine/a/b/file"}));
    expect(eq(t.of("/work/around/b/file"), std::string{"/mine/a/b/file"}));
    expect(eq(t.of("/work/around", lnx::last::kept), std::string{"/mine/around"}) && eq(t.of("/work/around/", lnx::last::kept), std::string{"/mine/a/"}));
    // Above the top there is the top; above what is given at a name, what is around that name.
    expect(eq(t.of("/../../etc/passwd"), std::string{"/top/etc/passwd"}));
    expect(eq(t.of("/work/../etc/passwd"), std::string{"/top/etc/passwd"}));
    expect(eq(t.of("/work/around/../../etc/passwd"), std::string{"/top/etc/passwd"})) << "`..' is of where the link leads";
    // What is not there is the kernel's to say.
    expect(eq(t.of("/work/none/below"), std::string{"/mine/none/below"}) && eq(t.of("/work/dangles"), std::string{"/top/nowhere/x"}));
    expect(eq(t.of("/work/self"), std::to_string(-ELOOP)));
    expect(eq(t.of(("/" + std::string(5000, 'x')).c_str()), std::to_string(-ENAMETOOLONG)));

    // From where it is, and from a directory it has open.
    fs::current_path(t.at("/mine/a"));
    expect(eq(t.of("b/file"), std::string{"/mine/a/b/file"}) && eq(t.of("../around/b"), std::string{"/mine/a/b"}) && eq(t.of("../../usr/lib"), std::string{"/data/lib"}));
    const int d = ::open(t.at("/data").c_str(), O_RDONLY | O_DIRECTORY);
    expect(eq(t.of("lib/libc.so", lnx::last::followed, d), std::string{"/data/lib/libc.so"}) && eq(t.of("../work/a", lnx::last::followed, d), std::string{"/mine/a"}));
    ::close(d);
    expect(eq(t.of("x", lnx::last::followed, 999), std::to_string(-EBADF)));

    char name[lnx::kName];
    const auto told = [&](const std::string& s) { const long r = lnx::told(s.c_str(), name, sizeof name); return r < 0 ? std::to_string(r) : std::string(name, static_cast<std::size_t>(r)); };
    expect(eq(told(t.at("/data/lib")), std::string{"/usr/lib"}) && eq(told(t.at("/top")), std::string{"/"}) && eq(told(t.at("/mine/a")), std::string{"/work/a"}) && eq(told("/etc"), std::to_string(-ENOENT)));
}};

UTest what_changes_is_seen{"a_directory_that_becomes_a_link_is_followed_as_one", [] {
    Shown t;
    t.file("/top/shared/x"), t.file("/top/a/x");
    t.gives({{"", "/top"}});
    expect(eq(t.of("/a/x"), std::string{"/top/a/x"}) && eq(t.of("/a/x"), std::string{"/top/a/x"}));
    fs::remove_all(t.at("/top/a")), t.link("/shared", "/top/a");
    lnx::changed();    // what a call that makes a link says
    expect(eq(t.of("/a/x"), std::string{"/top/shared/x"}));
}};

UTest a_name_that_is_to_be_changed{"what_is_made_or_taken_away_is_what_the_name_ends_in", [] {
    Shown t;
    t.file("/top/a/x"), t.link("a", "/top/link"), t.link("/nowhere", "/top/dangles"), t.file("/data/y");
    t.gives({{"", "/top"}, {"/a/given", "/data"}});
    const auto itself = [&](const char* name) { return t.of(name, lnx::last::itself); };
    expect(eq(itself("/link/"), std::string{"/top/link/"}) && eq(itself("/dangles/"), std::string{"/top/dangles/"}) && eq(itself("/link/x"), std::string{"/top/a/x"}));
    expect(eq(itself("/a/."), std::string{"/top/a/."}) && eq(itself("/a/.."), std::string{"/top/a/.."}));
    expect(eq(t.of("/a/x/.."), std::to_string(-ENOTDIR)) && eq(t.of("/a/x/."), std::to_string(-ENOTDIR)) && eq(t.of("/none/.."), std::string{"/top/none/.."}));
    const auto point = [&](const char* name) { static lnx::place p; lnx::find(AT_FDCWD, name, lnx::last::itself, p); return p.point; };
    expect(point("/a/given/") == lnx::place::at_it && point("/a") == lnx::place::above_it && point("/a/x") == lnx::place::none);
}};

UTest one_directory_twice{"a_directory_that_is_given_twice_is_found_as_it_was_entered", [] {
    Shown t;
    t.file("/top/x"), t.file("/data/deeper/y");
    t.gives({{"", "/top"}, {"/one", "/data"}, {"/same", "/data", true}, {"/top-again", "/top"}});
    lnx::shared().several = 1;
    static lnx::place p;
    const auto goes = [&](const char* to) { expect(eq(lnx::find(AT_FDCWD, to, lnx::last::followed, p), 0L)); fs::current_path(p.at); lnx::is_here(p.by, p.at); };
    const auto only_read = [&](const char* name) { return lnx::find(AT_FDCWD, name, lnx::last::kept, p) == 0 && p.read_only; };
    goes("/same");
    expect(only_read("new") && only_read("deeper/new") && !only_read("../one/new"));
    goes("deeper");
    expect(only_read("new"));
    goes("/one/deeper");
    expect(!only_read("new") && only_read("../../same/deeper/new"));
    // A descriptor, and one more of it.
    const int d = ::open(t.at("/data").c_str(), O_RDONLY | O_DIRECTORY), e = ::dup(d);
    lnx::is_of(d, 2, t.at("/data").c_str()), lnx::is_of_the_same(e, d);
    expect(eq(lnx::find(e, "deeper/y", lnx::last::kept, p), 0L) && p.read_only);
    lnx::is_of(e, 1, t.at("/data").c_str());
    expect(eq(lnx::find(e, "deeper/y", lnx::last::kept, p), 0L) && !p.read_only);
    ::close(d), ::close(e);
    // What lies beneath a name that another grant took is found at none of it.
    t.gives({{"", "/top"}, {"/x", "/data"}});
    char name[lnx::kName];
    expect(eq(lnx::told(t.at("/top/x").c_str(), name, sizeof name), long{-ENOENT}));
}};

UTest what_proc_says{"what_proc_says_of_the_program_is_the_programs", [] {
    Shown t;
    t.file("/top/usr/bin/program");
    fs::create_directories(t.at("/top/proc"));
    t.gives({{"", "/top"}});
    lnx::book& b = lnx::shared();    // and `/proc' as it is
    b.all[b.count] = b.all[0];
    constexpr okl_u32 behind = sizeof(lnx::book) + 60000;
    std::strcpy(t.memory.data() + behind, "/proc");
    b.all[b.count++] = {behind, 5, behind, 5, 0};
    expect(eq(t.of("/proc/self/exe"), std::string{"/top/usr/bin/program"}));
    expect(eq(t.of("/proc/self/root/usr"), std::string{"/top/usr"}));
    expect(t.of("/proc/self/fd/0").starts_with("outside /proc/"));
}};

}  // namespace
