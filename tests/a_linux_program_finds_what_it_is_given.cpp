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
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
namespace fs = std::filesystem;
namespace lnx = okl::lnx;

namespace {

struct Given { std::string name, source; bool read_only = false; };

// A program that finds these.
struct Shown {
    std::string root = [] { std::string s = "/tmp/okl-names-XXXXXX"; return std::string{::mkdtemp(s.data())}; }();
    std::vector<char> memory = std::vector<char>(1 << 16);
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

UTest what_proc_says{"what_proc_says_of_the_program_is_the_programs", [] {
    Shown t;
    t.file("/top/usr/bin/program");
    fs::create_directories(t.at("/top/proc"));
    t.gives({{"", "/top"}});
    lnx::book& b = lnx::shared();    // and `/proc' as it is
    b.all[b.count] = b.all[0];
    std::strcpy(t.memory.data() + 60000, "/proc");
    b.all[b.count++] = {60000, 5, 60000, 5, 0};
    expect(eq(t.of("/proc/self/exe"), std::string{"/top/usr/bin/program"}));
    expect(eq(t.of("/proc/self/root/usr"), std::string{"/top/usr"}));
    expect(t.of("/proc/self/fd/0").starts_with("outside /proc/"));
}};

}  // namespace
