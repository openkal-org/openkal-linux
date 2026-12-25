// WHAT AN ADMINISTRATOR DOES ONCE, WHERE THE SYSTEM ASKS FOR IT (openkal 0.27.4, view.cpp): Ubuntu lets a program
// without privilege make a user namespace and not use it, unless a rule of its security module names the
// program. This installs a copy of the program it is part of, at a path only an administrator writes, and
// the rule that names it. On another system there is nothing to do, and this says so.
//
// WHAT THE RULE GIVES. The helper has no privilege of the system's and is given none: it may use the
// namespace it makes. What it starts in turn is held to a second rule, which takes even that away again, as
// Ubuntu's own rules for such programs do; so the restriction stays what it was for every other program.
#include "view.h"

namespace {

using okl::failed;
using okl::sys;
template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr char kRulePath[] = "/etc/apparmor.d/openkal-start";
constexpr char kRule[] = R"(# Installed by openkal-linux (`okrun --prepare'). A program without privilege that shows
# a program it starts the names, the processes and the network its starter chose.
abi <abi/4.0>,
include <tunables/global>

profile openkal-start /usr/local/libexec/openkal-start flags=(attach_disconnected,mediate_deleted) {
  allow capability,
  allow file rwlkm /{**,},
  allow network,
  allow unix,
  allow ptrace,
  allow signal,
  allow mqueue,
  allow io_uring,
  allow userns,
  allow mount,
  allow umount,
  allow pivot_root,
  allow dbus,
  allow pix /** -> &openkal-start//&openkal-started,
}

# What it starts: as before, without the use of a namespace's capabilities.
profile openkal-started flags=(attach_disconnected,mediate_deleted) {
  allow file rwlkm /{**,},
  allow network,
  allow unix,
  allow ptrace,
  allow signal,
  allow mqueue,
  allow io_uring,
  allow userns,
  allow mount,
  allow umount,
  allow pivot_root,
  allow dbus,
  allow pix /** -> &openkal-started,
  deny capability,
}
)";

[[noreturn]] void end(int status, const char* a, const char* b = "") {
    okl::write_all(status == 0 ? 1 : 2, a, okl::length(a));
    okl::write_all(status == 0 ? 1 : 2, b, okl::length(b));
    okl::write_all(status == 0 ? 1 : 2, "\n", 1);
    sys(okl::nr_exit_group, status);
    for (;;) { }
}

// Written beside its name and then given it, so that a program started meanwhile finds
// the old one or the new one whole.
bool install(const char* path, okl_long from, const char* text, okl_long mode) {
    char beside[128];
    okl::text b(beside, sizeof beside);
    b << path << ".new";
    sys(okl::nr_unlinkat, okl::at_fdcwd, as(beside), 0);
    const okl_long fd = okl::openat(okl::at_fdcwd, as(beside), okl::o_creat | okl::o_excl | okl::o_wronly | okl::o_cloexec, mode);
    if (failed(fd)) return false;
    bool ok = true;
    if (text != nullptr) {
        ok = !failed(okl::write_all(static_cast<int>(fd), text, okl::length(text)));
    } else {
        char block[16384];
        for (okl_long n; ok && (n = sys(okl::nr_read, from, as(block), sizeof block)) != 0;)
            ok = !failed(n) && !failed(okl::write_all(static_cast<int>(fd), block, static_cast<okl_uptr>(n)));
    }
    sys(okl::nr_close, fd);
    return ok && !failed(sys(okl::nr_fchmodat, okl::at_fdcwd, as(beside), mode)) && !failed(okl::renameat(okl::at_fdcwd, beside, okl::at_fdcwd, path));
}

bool there(const char* path) { return !failed(sys(okl::nr_faccessat, okl::at_fdcwd, as(path), 0, 0)); }

// The security module's own program, told what to do with the rule. `also`: one word more, or none.
bool parser(const char* what, const char* also) {
    static constexpr const char* loader[] = { "/usr/sbin/apparmor_parser", "/sbin/apparmor_parser" };
    const okl_long child = sys(okl::nr_clone, 17 /* SIGCHLD */, 0, 0, 0, 0);
    if (child == 0) {
        const char* argv[] = { "apparmor_parser", what, also ? also : kRulePath, also ? kRulePath : nullptr, nullptr };
        for (const char* l : loader) sys(okl::nr_execve, as(l), as(argv), as(argv + 4));
        sys(okl::nr_exit_group, 1);
    }
    int status = -1;
    okl_long r;
    do r = sys(okl::nr_wait4, child, as(&status), 0, 0); while (okl::interrupted(r));
    return !failed(child) && status == 0;
}

}  // namespace

[[noreturn]] void okl::view::prepare() {
    char restricted[8];
    if (read_text(at_fdcwd, "/proc/sys/kernel/apparmor_restrict_unprivileged_userns", restricted, sizeof restricted) <= 0 || restricted[0] == '0')
        end(0, "openkal: this system needs no preparation");
    if (sys(nr_geteuid) != 0) end(77, "openkal: this is an administrator's to do: run it with sudo");
    const okl_long self = openat(at_fdcwd, as("/proc/self/exe"), o_rdonly | o_cloexec);
    if (failed(self)) end(1, "openkal: this program cannot read its own file");
    sys(nr_mkdirat, at_fdcwd, as("/usr/local/libexec"), 0755);
    if (!install(kHelper, self, nullptr, 0755)) end(1, "openkal: cannot write ", kHelper);
    if (!install(kRulePath, -1, kRule, 0644)) end(1, "openkal: cannot write ", kRulePath);
    if (!parser("-r", "-T")) end(1, "openkal: apparmor_parser did not accept ", kRulePath);
    end(0, "openkal: prepared; programs started from now on use ", kHelper);
}

[[noreturn]] void okl::view::unprepare() {
    const bool rule = there(kRulePath), helper = there(kHelper);
    if (!rule && !helper) end(0, "openkal: nothing was prepared here");
    if (sys(nr_geteuid) != 0) end(77, "openkal: this is an administrator's to do: run it with sudo");
    // The rule out of the kernel first, by its file. What runs under it goes on as it was started.
    const bool gone = !rule || parser("-R", nullptr);
    static constexpr const char* installed[] = { kRulePath, kHelper };
    for (const char* path : installed)
        if (there(path) && failed(sys(nr_unlinkat, at_fdcwd, as(path), 0))) end(1, "openkal: cannot remove ", path);
    end(0, "openkal: what was prepared is taken back", gone ? "" : "; the rule itself goes when the system starts again");
}
