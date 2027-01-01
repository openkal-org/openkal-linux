// A start with names, on a system that gives no namespaces (src/linux/program.h).
//
//     starter [--android <release>] [--confined] [--network] [<name>=<directory>[:ro]]... -- <program> <arguments>...
//     starter --beside <program>     the program, with the caller's names, while other contexts are begun
//     starter [--android <release>] --itself <program> <arguments>...    the program under that filter, begun by the kernel
//     starter --keep [<name>=<directory>]... -- <program> <arguments>...
//                                    in a unit that keeps its programs, which is ended when two are in it
//
// The program finds the directories at their names. `unshare' is refused first, as Android refuses it; with a release, everything
// beside that release's list raises a signal.
#include <openkal/abort.h>
#include <openkal/env.h>
#include <openkal/fs.h>
#include <openkal/process.h>
#include <openkal/stream.h>
#include <openkal/task.h>
#include <openkal/time.h>
#include <openkal/version.h>
#include <asm/unistd.h>
#include "../../src/sys.h"
#include "../android_calls.h"

namespace {

using okl::sys;
struct call { long number; unsigned releases; };
constexpr int kReleases[] = { 10, 12, 14, 15, 16, 17 };

void say(const char* s) { sys(okl::nr_write, 2, reinterpret_cast<okl_long>(s), static_cast<okl_long>(okl::length(s))); }
[[noreturn]] void ends(const char* what, okl_long why) {
    char b[512];
    okl::text t(b, sizeof b);
    t << "starter: " << what << " (" << static_cast<okl_u64>(why < 0 ? -why : why) << ")\n";
    say(b);
    sys(okl::nr_exit_group, 126);
    for (;;) { }
}

struct step { unsigned short code; unsigned char yes, no; unsigned k; };
void refuse(const step* at, unsigned short n) {
    struct { unsigned short n; const step* at; } program{ n, at };
    sys(okl::nr_prctl, 38, 1, 0, 0, 0);
    if (const okl_long r = sys(okl::nr_prctl, 22, 2, reinterpret_cast<okl_long>(&program), 0, 0); okl::failed(r)) ends("the filter was refused", r);
}

constexpr call kCalls[] = {
#define OF(name) { __NR_##name, 0x3f },
    ANDROID_CALLS_ALL(OF)
#undef OF
#define OF(name, releases) { okl_number_##name, releases },
#define okl_number_mseal 462
#define okl_number_bpf __NR_bpf
#define okl_number_clone3 435
#define okl_number_close_range 436
#define okl_number_epoll_pwait2 441
#define okl_number_faccessat2 439
#define okl_number_fchmodat2 452
#define okl_number_landlock_create_ruleset 444
#define okl_number_landlock_add_rule 445
#define okl_number_landlock_restrict_self 446
#define okl_number_openat2 437
#define okl_number_pidfd_getfd 438
#define okl_number_pidfd_open 434
#define okl_number_pidfd_send_signal 424
#define okl_number_process_madvise 440
#define okl_number_statx __NR_statx
#define okl_number_userfaultfd __NR_userfaultfd
    ANDROID_CALLS_SOME(OF)
#undef OF
#if defined(__x86_64__)
    // What arm64 never had, and an x86_64 application may ask (the same lists of AOSP's): no `poll', and no `fork'.
#define OF(name) { __NR_##name, 0x3f },
    OF(open) OF(readlink) OF(getdents) OF(vfork) OF(arch_prctl)
#undef OF
    { __NR_stat, 0x3e },
#endif
};
// The list of the network's links, as SELinux refuses it there (from 11): a socket of its kind has no port of the program's, and the
// question is not sent. By the length of the name, 12, and of the question; what the loader asks itself has a flag.
constexpr step kNoLinks[] = {
    { 0x20, 0, 0, 0 },
    { 0x15, 0, 2, static_cast<unsigned>(okl::nr_bind) }, { 0x20, 0, 0, 32 }, { 0x15, 8, 7, 12 },
    { 0x15, 0, 6, static_cast<unsigned>(okl::nr_sendto) }, { 0x20, 0, 0, 56 }, { 0x15, 0, 4, 12 }, { 0x20, 0, 0, 40 }, { 0x15, 0, 2, 0 },
    { 0x20, 0, 0, 32 }, { 0x25, 0, 1, 20 },
    { 0x06, 0, 0, 0x7fff0000 }, { 0x06, 0, 0, 0x0005000d },
};
// The later way to ask how a terminal is set, which SELinux lets no application use (`unpriv_tty_ioctls'): by the request's lower half.
constexpr step kNoTerminal[] = {
    { 0x20, 0, 0, 0 }, { 0x15, 0, 5, static_cast<unsigned>(okl::nr_ioctl) }, { 0x20, 0, 0, 24 }, { 0x54, 0, 0, 0xffff },
    { 0x35, 0, 2, 0x542a }, { 0x25, 1, 0, 0x542d }, { 0x06, 0, 0, 0x0005000d }, { 0x06, 0, 0, 0x7fff0000 },
};
void hold_to(int release) {
    unsigned bit = 0;
    for (unsigned k = 0; k < 6; ++k) if (kReleases[k] == release) bit = 1u << k;
    if (bit == 0) ends("no such release", release);
    refuse(kNoLinks, sizeof kNoLinks / sizeof kNoLinks[0]);
    refuse(kNoTerminal, sizeof kNoTerminal / sizeof kNoTerminal[0]);
    static step code[2 * sizeof kCalls / sizeof kCalls[0] + 2];
    unsigned short n = 0;
    code[n++] = { 0x20, 0, 0, 0 };
    for (const auto& c : kCalls) {
        if (!(c.releases & bit)) continue;
        code[n++] = { 0x15, 0, 1, static_cast<unsigned>(c.number) };
        code[n++] = { 0x06, 0, 0, 0x7fff0000 };
    }
    code[n++] = { 0x06, 0, 0, 0x00030000 };
    refuse(code, n);
}

// Whatever a start asks the system, it keeps this program from nothing else meanwhile: another context can be begun at every moment of it.
struct beside {
    kal_dir     root;
    const char* program;
    int         result = -1, over = 0;
};
void starts(void* with) {
    auto& b = *static_cast<beside*>(with);
    const char* const words[] = { b.program };
    const kal_uintptr length[] = { okl::length(b.program) };
    kal_spawn how{ b.root, b.root, nullptr, nullptr, 0, 0 };
    kal_process p{};
    int status = 0, ended = 0;
    b.result = kal_process_spawn(&how, b.program + 1, length[0] - 1, const_cast<const char**>(words), length, 1, nullptr, nullptr, 0, nullptr, &p);
    if (b.result == kal_ok) b.result = kal_process_wait(p, &status, &ended);
    if (b.result == kal_ok) b.result = status + ended;
    __atomic_store_n(&b.over, 1, __ATOMIC_RELEASE);
}
int with_others_begun(kal_dir root, const char* program) {
    beside b{ root, program };
    kal_task one{};
    if (const int r = kal_task_start(&starts, &b, &one); r != kal_ok) ends("no context", r);
    while (!__atomic_load_n(&b.over, __ATOMIC_ACQUIRE)) {
        kal_task other{};
        if (const int r = kal_task_start([](void*) {}, nullptr, &other); r != kal_ok) ends("no context could be begun beside a start", r);
        kal_task_join(other);
    }
    kal_task_join(one);
    return b.result;
}

// A unit is the start's to form and the caller's to hold: what is in it is said to the caller, and ends by its word.
int ends_with_its_unit(kal_job unit, kal_process p) {
    kal_u64 ids[8];
    kal_uintptr n = 0;
    const auto until = [&](auto enough) {
        for (int i = 0; i < 400; ++i) {
            if (kal_process_job_members(unit, ids, 8, &n) == kal_ok && enough()) return true;
            kal_time_sleep(5000000);
        }
        return false;
    };
    if (!until([&] { return n >= 2; })) ends("the unit does not hold what was started in it", static_cast<okl_long>(n));
    if (const int r = kal_process_job_terminate(unit); r != kal_ok) ends("the unit is not ended", r);
    int status = 0, ended = 0;
    if (const int r = kal_process_wait(p, &status, &ended); r != kal_ok || ended == 0) ends("the program outlived its unit", r);
    if (!until([&] { return n == 0; })) ends("a program outlived its unit", static_cast<okl_long>(n));
    return 0;
}

}  // namespace

extern "C" int main(int argc, char** argv, char** envp) {
    int i = 1;
    static constexpr step no[] = { { 0x20, 0, 0, 0 }, { 0x15, 0, 1, static_cast<unsigned>(okl::nr_unshare) }, { 0x06, 0, 0, 0x00050001 }, { 0x06, 0, 0, 0x7fff0000 } };
    refuse(no, 4);
    if (i + 1 < argc && okl::equal(argv[i], "--android")) {
        int release = 0;
        for (const char* s = argv[i + 1]; *s; ++s) release = release * 10 + (*s - '0');
        hold_to(release);
        i += 2;
    }
    if (i + 1 < argc && okl::equal(argv[i], "--itself")) {
        const okl_long r = okl::sys(okl::nr_execve, reinterpret_cast<okl_long>(argv[i + 1]), reinterpret_cast<okl_long>(argv + i + 1), reinterpret_cast<okl_long>(envp));
        ends("the program was not begun", r);
    }
    kal_dir root{};
    bool found = false;
    for (kal_uintptr k = 0; k < kal_fs_preopen_count() && !found; ++k) {
        char n[8];
        kal_uintptr l = 0;
        found = kal_fs_preopen(k, &root, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/';
    }
    if (!found) ends("the root is not to be had", 0);
    if (i + 1 < argc && okl::equal(argv[i], "--beside")) return with_others_begun(root, argv[i + 1]);
    const bool keep = i < argc && okl::equal(argv[i], "--keep");
    if (keep && ++i && (kal_props(KAL_IFACE_PROCESS) & KAL_PROCESS_PROP_KEEP_UNIT) == 0) ends("no unit is kept here", 0);
    kal_uintptr also = 0;
    for (; i < argc && (okl::equal(argv[i], "--confined") || okl::equal(argv[i], "--network")); ++i) also |= argv[i][2] == 'c' ? kal_uintptr{KAL_SPAWN_CONFINE} : kal_uintptr{KAL_SPAWN_OWN_NETWORK};
    if ((also & KAL_SPAWN_CONFINE) != 0 && (kal_props(KAL_IFACE_PROCESS) & (KAL_PROCESS_PROP_CONFINE | KAL_PROCESS_PROP_CONFINE_PROGRAMS)) != (KAL_PROCESS_PROP_CONFINE | KAL_PROCESS_PROP_CONFINE_PROGRAMS))
        ends("no program is held here", 0);
    static kal_preopen grants[32];
    kal_uintptr count = 0;
    const char* here = "/";
    const char* as = nullptr;
    for (; i < argc && !okl::equal(argv[i], "--"); ++i) {
        char* s = argv[i];
        if (okl::equal(s, "-C")) { here = argv[++i]; continue; }
        if (okl::equal(s, "-0")) { as = argv[++i]; continue; }    // the program's argument zero (a prototype's: tests/isolated)
        char* e = s;
        while (*e && *e != '=') ++e;
        if (!*e) ends(s, 0);
        *e = 0;
        char* d = e + 1;
        kal_uintptr n = okl::length(d);
        const bool only_read = n > 3 && okl::equal(d + n - 3, ":ro");
        if (only_read) d[n -= 3] = 0;
        kal_dir at = root;
        if (n > 1) if (const int r = kal_fs_open_dir(root, d + 1, n - 1, &at); r != kal_ok) ends(d, r);
        if (only_read) {
            const kal_dir_rights less{ .self_size = sizeof less, .flags = KAL_DIR_READ_ONLY };
            if (const int r = kal_fs_dir_attenuate(at, &less, &at); r != kal_ok) ends(d, r);
        }
        grants[count++] = kal_preopen{ at, s, okl::length(s) };
    }
    if (++i >= argc) ends("no program", 0);
    kal_dir work = root;
    if (here[1] != 0) if (const int r = kal_fs_open_dir(root, here + 1, okl::length(here) - 1, &work); r != kal_ok) ends(here, r);
    static const char* words[256];
    static kal_uintptr lengths[256], theirs[512];
    kal_uintptr n = 0, m = 0;
    for (int k = i; k < argc; ++k, ++n) words[n] = argv[k], lengths[n] = okl::length(argv[k]);
    if (as != nullptr) words[0] = as, lengths[0] = okl::length(as);
    for (; envp[m] != nullptr; ++m) theirs[m] = okl::length(envp[m]);
    // The program is what its name finds there, in the grant of the longest name that holds it: this system may have none of that name.
    const char* program = argv[i] + 1;
    kal_dir from = root;
    kal_uintptr longest = 0;
    for (kal_uintptr k = 0; k < count; ++k) {
        const kal_uintptr l = grants[k].len == 1 ? 0 : grants[k].len;
        bool holds = l >= longest;
        for (kal_uintptr c = 0; c < l && holds; ++c) holds = argv[i][c] == grants[k].name[c];
        if (holds && argv[i][l] == '/') from = grants[k].dir, longest = l, program = argv[i] + l + 1;
    }
    kal_job unit{};
    kal_spawn how{ from, work, keep ? &unit : nullptr, grants, count, KAL_SPAWN_GRANT_NAMES | (keep ? kal_uintptr{KAL_SPAWN_KEEP_UNIT} : 0) | also };
    kal_process p{};
    if (const int r = kal_process_spawn(&how, program, okl::length(program), words, lengths, n, const_cast<const char**>(envp), theirs, m, nullptr, &p); r != kal_ok) ends(argv[i], r);
    if (keep) return ends_with_its_unit(unit, p);
    int status = 0, ended = 0;
    if (const int r = kal_process_wait(p, &status, &ended); r != kal_ok) ends("cannot wait", r);
    if (ended != 0) ends("it was ended by the system", status);
    return status;
}
