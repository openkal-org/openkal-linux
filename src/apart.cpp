// A DIRECTORY WHOSE CHANGES ARE KEPT APART IS AN OVERLAY (openkal 0.27.4, clause 7.30): the kernel's union of a
// directory that is read and one that is written.
//
// WHERE IT IS MOUNTED. A program without privilege mounts one in a user namespace of
// its own, and joining that namespace would change what the program itself is shown. So
// an image of this program makes the namespaces, mounts it there and ends, having sent
// back three descriptors: a detached copy of the mount, which is the handle and is used
// as any directory's, and the two namespaces, which keep the original. A start that
// shows the directory to a program needs the original, for the kernel copies a mount
// only where it is attached: it enters the two namespaces for the time of one call.
//
// `kept' HOLDS `changes', what was written, as the overlay stores it, and `work', which
// it needs beside them. The names there are the overlay's own and are nobody's to read.
//
// ONE AT A TIME. Asked for its index, the kernel refuses a second mount over the same
// `changes' while there is one, whoever holds it. (It keeps no index for a mount
// without privilege, and says so after it has refused the second.)
//
// NOTHING IS WAITED FOR ON THE DEVICE (`volatile'). When an overlay ends, the kernel
// otherwise writes the whole volume `kept' is on, every other program's files
// included: 20 ms on an idle disk, seconds beside a build. What is written here
// reaches the device as any file's contents do, some seconds later, and a flush
// does not hasten it --- which is why such a directory does not state
// KAL_FS_PROP_DURABLE_FLUSH, and a history that is to outlast a loss of power is
// flushed where it is kept.
//
// A HANDLE IS RECOGNISED BY ITS MOUNT: whatever is opened beneath one is of the same,
// so a table of a few mounts is all that is kept, and a program that makes none pays
// one test of a word.
#include "view.h"
#include "apart.h"
#include "handle.h"
#include "lent.h"
#include "refused.h"
#include "rights.h"
#include <openkal/fs.h>


namespace {

using namespace okl::view;
using okl::failed;
using okl::sys;
using okl::text;

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr okl_long kUserSpace = 0x10000000, kNameSpace = 0x00020000;
constexpr okl_long kShareMemory = 0x100, kWaitForStart = 0x4000, kShareDescriptors = 0x400;
constexpr okl_long kWaitAny = 0x40000000;   // __WALL: an image whose end is no signal

// --- the handles this program holds ----------------------------------------------------

// As many as a program holds: one that manages branches holds each until its last program has ended. A row that was
// never used is memory nobody touched, and none beyond `g_top' is looked at.
struct row { okl_u64 mount; int user, names; unsigned handles; };
constexpr int kRows = 4096;
row g_rows[kRows];
int g_top = 0;                 // one more than the highest that was ever used
volatile int g_lock = 0;
struct locked {
    locked()  { while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) sys(okl::nr_sched_yield); }
    ~locked() { __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }
};

// The number of the mount a descriptor is of (statx, Linux 5.8); 0 where it is not told.
okl_u64 mount_of(int fd) {
    struct { okl_u32 mask, block; okl_u64 rest[15]; okl_u32 device[4]; okl_u64 mount; okl_u64 spare[13]; } x{};
    static_assert(sizeof x == 256 && __builtin_offsetof(decltype(x), mount) == 0x90, "struct statx");
    const okl_long r = sys(okl::nr_statx, fd, as(""), okl::at_empty_path, 0x1000 /* STATX_MNT_ID */, as(&x));
    return failed(r) || (x.mask & 0x1000) == 0 ? 0 : x.mount;
}
row* row_of(okl_u64 mount) {
    if (mount != 0) for (int i = 0; i < g_top; ++i) if (g_rows[i].handles != 0 && g_rows[i].mount == mount) return &g_rows[i];
    return nullptr;
}

bool path_of(int fd, char* out, okl_uptr cap) {
    char link[40];
    text l(link, sizeof link);
    l << "/proc/self/fd/" << static_cast<okl_u64>(fd);
    const okl_long n = sys(okl::nr_readlinkat, okl::at_fdcwd, as(link), as(out), static_cast<okl_long>(cap - 1));
    if (failed(n) || static_cast<okl_uptr>(n) >= cap - 1 || out[0] != '/') return false;
    out[n] = 0;
    return true;
}

// --- one message of three descriptors ------------------------------------------------------

struct vector_of { void* at; okl_uptr n; };
struct header {
    void* name; unsigned name_len;
    vector_of* data; okl_uptr data_n;
    void* control; okl_uptr control_n;
    int flags;
};
struct alignas(okl_uptr) three { okl_uptr len; int level, type; int fd[4]; };
constexpr okl_uptr kThree = sizeof(okl_uptr) + 2 * sizeof(int) + 3 * sizeof(int);
// As much of it as is sent: up to where the next would begin. What is left over in `three' on a thirty-two bit system the
// kernel would read as the beginning of another, and refuse (-EINVAL).
constexpr okl_uptr kSent = (kThree + sizeof(okl_uptr) - 1) / sizeof(okl_uptr) * sizeof(okl_uptr);
static_assert(kSent <= sizeof(three));

void answer(int to, okl_long outcome, const int* fd) {
    three c{ kThree, 1 /* SOL_SOCKET */, 1 /* SCM_RIGHTS */, {} };
    vector_of v{ &outcome, sizeof outcome };
    header h{ nullptr, 0, &v, 1, nullptr, 0, 0 };
    if (fd != nullptr) { okl::copy(c.fd, fd, 3 * sizeof(int)); h.control = &c; h.control_n = kSent; }
    sys(okl::nr_sendmsg, to, as(&h), okl::msg_nosignal);
}
okl_long answered(int from, int* fd) {
    three c{};
    okl_long outcome = -okl::e_io;
    vector_of v{ &outcome, sizeof outcome };
    header h{ nullptr, 0, &v, 1, &c, sizeof c, 0 };
    okl_long r;
    do r = sys(okl::nr_recvmsg, from, as(&h), 0x40000000 /* MSG_CMSG_CLOEXEC */); while (okl::interrupted(r));
    if (failed(r)) return r;
    if (r != static_cast<okl_long>(sizeof outcome)) return -okl::e_io;
    if (outcome != 0) return outcome;
    if (h.control_n < kThree || c.type != 1 || c.len != kThree) return -okl::e_io;
    okl::copy(fd, c.fd, 3 * sizeof(int));
    return 0;
}

struct maker { order* o; char* stack; char** argv; };
int make(void* arg) {
    maker& m = *static_cast<maker*>(arg);
    if (by_helper()) enter_by_helper(*m.o, m.argv, okl::environment());
    make_apart(*m.o, m.stack);
}

struct copying { const shown* g; const char* beneath; okl_long answer; };
int copy_where_it_is(void* arg) {
    copying& c = *static_cast<copying*>(arg);
    const auto stop = [&](okl_long r) { c.answer = r; sys(okl::nr_exit_group, 0); for (;;) { } };
    if (const okl_long r = sys(okl::nr_setns, c.g->user, kUserSpace); failed(r)) stop(r);
    if (const okl_long r = sys(okl::nr_setns, c.g->mount, kNameSpace); failed(r)) stop(r);
    char p[okl::max_name + 8];
    text t(p, sizeof p);
    t << "/out" << (okl::equal(c.beneath, "/") ? "" : c.beneath);
    if (!t.ok) stop(-okl::e_nametoolong);
    const okl_long fd = copy_of(p, 0);
    if (failed(fd)) stop(fd);
    okl::kstat held{}, copied{};
    if (failed(okl::fstat(c.g->directory, &held)) || failed(okl::fstat(fd, &copied)) || held.dev != copied.dev || held.ino != copied.ino)
        stop(-okl::e_noent);
    if (c.g->read_only) if (const okl_long r = read_only(fd, "", okl::at_empty_path); failed(r)) stop(r);
    stop(fd);
    return 0;
}

}  // namespace

namespace okl::view {

// Descriptors are shared with the image that enters the namespaces, so the copy it opens
// is this one's.
okl_long copy_of_apart(const shown& g, const char* beneath, char* stack) {
    copying c{ &g, beneath, -e_io };
    const okl_long child = clone_on_stack(&copy_where_it_is, stack, static_cast<int>(kShareMemory | kWaitForStart | kShareDescriptors), &c);
    if (failed(child)) return child;
    okl_long r;
    do r = sys(nr_wait4, child, 0, kWaitAny, 0); while (interrupted(r));
    return c.answer;
}

// `o' holds the base and the kept directory as its two grants. Mounted at `/out' of a
// name space that has nothing else, so that it holds nothing of the system's for as
// long as a handle is held.
[[noreturn]] void make_apart(order& o, char* stack) {
    const auto stop = [&](okl_long why) {
        answer(o.report, why, nullptr);
        sys(nr_exit_group, 1);
        for (;;) { }
    };
    const auto must = [&](okl_long r) { if (failed(r)) stop(r); return r; };
    const okl_long user = sys(nr_geteuid), group = sys(nr_getegid);
    const okl_long self = must(openat(at_fdcwd, as("/proc/self"), o_path | o_directory | o_cloexec));
    okl_long base = -1;
    if (o.grants[0].user >= 0) base = must(copy_of_apart(o.grants[0], o.text(o.grants[0].source), stack));
    if (const okl_long r = sys(nr_unshare, kUserSpace | kNameSpace); failed(r)) stop(refused(r));
    if (const okl_long r = map_ids(self, user, user, group, group); failed(r)) stop(refused(r));
    if (const okl_long r = mount(nullptr, "/", nullptr, 1 << 14 | 1 << 19 /* REC, SLAVE */, nullptr); failed(r)) stop(refused(r));

    const auto same = [&](okl_long fd, int directory) {
        kstat a{}, b{};
        return !failed(fstat(fd, &a)) && !failed(fstat(directory, &b)) && a.dev == b.dev && a.ino == b.ino;
    };
    // Not with what is mounted beneath it: an overlay does not show it, so a base with
    // another volume inside is one this cannot be made of, and the kernel says so.
    if (base < 0) {
        base = copy_of(o.text(o.grants[0].source), 0);
        if (failed(base)) stop(refused(base));
        if (!same(base, o.grants[0].directory)) stop(-e_opnotsupp);
    }
    const okl_long kept = must(copy_of(o.text(o.grants[1].source), 0));
    if (!same(kept, o.grants[1].directory)) stop(-e_opnotsupp);

    const char* at = nullptr;
    static constexpr const char* place[] = { "/tmp", "/mnt", "/usr", "/proc" };
    for (const char* p : place)
        if (at == nullptr && !failed(mount("openkal", p, "tmpfs", 2 | 4 /* NOSUID, NODEV */, "mode=755"))) at = p;
    if (at == nullptr) stop(-e_opnotsupp);
    char p[64];
    const auto path = [&](const char* rest) { text t(p, sizeof p); t << at << rest; return p; };
    static constexpr const char* part[] = { "/base", "/kept", "/out" };
    for (const char* d : part) must(sys(nr_mkdirat, at_fdcwd, as(path(d)), 0755));
    must(attach(base, path("/base")));
    must(attach(kept, path("/kept")));

    char options[256];
    text t(options, sizeof options);
    t << "lowerdir=" << at << "/base,upperdir=" << at << "/kept/changes,workdir=" << at << "/kept/work,index=on,userxattr,volatile";
    char out_at[64];
    okl::copy(out_at, path("/out"), sizeof out_at);
    okl_long r = mount("openkal", out_at, "overlay", 2 | 4, options);
    // The mark of an earlier one that did not wait for the device either, which the
    // kernel leaves for whoever mounts it next to judge. It looks at it only after it
    // has found that nobody holds the directory.
    if (r == -e_inval) {
        static constexpr const char* mark[] = { "/kept/work/work/incompat/volatile/dirty", "/kept/work/work/incompat/volatile", "/kept/work/work/incompat" };
        for (const char* d : mark) sys(nr_unlinkat, at_fdcwd, as(path(d)), d == mark[0] ? 0 : at_removedir);
        r = mount("openkal", out_at, "overlay", 2 | 4, options);
    }
    if (failed(r)) stop(refused(r));
    // The kernel makes its own directories here without permissions; whoever removes
    // `kept' one day is the user, and removes them as the rest.
    static constexpr const char* own[] = { "/kept/work/work", "/kept/work/index", "/kept/work/work/incompat", "/kept/work/work/incompat/volatile" };
    for (const char* d : own) sys(nr_fchmodat, at_fdcwd, as(path(d)), 0700);

    int out[3];
    out[0] = static_cast<int>(must(copy_of(path("/out"), 0)));
    out[1] = static_cast<int>(must(openat(self, as("ns/user"), o_rdonly | o_cloexec)));
    out[2] = static_cast<int>(must(openat(self, as("ns/mnt"), o_rdonly | o_cloexec)));
    must(sys(nr_chdir, as(at)));
    must(sys(nr_pivot_root, as("."), as(".")));
    must(sys(nr_umount2, as("."), 2 /* DETACH */));
    answer(o.report, 0, out);
    sys(nr_exit_group, 0);
    for (;;) { }
}

}  // namespace okl::view

namespace okl::apart {

volatile bool g_any = false;

bool of(int fd, int* user, int* mount) {
    if (!g_any) return false;
    const okl_u64 id = mount_of(fd);
    locked hold;
    const row* r = row_of(id);
    if (r == nullptr) return false;
    *user = r->user;
    *mount = r->names;
    return true;
}

void held(int fd) {
    if (!g_any) return;
    const okl_u64 id = mount_of(fd);
    locked hold;
    if (row* r = row_of(id)) ++r->handles;
}

bool adopt(int fd, int user, int mount) {
    const okl_u64 id = mount_of(fd);
    if (id == 0) return false;
    {
        locked hold;
        // A copy of one this program holds already: the namespaces are the same.
        if (row* r = row_of(id)) { ++r->handles; sys(nr_close, user); sys(nr_close, mount); return true; }
        for (int i = 0; i < kRows; ++i) {
            if (g_rows[i].handles != 0) continue;
            g_rows[i] = row{ id, user, mount, 1 };
            if (i >= g_top) g_top = i + 1;
            g_any = true;
            return true;
        }
    }
    return false;
}

void forget(int fd) {
    if (!g_any) return;
    const okl_u64 id = mount_of(fd);
    int user = -1, names = -1;
    {
        locked hold;
        row* r = row_of(id);
        if (r == nullptr || --r->handles != 0) return;
        user = r->user;
        names = r->names;
        *r = row{};
    }
    sys(nr_close, user);
    sys(nr_close, names);
}

bool can_keep(okl_ulong format) {
    switch (format) {
        case fs_ext234: case fs_btrfs: case fs_xfs: case fs_f2fs: case fs_bcachefs: return overlays();
        // The attributes an overlay marks its files with, from Linux 6.6.
        case fs_tmpfs: return kernel_from(6, 6) && overlays();
        default: return false;
    }
}

bool is_durable(okl_ulong format) {
    switch (format) {
        case fs_ext234: case fs_btrfs: case fs_xfs: case fs_f2fs: case fs_bcachefs: case fs_zfs:
        case fs_msdos: case fs_exfat: case fs_ntfs3: case fs_nfs: return true;
        default: return false;   // a volume in memory, or one that does not say
    }
}

}  // namespace okl::apart

extern "C" int kal_fs_dir_apart(kal_dir base, kal_dir kept, kal_dir* out) {
    const okl::directory b(base.h), k(kept.h);
    if (b < 0 || k < 0 || out == nullptr) return kal_err_invalid;
    if ((okl::rights::of(k) & okl::rights::read_only) != 0) return kal_err_permission;
    okl::kstatfs sf{};
    if (failed(okl::fstatfs(k, &sf)) || !okl::apart::can_keep(static_cast<okl_ulong>(sf.f_type))) return kal_err_not_supported;
    static constexpr const char* part[] = { "changes", "work" };
    for (const char* d : part) {
        const okl_long r = sys(okl::nr_mkdirat, k, as(d), 0755);
        if (failed(r) && r != -okl::e_exist) return okl::translate(r);
    }
    const okl_long bytes = static_cast<okl_long>(kOrderBytes), stacks = static_cast<okl_long>(kStacks);
    const okl_long memory = okl::mmap(0, bytes + 2 * stacks, okl::prot_read | okl::prot_write,
                                      okl::map_private | okl::map_anonymous | okl::map_noreserve, -1, 0);
    if (failed(memory)) return kal_err_no_memory;
    order& o = *reinterpret_cast<order*>(memory);
    int ends[2] = { -1, -1 };
    okl_long outcome = -okl::e_opnotsupp;
    int got[3] = { -1, -1, -1 };
    okl_u32 used = sizeof(order);
    const auto grant = [&](int i, int fd) {
        o.grants[i] = shown{ fd, -1, -1, 0, 0, used };
        okl::apart::of(fd, &o.grants[i].user, &o.grants[i].mount);
        if (!path_of(fd, o.text(used), okl::max_name + 1)) return false;
        used += static_cast<okl_u32>(okl::length(o.text(used)) + 1);
        return true;
    };
    if (grant(0, b) && grant(1, k)
        && !failed(sys(okl::nr_socketpair, 1 /* AF_UNIX */, 5 /* SOCK_SEQPACKET */ | okl::sock_cloexec, 0, as(ends)))) {
        o.size = used;
        o.version = kVersion;
        o.flags = okl::view::apart;
        o.report = ends[1];
        o.work = o.program = -1;
        o.count = 2;
        char* argv[3] = { nullptr, nullptr, nullptr };
        maker m{ &o, reinterpret_cast<char*>(memory) + bytes + stacks, argv + 2 };
        okl::ksigset every = okl::refused::every_other, mask = 0;
        sys(okl::nr_rt_sigprocmask, 2 /* SIG_SETMASK */, as(&every), as(&mask), sizeof every);
        const okl_long child = okl::clone_on_stack(&make, reinterpret_cast<char*>(memory) + bytes + 2 * stacks, static_cast<int>(kShareMemory | kWaitForStart), &m);
        sys(okl::nr_rt_sigprocmask, 2, as(&mask), 0, sizeof mask);
        sys(okl::nr_close, ends[1]);
        outcome = child;
        if (!failed(child)) {
            outcome = answered(ends[0], got);
            okl_long r;
            do r = sys(okl::nr_wait4, child, 0, kWaitAny, 0); while (okl::interrupted(r));
        }
        sys(okl::nr_close, ends[0]);
    }
    sys(okl::nr_munmap, memory, bytes + 2 * stacks);
    if (failed(outcome)) return outcome == -okl::e_busy ? kal_err_again : okl::translate(outcome);
    if (got[0] >= okl::kMaxDescriptor || !okl::apart::adopt(got[0], got[1], got[2])) {
        for (int fd : got) sys(okl::nr_close, fd);
        return kal_err_no_memory;
    }
    *out = kal_dir{ okl::pack(got[0]) };
    return kal_ok;
}
