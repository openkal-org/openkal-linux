// Giving a node another name (openkal.fs), and what goes with it.
#include "sys.h"
#include "handle.h"
#include "lent.h"
#include "names.h"
#include "rights.h"
#include <openkal/fs.h>

namespace okl {

// A volume that records a file's mode records who may use it.
bool carries_access(int directory) { return (volume_props_of(directory) & KAL_FS_PROP_EXECUTABLE) != 0 && descriptor_names(); }

}  // namespace okl

namespace {

using okl::descriptor_name;
using okl::rights::last_part;
using okl::rights::refused;
using okl::rights::refused_write;
using okl::rights::wrote;

bool is_file(const okl::kstat& st) { return (st.mode & okl::s_ifmt) == okl::s_ifreg; }

// --- who may use the file that takes another's name (0.28.12, KAL_RENAME_KEEP_ACCESS) ---------

constexpr char kAccessList[] = "system.posix_acl_access";

// Gives the node `to' the owner's, the group's and everybody's rights of `from', and its list of others. Both
// are open for their names alone. The group comes first: whoever changes it takes rights away with it.
okl_long carry_access(okl_long from, okl_long to) {
    okl::kstat had{}, has{};
    if (const okl_long r = okl::fstat(from, &had); okl::failed(r)) return r;
    if (const okl_long r = okl::fstat(to, &has); okl::failed(r)) return r;
    const descriptor_name source(from), target(to);
    const auto as = [](const void* p) { return reinterpret_cast<okl_long>(p); };
    if (had.uid != has.uid || had.gid != has.gid) {
        const okl_long r = okl::sys(okl::nr_fchownat, okl::at_fdcwd, as(target.buf), had.uid == has.uid ? -1 : static_cast<okl_long>(had.uid),
                                    had.gid == has.gid ? -1 : static_cast<okl_long>(had.gid), 0);
        if (okl::failed(r)) return r;
    }
    if (const okl_long r = okl::sys(okl::nr_fchmodat, okl::at_fdcwd, as(target.buf), static_cast<okl_long>(had.mode & 0777u)); okl::failed(r)) return r;
    char list[4096];
    const okl_long n = okl::sys(okl::nr_getxattr, as(source.buf), as(kAccessList), as(list), sizeof list);
    // None, or a volume that has none; what the directory gave the new file goes then.
    if (n == -okl::e_nodata || n == -okl::e_opnotsupp) {
        const okl_long r = okl::sys(okl::nr_removexattr, as(target.buf), as(kAccessList));
        return r == -okl::e_nodata || r == -okl::e_opnotsupp ? 0 : r;
    }
    return okl::failed(n) ? n : okl::sys(okl::nr_setxattr, as(target.buf), as(kAccessList), as(list), n, 0);
}

// `a' in `from' as `b' in `to' was, where `b' is a file that is there.
okl_long keep_access(const last_part& from, const last_part& to) {
    const okl_long there = okl::openat(to.dir, reinterpret_cast<okl_long>(to.name), okl::o_path | okl::o_nofollow | okl::o_cloexec);
    if (there == -okl::e_noent) return 0;
    if (okl::failed(there)) return there;
    okl::kstat st{};
    okl_long r = okl::fstat(there, &st);
    if (!okl::failed(r) && is_file(st)) {
        const okl_long comes = okl::openat(from.dir, reinterpret_cast<okl_long>(from.name), okl::o_path | okl::o_nofollow | okl::o_cloexec);
        r = okl::failed(comes) ? comes : okl::fstat(comes, &st);
        // A link that takes a file's name is no file that anybody may use or not.
        if (!okl::failed(r) && is_file(st)) r = carry_access(there, comes);
        if (!okl::failed(comes)) okl::sys(okl::nr_close, comes);
    }
    okl::sys(okl::nr_close, there);
    return r;
}

// A RENAME THAT DOES NOT REPLACE (0.17) is the kernel's own: `renameat2' with
// RENAME_NOREPLACE tests and renames in one act. A format that does not
// implement the flag answers EINVAL, and a kernel before 3.15 ENOSYS; both are
// a volume that cannot, which `kal_fs_props' answers before the call for the
// formats this file knows.
int renamed(kal_dir from, const char* a, kal_uintptr alen, kal_dir to, const char* b, kal_uintptr blen, kal_uintptr flags) {
    const okl::directory f(from.h), t2(to.h);
    if (f < 0 || t2 < 0 || !okl::acceptable(a, alen) || !okl::acceptable(b, blen)) return kal_err_invalid;
    const bool alone = flags == KAL_RENAME_NO_REPLACE, keeps = flags == KAL_RENAME_KEEP_ACCESS;
    if (alone && (okl::volume_props_of(t2) & KAL_FS_PROP_RENAME_NO_REPLACE) == 0) return kal_err_not_supported;
    if (keeps && !okl::carries_access(t2)) return kal_err_not_supported;
    okl::terminated ta(a, alen), tb(b, blen);
    if (!ta.ok || !tb.ok) return kal_err_invalid;
    if (refused_write(f) || refused_write(t2)) return kal_err_permission;
    const okl_u32 rf = okl::rights::of(f), rt = okl::rights::of(t2);
    const last_part la(f, rf, ta.buf), lb(t2, rt, tb.buf);
    if (okl::failed(la.dir)) return refused(la.dir, rf);
    if (okl::failed(lb.dir)) return refused(lb.dir, rt);
    if (keeps) if (const okl_long r = keep_access(la, lb); okl::failed(r)) return okl::translate(r);
    const okl_long r = alone ? okl::sys(okl::nr_renameat2, la.dir, reinterpret_cast<okl_long>(la.name),
                                        lb.dir, reinterpret_cast<okl_long>(lb.name), 1 /* RENAME_NOREPLACE */)
                             : okl::renameat(la.dir, la.name, lb.dir, lb.name);
    if (alone && (r == -okl::e_inval || r == -okl::e_nosys)) return kal_err_not_supported;
    if (okl::failed(r)) return okl::translate(r);
    wrote(f, a, alen);
    wrote(t2, b, blen);
    return kal_ok;
}

}  // namespace

extern "C" {

int kal_fs_rename(kal_dir from, const char* a, kal_uintptr alen,
                  kal_dir to,   const char* b, kal_uintptr blen) {
    return renamed(from, a, alen, to, b, blen, 0);
}

int kal_fs_rename_flags(kal_dir from, const char* a, kal_uintptr alen,
                        kal_dir to,   const char* b, kal_uintptr blen,
                        kal_uintptr flags) {
    if (flags != 0 && flags != KAL_RENAME_NO_REPLACE && flags != KAL_RENAME_KEEP_ACCESS) return kal_err_invalid;
    return renamed(from, a, alen, to, b, blen, flags);
}

}  // extern "C"
