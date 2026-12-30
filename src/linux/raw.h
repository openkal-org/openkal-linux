// The kernel, asked by the units that answer for it: `ask' and these, with names outside, and never `sys', which would come back to them.
#pragma once
#include "../sys.h"

namespace okl::lnx {

inline okl_long kopenat(okl_long directory, okl_long path, okl_long flags, okl_long mode = 0) { return ask(nr_openat, directory, path, flags, mode); }
inline okl_long kfstat(okl_long fd, kstat* st) { return ask(nr_fstat, fd, reinterpret_cast<okl_long>(st)); }
inline okl_long kfstatat(okl_long directory, const char* path, kstat* st, okl_long flags) {
    return ask(nr_newfstatat, directory, reinterpret_cast<okl_long>(path), reinterpret_cast<okl_long>(st), flags);
}
inline okl_long kmmap(okl_long at, okl_long n, okl_long prot, okl_long flags, okl_long fd, okl_i64 offset) {
    return ask(nr_mmap, at, n, prot, flags, fd, static_cast<okl_long>(offset));
}

// Whether something can be read at `p'. The kernel reads what is to be waited for before it looks at which descriptor.
inline bool is_there(okl_uptr p) { return ask(nr_epoll_ctl, -1, 1 /* EPOLL_CTL_ADD */, -1, static_cast<okl_long>(p & ~okl_uptr{15})) != -e_fault; }

}  // namespace okl::lnx
