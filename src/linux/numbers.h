// The calls that are answered here, by their numbers on the two architectures that have this.
#pragma once
#include "raw.h"

namespace okl::lnx {

enum : okl_long {
    c_io_uring_setup = 425, c_clone3 = 435, c_close_range = 436, c_openat2 = 437, c_faccessat2 = 439,
    c_epoll_pwait2 = 441, c_fchmodat2 = 452,
    c_open_tree = 428, c_fspick = 433, c_setxattrat = 463, c_getxattrat = 464, c_listxattrat = 465, c_removexattrat = 466,
    c_open_tree_attr = 467, c_file_getattr = 468, c_file_setattr = 469,
#if defined(__x86_64__)
    c_open = 2, c_stat = 4, c_lstat = 6, c_access = 21, c_dup2 = 33, c_rename = 82, c_mkdir = 83, c_rmdir = 84, c_creat = 85, c_link = 86,
    c_unlink = 87, c_symlink = 88, c_readlink = 89, c_chmod = 90, c_chown = 92, c_lchown = 94, c_utime = 132, c_mknod = 133, c_utimes = 235,
    c_futimesat = 261,
    c_poll = 7, c_pipe = 22, c_select = 23, c_pause = 34, c_alarm = 37, c_fork = 57, c_getpgrp = 111, c_time = 201, c_epoll_create = 213,
    c_epoll_wait = 232, c_inotify_init = 253, c_signalfd = 282, c_eventfd = 284, c_signalfd4 = 289, c_eventfd2 = 290, c_epoll_create1 = 291,
    c_inotify_init1 = 294, c_setitimer = 38, c_getpgid = 121,
    c_truncate = 76, c_getcwd = 79, c_chdir = 80, c_statfs = 137, c_setxattr = 188, c_lsetxattr = 189, c_getxattr = 191, c_lgetxattr = 192,
    c_listxattr = 194, c_llistxattr = 195, c_removexattr = 197, c_lremovexattr = 198, c_inotify_add_watch = 254, c_openat = 257, c_mkdirat = 258,
    c_mknodat = 259, c_fchownat = 260, c_newfstatat = 262, c_unlinkat = 263, c_renameat = 264, c_linkat = 265, c_symlinkat = 266,
    c_readlinkat = 267, c_fchmodat = 268, c_faccessat = 269, c_utimensat = 280, c_renameat2 = 316, c_execve = 59, c_execveat = 322, c_statx = 332,
    c_connect = 42, c_bind = 49, c_sendto = 44, c_getsockname = 51, c_uname = 63, c_name_to_handle_at = 303, c_rt_sigaction = 13, c_rt_sigprocmask = 14, c_rt_sigsuspend = 130,
    c_mmap = 9, c_mprotect = 10, c_munmap = 11, c_mremap = 25, c_sigaltstack = 131, c_ppoll = 271, c_pselect6 = 270, c_epoll_pwait = 281, c_close = 3, c_dup3 = 292,
    c_accept = 43, c_accept4 = 288, c_recvfrom = 45, c_getpeername = 52, c_sendmsg = 46, c_sendmmsg = 307, c_fchdir = 81, c_dup = 32, c_fcntl = 72, c_ioctl = 16,
    c_fanotify_mark = 301, c_chroot = 161, c_mount = 165, c_umount2 = 166, c_pivot_root = 155,
    c_kill = 62, c_tkill = 200, c_tgkill = 234, c_rt_sigqueueinfo = 129, c_rt_tgsigqueueinfo = 297, c_listen = 50, c_socketpair = 53, c_setpriority = 141, c_getpriority = 140, c_ioprio_set = 251, c_ioprio_get = 252, c_fsetxattr = 190, c_fremovexattr = 199, c_fchmod = 91, c_fchown = 93,
    c_setuid = 105, c_setgid = 106, c_setreuid = 113, c_setregid = 114, c_setresuid = 117, c_setresgid = 119,
#else
    c_truncate = 45, c_getcwd = 17, c_chdir = 49, c_statfs = 43, c_setxattr = 5, c_lsetxattr = 6, c_getxattr = 8, c_lgetxattr = 9,
    c_listxattr = 11, c_llistxattr = 12, c_removexattr = 14, c_lremovexattr = 15, c_inotify_add_watch = 27, c_openat = 56, c_mkdirat = 34,
    c_mknodat = 33, c_fchownat = 54, c_newfstatat = 79, c_unlinkat = 35, c_renameat = 38, c_linkat = 37, c_symlinkat = 36,
    c_readlinkat = 78, c_fchmodat = 53, c_faccessat = 48, c_utimensat = 88, c_renameat2 = 276, c_execve = 221, c_execveat = 281, c_statx = 291,
    c_connect = 203, c_bind = 200, c_sendto = 206, c_getsockname = 204, c_uname = 160, c_name_to_handle_at = 264, c_rt_sigaction = 134, c_rt_sigprocmask = 135, c_rt_sigsuspend = 133,
    c_mmap = 222, c_mprotect = 226, c_munmap = 215, c_mremap = 216, c_sigaltstack = 132, c_ppoll = 73, c_pselect6 = 72, c_epoll_pwait = 22, c_close = 57, c_dup3 = 24,
    c_accept = 202, c_accept4 = 242, c_recvfrom = 207, c_getpeername = 205, c_sendmsg = 211, c_sendmmsg = 269, c_fchdir = 50, c_dup = 23, c_fcntl = 25, c_ioctl = 29,
    c_fanotify_mark = 263, c_chroot = 51, c_mount = 40, c_umount2 = 39, c_pivot_root = 41,
    c_kill = 129, c_tkill = 130, c_tgkill = 131, c_rt_sigqueueinfo = 138, c_rt_tgsigqueueinfo = 240, c_listen = 201, c_socketpair = 199, c_setpriority = 140, c_getpriority = 141, c_ioprio_set = 30, c_ioprio_get = 31, c_fsetxattr = 7, c_fremovexattr = 16, c_fchmod = 52, c_fchown = 55,
    c_setuid = 146, c_setgid = 144, c_setreuid = 145, c_setregid = 143, c_setresuid = 147, c_setresgid = 149,
#endif
};

}  // namespace okl::lnx
