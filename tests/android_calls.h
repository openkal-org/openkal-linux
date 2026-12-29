// The system calls an application of Android may make, by release: what bionic's lists say for arm64 (AOSP,
// libc/SYSCALLS.TXT and libc/SECCOMP_*, read 2026-12-29). A call beside them raises SIGSYS there.
// A bit for each of 10, 12, 14, 15, 16, 17, the oldest first. Made by tools/android_calls.py.
#pragma once

#define ANDROID_CALLS_ALL(OF) \
    OF(accept4) OF(bind) OF(brk) OF(capget) OF(capset) OF(chdir) OF(clock_getres) OF(clock_gettime) \
    OF(clock_nanosleep) OF(clone) OF(close) OF(connect) OF(copy_file_range) OF(dup) OF(dup3) OF(epoll_create1) \
    OF(epoll_ctl) OF(epoll_pwait) OF(eventfd2) OF(execve) OF(execveat) OF(exit) OF(exit_group) OF(faccessat) \
    OF(fadvise64) OF(fallocate) OF(fchdir) OF(fchmod) OF(fchmodat) OF(fchown) OF(fchownat) OF(fcntl) OF(fdatasync) \
    OF(fgetxattr) OF(flistxattr) OF(flock) OF(fremovexattr) OF(fsetxattr) OF(fstat) OF(fstatfs) OF(fsync) \
    OF(ftruncate) OF(futex) OF(getcpu) OF(getcwd) OF(getdents64) OF(getegid) OF(geteuid) OF(getgid) OF(getgroups) \
    OF(getitimer) OF(getpeername) OF(getpgid) OF(getpid) OF(getppid) OF(getpriority) OF(getrandom) OF(getresgid) \
    OF(getresuid) OF(getrlimit) OF(getrusage) OF(getsid) OF(getsockname) OF(getsockopt) OF(gettid) OF(gettimeofday) \
    OF(getuid) OF(getxattr) OF(inotify_add_watch) OF(inotify_init1) OF(inotify_rm_watch) OF(io_cancel) OF(io_destroy) \
    OF(io_getevents) OF(io_setup) OF(io_submit) OF(ioctl) OF(ioprio_get) OF(ioprio_set) OF(kill) OF(lgetxattr) \
    OF(linkat) OF(listen) OF(listxattr) OF(llistxattr) OF(lremovexattr) OF(lseek) OF(lsetxattr) OF(madvise) \
    OF(membarrier) OF(memfd_create) OF(mincore) OF(mkdirat) OF(mknodat) OF(mlock) OF(mlock2) OF(mlockall) OF(mmap) \
    OF(mprotect) OF(mremap) OF(msync) OF(munlock) OF(munlockall) OF(munmap) OF(nanosleep) OF(newfstatat) OF(openat) \
    OF(perf_event_open) OF(personality) OF(pipe2) OF(pivot_root) OF(ppoll) OF(prctl) OF(pread64) OF(preadv) \
    OF(preadv2) OF(prlimit64) OF(process_vm_readv) OF(process_vm_writev) OF(pselect6) OF(ptrace) OF(pwrite64) \
    OF(pwritev) OF(pwritev2) OF(quotactl) OF(read) OF(readahead) OF(readlinkat) OF(readv) OF(recvfrom) OF(recvmmsg) \
    OF(recvmsg) OF(removexattr) OF(renameat) OF(renameat2) OF(restart_syscall) OF(rt_sigaction) OF(rt_sigpending) \
    OF(rt_sigprocmask) OF(rt_sigqueueinfo) OF(rt_sigreturn) OF(rt_sigsuspend) OF(rt_sigtimedwait) \
    OF(rt_tgsigqueueinfo) OF(sched_get_priority_max) OF(sched_get_priority_min) OF(sched_getaffinity) \
    OF(sched_getattr) OF(sched_getparam) OF(sched_getscheduler) OF(sched_rr_get_interval) OF(sched_setaffinity) \
    OF(sched_setattr) OF(sched_setparam) OF(sched_setscheduler) OF(sched_yield) OF(seccomp) OF(sendfile) OF(sendmmsg) \
    OF(sendmsg) OF(sendto) OF(set_tid_address) OF(setitimer) OF(setns) OF(setpgid) OF(setpriority) OF(setresuid) \
    OF(setrlimit) OF(setsid) OF(setsockopt) OF(setxattr) OF(shutdown) OF(sigaltstack) OF(signalfd4) OF(socket) \
    OF(socketpair) OF(splice) OF(statfs) OF(symlinkat) OF(sync) OF(sync_file_range) OF(syncfs) OF(sysinfo) OF(tee) \
    OF(tgkill) OF(timer_create) OF(timer_delete) OF(timer_getoverrun) OF(timer_gettime) OF(timer_settime) \
    OF(timerfd_create) OF(timerfd_gettime) OF(timerfd_settime) OF(times) OF(tkill) OF(truncate) OF(umask) OF(uname) \
    OF(unlinkat) OF(unshare) OF(utimensat) OF(vmsplice) OF(wait4) OF(waitid) OF(write) OF(writev)

// Those that came or went between them, with their bits.
#define ANDROID_CALLS_SOME(OF) \
    OF(bpf, 0x3c) OF(clone3, 0x38) OF(close_range, 0x3c) OF(epoll_pwait2, 0x38) OF(faccessat2, 0x20) \
    OF(fchmodat2, 0x20) OF(landlock_add_rule, 0x30) OF(landlock_create_ruleset, 0x30) OF(landlock_restrict_self, 0x30) \
    OF(mseal, 0x30) OF(openat2, 0x20) OF(pidfd_getfd, 0x3e) OF(pidfd_open, 0x3e) OF(pidfd_send_signal, 0x3e) \
    OF(process_madvise, 0x3e) OF(statx, 0x3e) OF(userfaultfd, 0x3e)
