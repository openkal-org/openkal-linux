/* What an isolated process may do. Each question that could end the asker is asked in a child of it. */
#include "iso.h"
#include <dirent.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <termios.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_clone3
#define __NR_clone3 435
#endif

static int    g_sock;
static char   g_native[512];
static const unsigned char kStub[] = { 0xb8, 42, 0, 0, 0, 0xc3 };    /* mov eax, 42; ret */

/* The runtime's own handlers and held signals are not this child's: a refusal that ends it is to be seen as the kernel says it. */
static void as_a_new_program(void) {
    static const int of[] = { SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGFPE, SIGTRAP, SIGSYS, SIGCHLD, SIGALRM, SIGTERM };
    struct { void* handler; unsigned long flags; void* restorer; unsigned long mask; } dfl = { 0 };
    for (unsigned i = 0; i < sizeof of / sizeof of[0]; ++i) syscall(__NR_rt_sigaction, of[i], &dfl, NULL, 8);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
}

/* The asked thing, in a child: 0 where it was allowed, else the errno of the refusal (250: an answer nobody expected). */
typedef int (*asked)(void* with);
static void ask_child(const char* q, const char* name, asked f, void* with) {
    say("ISO mark %s %s", q, name);
    int told[2];
    if (pipe2(told, O_CLOEXEC) != 0) { say("ISO %s %s no pipe errno=%d", q, name, errno); return; }
    const pid_t c = fork();
    if (c < 0) { say("ISO %s %s no-fork errno=%d", q, name, errno); return; }
    if (c == 0) {
        close(told[0]);
        as_a_new_program();
        alarm(8);
        const int r = f(with);
        if (write(told[1], &r, sizeof r) != sizeof r) _exit(97);
        _exit(0);
    }
    close(told[1]);
    int status = 0, r = -999;
    const ssize_t got = read(told[0], &r, sizeof r);    /* an exec that goes through closes this with nothing in it */
    close(told[0]);
    while (waitpid(c, &status, 0) < 0 && errno == EINTR) { }
    if (got == sizeof r && r == 0) say("ISO %s %s yes", q, name);
    else if (got == sizeof r) say("ISO %s %s no errno=%d(%s)", q, name, r, strerror(r));
    else if (WIFSIGNALED(status)) say("ISO %s %s no signal=%d(%s)", q, name, WTERMSIG(status), strsignal(WTERMSIG(status)));
    else if (WEXITSTATUS(status) == 42) say("ISO %s %s yes (the program ran, exit 42)", q, name);
    else say("ISO %s %s no exit=%d", q, name, WEXITSTATUS(status));
}
#define R(x) ((x) < 0 ? errno : 0)

static void line_of(const char* path, const char* starts, char* out, size_t room) {
    out[0] = 0;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { snprintf(out, room, "errno=%d", errno); return; }
    static char all[16384];
    const ssize_t n = read(fd, all, sizeof all - 1);
    close(fd);
    all[n > 0 ? n : 0] = 0;
    const char* at = starts ? strstr(all, starts) : all;
    if (at) snprintf(out, room, "%.*s", (int)strcspn(at, "\n"), at);
}
static long pss_kib(const char* what) {
    char l[256];
    line_of("/proc/self/smaps_rollup", what, l, sizeof l);
    const char* s = strchr(l, ':');
    return s ? atol(s + 1) : -1;
}

static void who(const char* q, const char* tag) {
    char a[256], b[256], c[256];
    line_of("/proc/self/attr/current", NULL, a, sizeof a);
    line_of("/proc/self/status", "Seccomp:", b, sizeof b);
    line_of("/proc/self/status", "CapEff:", c, sizeof c);
    say("ISO %s %s uid=%d gid=%d pid=%d domain=%s %s %s no_new_privs=%d dumpable=%d", q, tag, getuid(), getgid(), getpid(), a, b, c,
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));
}

/* ---- question 1: processes ---- */
static int q_fork(void* w) { (void)w; const pid_t c = fork(); if (c < 0) return errno; if (c == 0) _exit(0); waitpid(c, NULL, 0); return 0; }
static int q_vfork(void* w) { (void)w; const pid_t c = vfork(); if (c < 0) return errno; if (c == 0) _exit(0); waitpid(c, NULL, 0); return 0; }
static int q_clone(void* w) { (void)w; const long c = syscall(__NR_clone, (long)SIGCHLD, 0, 0, 0, 0); if (c < 0) return errno; if (c == 0) syscall(__NR_exit_group, 0); waitpid(c, NULL, 0); return 0; }
static int q_clone3(void* w) {
    (void)w;
    struct { uint64_t flags, pidfd, ctid, ptid, sig, stack, size, tls; } a = { .sig = SIGCHLD };
    const long c = syscall(__NR_clone3, &a, sizeof a);
    if (c < 0) return errno;
    if (c == 0) syscall(__NR_exit_group, 0);
    waitpid(c, NULL, 0);
    return 0;
}
static int q_grandchild(void* w) { (void)w; who("1", "grandchild"); return 0; }
static int q_childwho(void* w) { (void)w; who("1", "child"); ask_child("1", "fork-from-a-child", q_grandchild, NULL); return 0; }
static void* nothing(void* w) { usleep(20000); return w; }
static int q_threads(void* w) {
    (void)w;
    pthread_t t[200];
    int n = 0, e = 0;
    for (; n < 200; ++n) if ((e = pthread_create(&t[n], NULL, nothing, NULL)) != 0) break;
    for (int i = 0; i < n; ++i) pthread_join(t[i], NULL);
    say("ISO 1 threads-at-once %d of 200", n);
    return e;
}
static int q_pipe(void* w) { (void)w; int p[2]; char c = 'x'; if (pipe2(p, O_CLOEXEC)) return errno; return write(p[1], &c, 1) == 1 && read(p[0], &c, 1) == 1 ? 0 : errno; }
static int q_socketpair(void* w) { int p[2]; char c = 'x'; if (socketpair(AF_UNIX, (int)(intptr_t)w, 0, p)) return errno; return write(p[1], &c, 1) == 1 && read(p[0], &c, 1) == 1 ? 0 : errno; }
static int q_socket(void* w) { const int* a = w; return R(socket(a[0], a[1] | SOCK_CLOEXEC, a[2])); }
static int q_abstract(void* w) {
    (void)w;
    const int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return errno;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    const int n = snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "iso-%d", getpid());
    if (bind(s, (struct sockaddr*)&a, sizeof(sa_family_t) + 1 + n)) return errno;
    if (listen(s, 1)) return errno;
    const int c = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    return R(connect(c, (struct sockaddr*)&a, sizeof(sa_family_t) + 1 + n));
}
static int q_ptrace_traceme(void* w) {
    (void)w;
    static volatile long word = 0x1234;
    const pid_t c = fork();
    if (c < 0) return errno;
    if (c == 0) { if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(errno); raise(SIGSTOP); _exit(7); }
    int st = 0;
    if (waitpid(c, &st, 0) < 0) return errno;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    errno = 0;
    const long v = ptrace(PTRACE_PEEKDATA, c, (void*)&word, 0);
    if (errno != 0) return errno;
    if (v != 0x1234) return 250;
    if (ptrace(PTRACE_CONT, c, 0, 0)) return errno;
    waitpid(c, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 7 ? 0 : 250;
}
static int q_ptrace_attach(void* w) {
    (void)w;
    const pid_t c = fork();
    if (c < 0) return errno;
    if (c == 0) { for (;;) pause(); }
    int r = 0, st = 0;
    if (ptrace(PTRACE_ATTACH, c, 0, 0)) r = errno;
    else waitpid(c, &st, 0), ptrace(PTRACE_DETACH, c, 0, 0);
    kill(c, SIGKILL), waitpid(c, NULL, 0);
    return r;
}
static int q_vm_readv(void* w) {
    (void)w;
    static long word = 7;
    const pid_t c = fork();
    if (c < 0) return errno;
    if (c == 0) { for (;;) pause(); }
    long got = 0;
    struct iovec here = { &got, sizeof got }, there = { &word, sizeof word };
    const int r = process_vm_readv(c, &here, 1, &there, 1, 0) == sizeof got ? 0 : errno;
    kill(c, SIGKILL), waitpid(c, NULL, 0);
    return r;
}
static int q_wait(void* w) {
    (void)w;
    const pid_t c = fork();
    if (c < 0) return errno;
    if (c == 0) _exit(9);
    siginfo_t i = { 0 };
    if (waitid(P_PID, c, &i, WEXITED)) return errno;
    return i.si_status == 9 ? 0 : 250;
}
static int q_group(void* w) {
    (void)w;
    const pid_t c = fork();
    if (c < 0) return errno;
    if (c == 0) { for (;;) pause(); }
    if (setpgid(c, c)) return errno;
    if (getpgid(c) != c) return 250;
    if (killpg(c, SIGTERM)) return errno;
    int st = 0;
    waitpid(-c, &st, 0);
    return WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM ? 0 : 250;
}
static int q_setsid(void* w) { (void)w; return R(setsid()); }
static int q_signals(void* w) {
    (void)w;
    const pid_t c = fork();
    if (c < 0) return errno;
    if (c == 0) { for (;;) pause(); }
    int st = 0;
    if (kill(c, SIGSTOP)) return errno;
    waitpid(c, &st, WUNTRACED);
    if (!WIFSTOPPED(st)) return 250;
    if (kill(c, SIGCONT) || kill(c, SIGKILL)) return errno;
    waitpid(c, &st, 0);
    return WIFSIGNALED(st) ? 0 : 250;
}
static int q_nnp(void* w) { (void)w; return R(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)); }

/* A filter of the asker's own: getppid is answered by `answer'. */
static int filter(unsigned answer, unsigned flags) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, answer),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = { 4, code };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &p);
}
static int q_filter(void* w) {
    (void)w;
    if (filter(SECCOMP_RET_ERRNO | 77, 0) < 0) return errno;
    return syscall(__NR_getppid) == -1 && errno == 77 ? 0 : 250;
}
static int q_notify(void* w) {    /* with w: a descriptor is also put into the one that asked (ADDFD) */
    const int listener = filter(SECCOMP_RET_USER_NOTIF, SECCOMP_FILTER_FLAG_NEW_LISTENER);
    if (listener < 0) return errno;
    const pid_t c = fork();    /* the child is under the filter, the parent answers it */
    if (c < 0) return errno;
    if (c == 0) {
        const long v = syscall(__NR_getppid);
        if (w) _exit(v > 2 && fcntl((int)v, F_GETFD) >= 0 ? 0 : 1);
        _exit(v == 4321 ? 0 : 1);
    }
    struct seccomp_notif n = { 0 };
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &n)) return errno;
    struct seccomp_notif_resp r = { .id = n.id, .val = 4321 };
    if (w) {
        const int fd = iso_memfd("given", MFD_CLOEXEC);
        struct seccomp_notif_addfd add = { .id = n.id, .srcfd = (uint32_t)fd };
        const int there = ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD, &add);
        if (there < 0) return errno;
        r.val = there;
    }
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &r)) return errno;
    int st = 0;
    waitpid(c, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : 250;
}
static int q_memfd(void* w) { (void)w; const int fd = iso_memfd("m", MFD_CLOEXEC); if (fd < 0) return errno; return write(fd, "x", 1) == 1 ? 0 : errno; }

/* The same three with the child made dumpable first: an application that is not debuggable leaves its processes not dumpable. */
static int q_dumpable(void* w) {
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) return errno;
    return ((asked)w)(NULL);
}
/* A child that is dumpable looks into the process it came from, which is the service's own. */
static int q_into_parent(void* w) {
    (void)w;
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    static long word = 7;
    long got = 0;
    struct iovec here = { &got, sizeof got }, there = { &word, sizeof word };
    return process_vm_readv(getppid(), &here, 1, &there, 1, 0) == sizeof got ? 0 : errno;
}
static int q_signal(void* w) { return R(kill((pid_t)(intptr_t)w, 0)); }
static int q_binder(void* w) { (void)w; return R(open("/dev/binder", O_RDWR | O_CLOEXEC)); }

/* ---- executable mappings ---- */
static int called(void* at) { __builtin___clear_cache((char*)at, (char*)at + sizeof kStub); return ((int (*)(void))at)() == 42 ? 0 : 250; }
static int q_anon_rwx(void* w) {
    (void)w;
    void* const p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return errno;
    memcpy(p, kStub, sizeof kStub);
    return called(p);
}
static int q_anon_rx(void* w) {
    (void)w;
    void* const p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return errno;
    memcpy(p, kStub, sizeof kStub);
    return mprotect(p, 4096, PROT_READ | PROT_EXEC) ? errno : called(p);
}
struct mapped { int fd; long off; int how; };    /* how: 0 rx private, 1 rx shared, 2 private written then rx, 3 shared rw then another rx view */
static int q_map(void* w) {
    const struct mapped* m = w;
    if (m->fd < 0) return EBADF;
    const long base = m->off & ~4095L, in = m->off - base;
    if (m->how == 2) {
        char* const p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, m->fd, base);
        if (p == MAP_FAILED) return errno;
        memcpy(p + in, kStub, sizeof kStub);
        return mprotect(p, 8192, PROT_READ | PROT_EXEC) ? errno : called(p + in);
    }
    char* const p = mmap(NULL, 8192, PROT_READ | PROT_EXEC, m->how == 1 ? MAP_SHARED : MAP_PRIVATE, m->fd, base);
    return p == MAP_FAILED ? errno : called(p + in);
}

/* ---- execve ---- */
struct run { int fd; const char* path; };
static int q_execveat(void* w) {
    const struct run* r = w;
    if (r->fd < 0) return EBADF;
    char* const argv[] = { "hello", NULL };
    char* const envp[] = { NULL };
    syscall(__NR_execveat, r->fd, "", argv, envp, AT_EMPTY_PATH);
    return errno;
}
static int q_execve(void* w) {
    const struct run* r = w;
    char* const argv[] = { "sh", "-c", "exit 42", NULL };
    char* const envp[] = { NULL };
    execve(r->path, argv, envp);
    return errno;
}
static int memfd_of(const char* path, const void* bytes, size_t n) {
    const int fd = iso_memfd("copy", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (bytes) { if (write(fd, bytes, n) != (ssize_t)n || ftruncate(fd, 4096)) return -1; return fd; }
    const int from = open(path, O_RDONLY | O_CLOEXEC);
    if (from < 0) return -1;
    static char b[65536];
    ssize_t k;
    while ((k = read(from, b, sizeof b)) > 0) if (write(fd, b, k) != k) return -1;
    close(from);
    return fd;
}

/* A descriptor asked of the application by a name; -1 where the system would not let it through, said. */
static int given(const char* name, long* off) {
    static __thread struct rep a;
    struct req q = { .op = OP_GIVE };
    snprintf(q.path, sizeof q.path, "%s", name);
    say("ISO mark 2 receive-%s", name);
    int fd = -1, dropped = 0;
    const int r = relay_call(g_sock, &q, &a, &fd, &dropped);
    if (off) *off = a.off;
    if (r != 0) say("ISO 2 receive-%s no the-application-says errno=%d(%s)", name, -r, strerror(-r));
    else if (fd < 0) say("ISO 2 receive-%s no dropped-by-the-system msg_ctrunc=%d", name, dropped);
    else say("ISO 2 receive-%s yes", name);
    return fd;
}

static void say_result(const char* name, long r) {
    if (r >= 0) say("ISO 2 %s yes", name);
    else say("ISO 2 %s no errno=%d(%s)", name, errno, strerror(errno));
}
#define TRY(name, e) do { say("ISO mark 2 %s", name); say_result(name, (long)(e)); } while (0)

static void processes(void) {
    say("ISO mark 1 processes");
    ask_child("1", "fork", q_fork, NULL);
    ask_child("1", "vfork", q_vfork, NULL);
    ask_child("1", "clone", q_clone, NULL);
    ask_child("1", "clone3", q_clone3, NULL);
    ask_child("1", "child-identity", q_childwho, NULL);
    ask_child("1", "threads", q_threads, NULL);
    {    /* how many processes at once */
        static pid_t p[600];
        int n = 0, e = 0;
        for (; n < 600; ++n) {
            p[n] = fork();
            if (p[n] < 0) { e = errno; break; }
            if (p[n] == 0) { for (;;) pause(); }
        }
        say("ISO 1 processes-at-once %d of 600%s errno=%d pss_parent_kib=%ld", n, e ? " refused" : "", e, pss_kib("Pss:"));
        for (int i = 0; i < n; ++i) kill(p[i], SIGKILL);
        for (int i = 0; i < n; ++i) waitpid(p[i], NULL, 0);
    }
    ask_child("1", "pipe", q_pipe, NULL);
    ask_child("1", "socketpair-stream", q_socketpair, (void*)(intptr_t)SOCK_STREAM);
    ask_child("1", "socketpair-seqpacket", q_socketpair, (void*)(intptr_t)SOCK_SEQPACKET);
    ask_child("1", "socketpair-dgram", q_socketpair, (void*)(intptr_t)SOCK_DGRAM);
    static const struct { const char* name; int a[3]; } s[] = {
        { "socket-inet-stream", { AF_INET, SOCK_STREAM, 0 } }, { "socket-inet-dgram", { AF_INET, SOCK_DGRAM, 0 } }, { "socket-inet6-stream", { AF_INET6, SOCK_STREAM, 0 } },
        { "socket-unix-stream", { AF_UNIX, SOCK_STREAM, 0 } }, { "socket-netlink-route", { AF_NETLINK, SOCK_RAW, 0 } }, { "socket-icmp", { AF_INET, SOCK_DGRAM, IPPROTO_ICMP } },
        { "socket-vsock", { 40, SOCK_STREAM, 0 } },
    };
    for (unsigned i = 0; i < sizeof s / sizeof s[0]; ++i) ask_child("1", s[i].name, q_socket, (void*)s[i].a);
    ask_child("1", "unix-abstract-listen-connect", q_abstract, NULL);
    ask_child("1", "ptrace-traceme-own-child", q_ptrace_traceme, NULL);
    ask_child("1", "ptrace-attach-own-child", q_ptrace_attach, NULL);
    ask_child("1", "process_vm_readv-own-child", q_vm_readv, NULL);
    ask_child("1", "dumpable-ptrace-traceme-own-child", q_dumpable, (void*)q_ptrace_traceme);
    ask_child("1", "dumpable-ptrace-attach-own-child", q_dumpable, (void*)q_ptrace_attach);
    ask_child("1", "dumpable-process_vm_readv-own-child", q_dumpable, (void*)q_vm_readv);
    ask_child("1", "child-reads-the-service-process-memory", q_into_parent, NULL);
    ask_child("1", "open-dev-binder", q_binder, NULL);
    {
        char l[512];
        line_of("/proc/self/cgroup", "0::", l, sizeof l);
        say("ISO 4 isolated-cgroup %s", l);
    }
    ask_child("1", "waitid", q_wait, NULL);
    ask_child("1", "process-group-killpg", q_group, NULL);
    ask_child("1", "setsid", q_setsid, NULL);
    ask_child("1", "signals-to-child", q_signals, NULL);
    ask_child("1", "no-new-privs", q_nnp, NULL);
    ask_child("1", "own-seccomp-filter", q_filter, NULL);
    ask_child("1", "seccomp-user-notify", q_notify, NULL);
    ask_child("1", "seccomp-notify-addfd", q_notify, (void*)1);
    ask_child("1", "memfd_create", q_memfd, NULL);
}

static int q_pty_open(void* w) {
    (void)w;
    const int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (m < 0) { say("ISO 1 pty-open-ptmx no errno=%d(%s)", errno, strerror(errno)); return errno; }
    say("ISO 1 pty-open-ptmx yes");
    int unlock = 0, n = -1;
    if (ioctl(m, TIOCSPTLCK, &unlock) || ioctl(m, TIOCGPTN, &n)) { say("ISO 1 pty-unlock no errno=%d(%s)", errno, strerror(errno)); return errno; }
    char name[64];
    snprintf(name, sizeof name, "/dev/pts/%d", n);
    const int s = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    say("ISO 1 pty-open-slave-by-name %s errno=%d(%s)", s < 0 ? "no" : "yes", s < 0 ? errno : 0, s < 0 ? strerror(errno) : "");
#ifndef TIOCGPTPEER
#define TIOCGPTPEER _IO('T', 0x41)
#endif
    const int peer = ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC);
    say("ISO 1 pty-slave-by-TIOCGPTPEER %s errno=%d(%s)", peer < 0 ? "no" : "yes", peer < 0 ? errno : 0, peer < 0 ? strerror(errno) : "");
    return s >= 0 || peer >= 0 ? 0 : EACCES;
}
struct pty { int master, slave; };
static int q_pty_handed(void* w) {
    const struct pty* p = w;
    if (p->master < 0 || p->slave < 0) return EBADF;
    struct termios t;
    char b[16] = { 0 };
    if (tcgetattr(p->slave, &t)) { say("ISO 1 pty-handed-tcgets no errno=%d(%s)", errno, strerror(errno)); return errno; }
    cfmakeraw(&t);
    if (tcsetattr(p->slave, TCSANOW, &t)) { say("ISO 1 pty-handed-tcsets no errno=%d(%s)", errno, strerror(errno)); return errno; }
    if (write(p->slave, "hi", 2) != 2 || read(p->master, b, sizeof b) != 2) { say("ISO 1 pty-handed-slave-to-master no errno=%d(%s)", errno, strerror(errno)); return errno; }
    if (write(p->master, "yo", 2) != 2 || read(p->slave, b, sizeof b) != 2) { say("ISO 1 pty-handed-master-to-slave no errno=%d(%s)", errno, strerror(errno)); return errno; }
    struct winsize z = { 24, 80, 0, 0 };
    say("ISO 1 pty-handed-winsize %s errno=%d", ioctl(p->master, TIOCSWINSZ, &z) ? "no" : "yes", errno);
    if (setsid() < 0) return errno;
    if (ioctl(p->slave, TIOCSCTTY, 0)) { say("ISO 1 pty-handed-controlling-terminal no errno=%d(%s)", errno, strerror(errno)); return errno; }
    say("ISO 1 pty-handed-controlling-terminal yes");
    say("ISO 1 pty-handed-foreground-group %s errno=%d", tcsetpgrp(p->slave, getpgrp()) ? "no" : "yes", errno);
    const int again = open("/dev/tty", O_RDWR | O_CLOEXEC);
    say("ISO 1 pty-handed-open-dev-tty %s errno=%d(%s)", again < 0 ? "no" : "yes", again < 0 ? errno : 0, again < 0 ? strerror(errno) : "");
    return 0;
}

static void executables(void) {
    say("ISO mark 1 executables");
    char path[600];
    ask_child("1", "exec-map-anonymous-rwx", q_anon_rwx, NULL);
    ask_child("1", "exec-map-anonymous-rw-then-rx", q_anon_rx, NULL);
    struct mapped m = { memfd_of(NULL, kStub, sizeof kStub), 0, 0 };
    ask_child("1", "exec-map-memfd-private", q_map, &m);
    m.how = 1;
    ask_child("1", "exec-map-memfd-shared", q_map, &m);
    m.how = 2;
    ask_child("1", "exec-map-memfd-private-written-then-rx", q_map, &m);
    m = (struct mapped){ given("data-stub-ro", NULL), 0, 0 };
    ask_child("1", "exec-map-handed-data-dir-fd", q_map, &m);
    m = (struct mapped){ given("data-stub", NULL), 0, 2 };
    ask_child("1", "exec-map-handed-data-dir-fd-private-written-then-rx", q_map, &m);
    m = (struct mapped){ given("lib-stub", NULL), 0, 0 };
    ask_child("1", "exec-map-handed-native-lib-fd", q_map, &m);
    snprintf(path, sizeof path, "%s/libstub.so", g_native);
    m = (struct mapped){ open(path, O_RDONLY | O_CLOEXEC), 0, 0 };
    say("ISO 1 open-native-lib-by-path %s errno=%d", m.fd < 0 ? "no" : "yes", m.fd < 0 ? errno : 0);
    ask_child("1", "exec-map-native-lib-opened-by-path", q_map, &m);
    long off = 0;
    m = (struct mapped){ given("apk-asset", &off), 0, 0 };
    m.off = off;
    ask_child("1", "exec-map-handed-asset-fd", q_map, &m);

    struct run r = { given("data-hello", NULL), NULL };
    ask_child("1", "execveat-handed-data-dir-fd", q_execveat, &r);
    r.fd = given("lib-hello", NULL);
    ask_child("1", "execveat-handed-native-lib-fd", q_execveat, &r);
    snprintf(path, sizeof path, "%s/libhello.so", g_native);
    r.fd = memfd_of(path, NULL, 0);
    say("ISO 1 memfd-copy-of-program %s", r.fd < 0 ? "no" : "yes");
    ask_child("1", "execveat-memfd", q_execveat, &r);
    r.path = path;
    ask_child("1", "execve-native-lib-dir-by-path", q_execve, &r);
    r.path = "/system/bin/sh";
    ask_child("1", "execve-system-bin-sh", q_execve, &r);
}

static void files(void) {
    say("ISO mark 2 files");
    char b[64] = { 0 };
    struct stat st;
    const int dir = given("dir", NULL), dirp = given("dir-path", NULL);
    if (dir >= 0) {
        TRY("handed-dir-fstat", fstat(dir, &st));
        TRY("handed-dir-openat-file-beneath", openat(dir, "given.txt", O_RDONLY | O_CLOEXEC));
        TRY("handed-dir-openat-opath-beneath", openat(dir, "given.txt", O_PATH | O_CLOEXEC));
        TRY("handed-dir-fstatat-beneath", fstatat(dir, "given.txt", &st, 0));
        TRY("handed-dir-openat-self", openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        static char buf[8192];
        TRY("handed-dir-getdents", syscall(__NR_getdents64, dir, buf, sizeof buf));
        TRY("handed-dir-mkdirat", mkdirat(dir, "by-isolated", 0700));
        TRY("handed-dir-fchdir", fchdir(dir));
    }
    if (dirp >= 0) {
        TRY("handed-opath-dir-fstat", fstat(dirp, &st));
        TRY("handed-opath-dir-fstatat-beneath", fstatat(dirp, "given.txt", &st, 0));
        TRY("handed-opath-dir-openat-beneath", openat(dirp, "given.txt", O_RDONLY | O_CLOEXEC));
    }
    const int dp = given("data-path", NULL);
    if (dp >= 0) TRY("handed-opath-file-fstat", fstat(dp, &st));
    const int fd = given("data-rw", NULL);
    if (fd >= 0) {
        TRY("handed-file-fstat", fstat(fd, &st));
        TRY("handed-file-read", read(fd, b, 5));
        TRY("handed-file-pwrite", pwrite(fd, "written", 7, 0));
        TRY("handed-file-ftruncate", ftruncate(fd, 4096));
        TRY("handed-file-fsync", fsync(fd));
        TRY("handed-file-fdatasync", fdatasync(fd));
        say("ISO mark 2 handed-file-mmap");
        char* const p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        say_result("handed-file-mmap-shared-rw", p == MAP_FAILED ? -1 : 0);
        if (p != MAP_FAILED) { p[0] = 'M'; TRY("handed-file-msync", msync(p, 4096, MS_SYNC)); munmap(p, 4096); }
        void* const c = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        say_result("handed-file-mmap-private", c == MAP_FAILED ? -1 : 0);
        TRY("handed-file-fchmod", fchmod(fd, 0600));
        TRY("handed-file-futimens", futimens(fd, NULL));
        TRY("handed-file-flock", flock(fd, LOCK_EX | LOCK_NB));
        struct flock l = { .l_type = F_WRLCK };
        TRY("handed-file-fcntl-lock", fcntl(fd, F_SETLK, &l));
        int out[2];
        if (pipe2(out, O_CLOEXEC) == 0) { off_t at = 0; TRY("handed-file-sendfile-to-pipe", sendfile(out[1], fd, &at, 5)); close(out[0]), close(out[1]); }
        char link[64];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        TRY("handed-file-reopen-by-proc", open(link, O_RDONLY | O_CLOEXEC));
        static char to[512];
        TRY("handed-file-readlink-proc", readlink(link, to, sizeof to - 1));
        say("ISO 2 handed-file-path-is %s", to);
        char whole[600];
        snprintf(whole, sizeof whole, "%s", to);
        TRY("app-file-open-by-path", open(whole, O_RDONLY | O_CLOEXEC));
        TRY("app-file-stat-by-path", stat(whole, &st));
        char* const slash = strrchr(whole, '/');
        if (slash) { *slash = 0; TRY("app-dir-open-by-path", open(whole, O_RDONLY | O_DIRECTORY | O_CLOEXEC)); TRY("app-dir-chdir", chdir(whole)); }
    }
    const int ro = given("data-ro", NULL);
    if (ro >= 0) TRY("handed-readonly-file-write-refused-as-it-should", write(ro, "x", 1));
    const int in = given("inet", NULL);
    if (in >= 0) { TRY("handed-connected-inet-socket-write", write(in, "x", 1)); TRY("handed-connected-inet-socket-sendto-elsewhere", connect(in, (const struct sockaddr*)&(struct sockaddr){ .sa_family = AF_UNSPEC }, sizeof(struct sockaddr))); }
    if (in >= 0) {    /* taken apart, is the handed socket good for another address? refused by nobody: ECONNREFUSED */
        struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(0x7f000001) };
        TRY("handed-inet-socket-connect-anew", connect(in, (struct sockaddr*)&to, sizeof to));
    }
    {
        static __thread struct rep a;
        int none = -1;
        if (relay_ask(g_sock, OP_GIVE, "abstract", 0, 0, &a, &none) == 0) {    /* a socket the application listens at, by name */
            struct sockaddr_un u = { .sun_family = AF_UNIX };
            memcpy(u.sun_path + 1, a.data, a.len);
            const int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            TRY("connect-to-the-applications-abstract-socket", connect(s, (struct sockaddr*)&u, sizeof(sa_family_t) + 1 + a.len));
        }
        if (relay_ask(g_sock, OP_GIVE, "pid", 0, 0, &a, &none) == 0) ask_child("2", "signal-the-application-process", q_signal, (void*)(intptr_t)a.off);
    }
    TRY("open-system-file", open("/system/etc/hosts", O_RDONLY | O_CLOEXEC));
    TRY("open-proc-self-maps", open("/proc/self/maps", O_RDONLY | O_CLOEXEC));
    TRY("open-dev-null", open("/dev/null", O_RDWR | O_CLOEXEC));
    TRY("open-dev-urandom", open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    TRY("open-data-local-tmp", open("/data/local/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    TRY("open-sdcard", open("/sdcard", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    TRY("open-system-dir", open("/system/bin", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
}

/* ---- question 2: what the relay costs ---- */
#define N 1000
static char big[1 << 20];
static int relay_open(const char* name, int flags) {
    static __thread struct rep a;
    int fd = -1;
    const int r = relay_ask(g_sock, OP_OPEN, name, flags, 0600, &a, &fd);
    if (r != 0) say("ISO 2 relay-open-failed %s errno=%d", name, -r);
    return fd;
}
static void bench(void) {
    static double t[N];
    static struct rep a;
    int got;
#define TIMES(name, body) do { say("ISO mark 2 bench-" name); for (int i = 0; i < N; ++i) { const double s = now_ms(); body; t[i] = now_ms() - s; } say_times("2", "relay-" name, t, N); } while (0)
    TIMES("open-close", const int fd = relay_open("bench4k", O_RDONLY); close(fd));
    TIMES("stat", if (relay_ask(g_sock, OP_STAT, "bench4k", 0, 0, &a, &got) != 0) say("ISO 2 relay-stat-failed"));
    TIMES("readdir100", if (relay_ask(g_sock, OP_READDIR, "dir100", 0, 0, &a, &got) != 0 || a.result != 102) say("ISO 2 relay-readdir gave %ld", (long)a.result));
    TIMES("open-read4k-close", const int fd = relay_open("bench4k", O_RDONLY); if (read(fd, big, 4096) != 4096) say("ISO 2 relay-short read errno=%d", errno); close(fd));
    TIMES("open-write4k-close", const int fd = relay_open("bench4k", O_WRONLY); if (write(fd, big, 4096) != 4096) say("ISO 2 relay-short write errno=%d", errno); close(fd));
    TIMES("open-read1m-close", const int fd = relay_open("bench1m", O_RDONLY); for (size_t at = 0; at < sizeof big;) { const ssize_t k = read(fd, big + at, sizeof big - at); if (k <= 0) break; at += k; } close(fd));
    TIMES("open-write1m-close", const int fd = relay_open("bench1m", O_WRONLY); for (size_t at = 0; at < sizeof big;) { const ssize_t k = write(fd, big + at, sizeof big - at); if (k <= 0) break; at += k; } close(fd));
    const int a4 = relay_open("bench4k", O_RDWR), a1 = relay_open("bench1m", O_RDWR);
    TIMES("fd-pread4k", if (pread(a4, big, 4096, 0) != 4096) say("ISO 2 relay-short pread"));
    TIMES("fd-pwrite4k", if (pwrite(a4, big, 4096, 0) != 4096) say("ISO 2 relay-short pwrite"));
    TIMES("fd-pread1m", if (pread(a1, big, sizeof big, 0) != (ssize_t)sizeof big) say("ISO 2 relay-short pread"));
    TIMES("fd-pwrite1m", if (pwrite(a1, big, sizeof big, 0) != (ssize_t)sizeof big) say("ISO 2 relay-short pwrite"));
    close(a4), close(a1);
}

static int q_openat2(void* w) {
    (void)w;
    struct { uint64_t flags, mode, resolve; } how = { O_RDONLY, 0, 0 };
    return R(syscall(__NR_openat2, AT_FDCWD, "/system/etc/hosts", &how, sizeof how));
}

void run_probes(int sock, const char* native) {
    g_sock = sock;
    snprintf(g_native, sizeof g_native, "%s", native);
    signal(SIGPIPE, SIG_IGN);
    struct utsname u;
    uname(&u);
    say("ISO 1 kernel %s %s", u.release, u.machine);
    who("1", "isolated");
    say("ISO 4 idle-memory-before-probes pss_kib=%ld private_dirty_kib=%ld rss_kib=%ld", pss_kib("Pss:"), pss_kib("Private_Dirty:"), pss_kib("Rss:"));
    processes();
    ask_child("1", "pty-opened-inside", q_pty_open, NULL);
    struct pty p = { given("pty", NULL), given("pty-slave", NULL) };
    ask_child("1", "pty-handed-in", q_pty_handed, &p);
    executables();
    files();
    ask_child("2", "openat2-under-the-app-seccomp-filter", q_openat2, NULL);
    bench();
}
