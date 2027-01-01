/* A shell inside: its files are the application's by the relay. The shell and all it starts are under a filter of which this process is
 * the listener (SECCOMP_RET_USER_NOTIF): a call with a name beneath /work is asked of the application and the descriptor put into the one
 * that asked (ADDFD); every other call goes on to the kernel. A directory of the application's is a memfd whose listing is answered here.
 * A prototype: what a shell needs for a few commands, and no more. */
#include "iso.h"
#include <dirent.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/syscall.h>

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE 1
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND 2
#endif
#define ROOT "/work"
#define VDIRS 64

static const int kTrapped[] = { __NR_open, __NR_openat, 437, __NR_stat, __NR_lstat, __NR_newfstatat, __NR_fstat, 332, __NR_access, __NR_faccessat, 439,
    __NR_mkdir, __NR_mkdirat, __NR_unlink, __NR_unlinkat, __NR_rmdir, __NR_rename, __NR_renameat, 316, __NR_readlink, __NR_readlinkat, __NR_getdents64, __NR_chdir };
#define TRAPPED (sizeof kTrapped / sizeof kTrapped[0])

struct vdir { int used; char rel[600]; struct stat st; char* list; size_t bytes, at; };
static struct vdir g_dirs[VDIRS];
static int g_next, g_sock, g_listener;
static char g_real[600];    /* the application's own name of what is ROOT here */
static long g_seen, g_relayed, g_opens;

static int listener_in_child(void) {
    struct sock_filter code[4 + 2 * TRAPPED + 1];
    unsigned n = 0;
    code[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    code[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    code[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    code[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (unsigned i = 0; i < TRAPPED; ++i) {
        code[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kTrapped[i], 0, 1);
        code[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    }
    code[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { (unsigned short)n, code };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

static int read_text(pid_t p, uint64_t at, char* into, size_t room) {
    size_t n = 0;
    while (n < room) {
        size_t k = 4096 - ((at + n) & 4095);
        if (k > room - n) k = room - n;
        struct iovec here = { into + n, k }, there = { (void*)(uintptr_t)(at + n), k };
        const ssize_t got = process_vm_readv(p, &here, 1, &there, 1, 0);
        if (got <= 0) return -1;
        if (memchr(into + n, 0, got)) return 0;
        n += got;
    }
    return -1;
}
static int write_mem(pid_t p, uint64_t at, const void* from, size_t n) {
    struct iovec here = { (void*)from, n }, there = { (void*)(uintptr_t)at, n };
    return process_vm_writev(p, &here, 1, &there, 1, 0) == (ssize_t)n ? 0 : -EFAULT;
}
static int link_of(pid_t p, const char* what, int fd, char* into, size_t room) {
    char l[64];
    if (fd >= 0) snprintf(l, sizeof l, "/proc/%d/fd/%d", p, fd);
    else snprintf(l, sizeof l, "/proc/%d/%s", p, what);
    const ssize_t n = readlink(l, into, room - 1);
    into[n < 0 ? 0 : n] = 0;
    return n < 0 ? -errno : 0;
}
static struct vdir* vdir_of(pid_t p, int fd) {
    char l[600];
    if (fd < 0 || link_of(p, NULL, fd, l, sizeof l) != 0 || strncmp(l, "/memfd:vdir:", 12) != 0) return NULL;
    const int i = atoi(l + 12);
    return i >= 0 && i < VDIRS && g_dirs[i].used ? &g_dirs[i] : NULL;
}
static void clean(char* path) {    /* `.', `..' and doubled slashes, as text */
    char* out = path;
    for (const char* s = path; *s;) {
        while (*s == '/') ++s;
        const char* e = s;
        while (*e && *e != '/') ++e;
        const size_t n = e - s;
        if (n == 2 && s[0] == '.' && s[1] == '.') { while (out > path && *--out != '/') { } }
        else if (n > 0 && !(n == 1 && s[0] == '.')) { *out++ = '/'; memmove(out, s, n); out += n; }
        s = e;
    }
    if (out == path) *out++ = '/';
    *out = 0;
}
/* The name of a call as one whole name, and where it is beneath ROOT, what it is relative to that: 1; else 0. */
static int named(pid_t p, int dirfd, uint64_t at, char* whole, size_t room, const char** rel) {
    char name[1024], base[600] = "";
    if (read_text(p, at, name, sizeof name) != 0) return 0;
    if (name[0] != '/') {
        struct vdir* const v = dirfd == AT_FDCWD ? NULL : vdir_of(p, dirfd);
        if (v) snprintf(base, sizeof base, "%s%s%s", ROOT, v->rel[0] ? "/" : "", v->rel);
        else if (link_of(p, "cwd", dirfd == AT_FDCWD ? -1 : dirfd, base, sizeof base) != 0) return 0;
    }
    snprintf(whole, room, "%s%s%s", base, base[0] ? "/" : "", name);
    clean(whole);
    const size_t n = strlen(ROOT);
    if (strncmp(whole, ROOT, n) != 0 || (whole[n] != 0 && whole[n] != '/')) return 0;
    *rel = whole + n + (whole[n] == '/');
    return 1;
}

static void answer(uint64_t id, long val, int error, int go_on) {
    struct seccomp_notif_resp r = { .id = id, .val = val, .error = error, .flags = go_on ? SECCOMP_USER_NOTIF_FLAG_CONTINUE : 0 };
    ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &r);
}
static void put_fd(uint64_t id, int fd, int cloexec) {
    struct seccomp_notif_addfd add = { .id = id, .srcfd = (uint32_t)fd, .flags = SECCOMP_ADDFD_FLAG_SEND, .newfd_flags = cloexec ? O_CLOEXEC : 0 };
    if (ioctl(g_listener, SECCOMP_IOCTL_NOTIF_ADDFD, &add) < 0) {
        const int why = errno;
        say("ISO 3 addfd-failed errno=%d(%s)", why, strerror(why));
        answer(id, 0, -why, 0);
    }
}
static void listing(struct vdir* v) {
    static struct rep a;
    int got, from = 0;
    char* out = NULL;
    size_t n = 0;
    for (;;) {
        if (relay_ask(g_sock, OP_READDIR, v->rel, from, 0, &a, &got) != 0) break;
        const char* s = a.data;
        for (long i = 0; i < a.result; ++i) {
            const unsigned char type = *s;
            uint64_t ino;
            memcpy(&ino, s + 1, 8);
            const char* const name = s + 9;
            const size_t len = strlen(name) + 1, whole = (19 + len + 7) & ~(size_t)7;
            out = realloc(out, n + whole);
            memset(out + n, 0, whole);
            const int64_t off = n + whole;
            const uint16_t reclen = whole;
            memcpy(out + n, &ino, 8), memcpy(out + n + 8, &off, 8), memcpy(out + n + 16, &reclen, 2), out[n + 18] = type, memcpy(out + n + 19, name, len);
            n += whole;
            s += 9 + len;
        }
        if (a.off == 0) break;
        from = a.off;
    }
    v->list = out, v->bytes = n, v->at = 0;
}

static void handle(const struct seccomp_notif* c) {
    static struct rep a;
    const pid_t p = c->pid;
    const __typeof__(c->data.args[0])* const x = c->data.args;
    const int nr = c->data.nr;
    char whole[1700];
    const char* rel = "";
    int got = -1;
    ++g_seen;
    int dirfd = AT_FDCWD, at = 0;    /* which arguments name it */
    if (nr == __NR_openat || nr == __NR_newfstatat || nr == 332 || nr == __NR_faccessat || nr == 439 || nr == __NR_mkdirat || nr == __NR_unlinkat || nr == __NR_renameat || nr == 316 || nr == __NR_readlinkat || nr == 437)
        dirfd = (int)x[0], at = 1;
    if (nr == __NR_fstat || nr == __NR_getdents64) {
        struct vdir* const v = vdir_of(p, (int)x[0]);
        if (!v) { answer(c->id, 0, 0, 1); return; }
        if (nr == __NR_fstat) { const int r = write_mem(p, x[1], &v->st, sizeof v->st); answer(c->id, 0, r, 0); return; }
        if (!v->list) listing(v);
        size_t n = 0;
        while (v->at + n < v->bytes) {
            uint16_t k;
            memcpy(&k, v->list + v->at + n + 16, 2);
            if (n + k > x[2]) break;
            n += k;
        }
        const int r = n ? write_mem(p, x[1], v->list + v->at, n) : 0;
        v->at += n;
        answer(c->id, r ? 0 : (long)n, r, 0);
        return;
    }
    if ((nr == __NR_newfstatat) && (x[3] & AT_EMPTY_PATH)) {
        struct vdir* const v = vdir_of(p, dirfd);
        char first = 1;
        struct iovec here = { &first, 1 }, there = { (void*)(uintptr_t)x[1], 1 };
        if (v && (x[1] == 0 || (process_vm_readv(p, &here, 1, &there, 1, 0) == 1 && first == 0))) { const int r = write_mem(p, x[2], &v->st, sizeof v->st); answer(c->id, 0, r, 0); return; }
    }
    /* A question of where a descriptor is must not tell the application's own name. */
    if (nr == __NR_readlink || nr == __NR_readlinkat) {
        char name[1024], link[600];
        int fd = -1, who = 0;
        if (read_text(p, x[at], name, sizeof name) == 0 && (sscanf(name, "/proc/self/fd/%d", &fd) == 1 || sscanf(name, "/proc/%d/fd/%d", &who, &fd) == 2) && link_of(p, NULL, fd, link, sizeof link) == 0) {
            struct vdir* const v = vdir_of(p, fd);
            const size_t n = strlen(g_real);
            int ours = 0;
            if (v) snprintf(whole, sizeof whole, "%s%s%s", ROOT, v->rel[0] ? "/" : "", v->rel), ours = 1;
            else if (n && strncmp(link, g_real, n) == 0 && (link[n] == 0 || link[n] == '/')) snprintf(whole, sizeof whole, "%s%s", ROOT, link + n), ours = 1;
            if (ours) {
                size_t k = strlen(whole);
                if (k > x[at + 2]) k = x[at + 2];
                const int r = write_mem(p, x[at + 1], whole, k);
                answer(c->id, r ? 0 : (long)k, r, 0);
                return;
            }
        }
    }
    if (!named(p, dirfd, x[at], whole, sizeof whole, &rel)) { answer(c->id, 0, 0, 1); return; }
    ++g_relayed;
    int r = 0;
    if (nr == __NR_open || nr == __NR_openat) {
        const int flags = (int)x[at + 1], mode = (int)x[at + 2];
        ++g_opens;
        /* a descriptor of a name alone (O_PATH) is not one ADDFD puts anywhere (EBADF): it is opened to be read */
        r = relay_ask(g_sock, OP_OPEN, rel, flags & ~(O_CLOEXEC | O_PATH), mode, &a, &got);
        if (r != 0) { answer(c->id, 0, r, 0); return; }
        if (a.result == 1) {    /* a directory */
            if ((flags & O_ACCMODE) != O_RDONLY) { answer(c->id, 0, -EISDIR, 0); return; }
            const int i = g_next++ % VDIRS;
            struct vdir* const v = &g_dirs[i];
            free(v->list);
            memset(v, 0, sizeof *v);
            v->used = 1;
            snprintf(v->rel, sizeof v->rel, "%s", rel);
            memcpy(&v->st, a.data, sizeof v->st);
            char name[32];
            snprintf(name, sizeof name, "vdir:%d", i);
            const int m = iso_memfd(name, 1);
            put_fd(c->id, m, flags & O_CLOEXEC);
            close(m);
            return;
        }
        if (got < 0) { answer(c->id, 0, -EACCES, 0); return; }
        put_fd(c->id, got, flags & O_CLOEXEC);
        close(got);
        return;
    }
    if (nr == __NR_stat || nr == __NR_lstat || nr == __NR_newfstatat) {
        const int nofollow = nr == __NR_lstat || (nr == __NR_newfstatat && (x[3] & AT_SYMLINK_NOFOLLOW));
        r = relay_ask(g_sock, nofollow ? OP_LSTAT : OP_STAT, rel, 0, 0, &a, &got);
        if (r == 0) r = write_mem(p, x[nr == __NR_newfstatat ? 2 : 1], a.data, sizeof(struct stat));
    } else if (nr == __NR_access || nr == __NR_faccessat || nr == 439) {
        r = relay_ask(g_sock, OP_STAT, rel, 0, 0, &a, &got);
    } else if (nr == __NR_mkdir || nr == __NR_mkdirat) {
        r = relay_ask(g_sock, OP_MKDIR, rel, 0, (int)x[at + 1], &a, &got);
    } else if (nr == __NR_unlink || nr == __NR_unlinkat) {
        r = relay_ask(g_sock, nr == __NR_unlinkat && (x[2] & AT_REMOVEDIR) ? OP_RMDIR : OP_UNLINK, rel, 0, 0, &a, &got);
    } else if (nr == __NR_rmdir) {
        r = relay_ask(g_sock, OP_RMDIR, rel, 0, 0, &a, &got);
    } else if (nr == __NR_rename || nr == __NR_renameat || nr == 316) {
        char to[1700];
        const char* to_rel;
        const int two = nr != __NR_rename;
        if (!named(p, two ? (int)x[2] : AT_FDCWD, x[two ? 3 : 1], to, sizeof to, &to_rel)) r = -EXDEV;
        else {
            static struct req q;
            q.op = OP_RENAME;
            const int n = snprintf(q.path, sizeof q.path, "%s%c%s", rel, 0, to_rel);
            q.len = n + 1;
            r = relay_call(g_sock, &q, &a, &got, NULL);
            q.len = 0;
        }
    } else if (nr == __NR_readlink || nr == __NR_readlinkat) {
        r = relay_ask(g_sock, OP_READLINK, rel, 0, 0, &a, &got);
        if (r == 0) {
            size_t k = a.len < x[at + 2] ? a.len : x[at + 2];
            r = write_mem(p, x[at + 1], a.data, k);
            if (r == 0) { answer(c->id, (long)k, 0, 0); return; }
        }
    } else r = -ENOSYS;    /* statx, openat2, chdir: not served by this prototype */
    answer(c->id, 0, r, 0);
}

static void said_of(const char* tag, char* buf, size_t* n, int all) {
    size_t from = 0;
    for (size_t i = 0; i < *n; ++i)
        if (buf[i] == '\n') { say("ISO 3 %s out| %.*s", tag, (int)(i - from), buf + from); from = i + 1; }
    if (all && from < *n) { say("ISO 3 %s out| %.*s", tag, (int)(*n - from), buf + from); from = *n; }
    memmove(buf, buf + from, *n - from);
    *n -= from;
}

/* `argv' with its output said, under the relay's filter where `relayed'. Returns its status, or 128 + signal, or -1. */
int run_supervised(int sock, const char* tag, const char* path, char* const argv[], int relayed, int seconds) {
    static struct rep a;
    int out[2], hand[2], got = -1;
    say("ISO mark 3 %s", tag);
    g_sock = sock, g_seen = g_relayed = g_opens = 0;
    if (relayed && g_real[0] == 0 && relay_ask(sock, OP_GIVE, "data-ro", 0, 0, &a, &got) == 0 && got >= 0) {
        char l[64];
        snprintf(l, sizeof l, "/proc/self/fd/%d", got);
        const ssize_t n = readlink(l, g_real, sizeof g_real - 1);
        g_real[n < 0 ? 0 : n] = 0;
        char* const s = strrchr(g_real, '/');
        if (s) *s = 0;
        close(got);
    }
    if (pipe2(out, O_CLOEXEC) || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, hand)) return -1;
    const double started = now_ms();
    const pid_t child = fork();
    if (child < 0) { say("ISO 3 %s no-fork errno=%d", tag, errno); return -1; }
    if (child == 0) {
        setpgid(0, 0);
        struct { void* handler; unsigned long flags; void* restorer; unsigned long mask; } dfl = { 0 };
        const int of[] = { SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGSYS, SIGCHLD, SIGPIPE, SIGTERM };
        for (unsigned i = 0; i < sizeof of / sizeof of[0]; ++i) syscall(__NR_rt_sigaction, of[i], &dfl, NULL, 8);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        dup2(open("/dev/null", O_RDONLY), 0);
        dup2(out[1], 1), dup2(out[1], 2);
        prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);    /* the listener reads names from its memory */
        if (relayed) {
            const int l = listener_in_child();
            if (l < 0) { dprintf(2, "no listener: %s\n", strerror(errno)); _exit(125); }
            char c = 0;
            struct iovec io = { &c, 1 };
            union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } m = { 0 };
            struct msghdr msg = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = m.room, .msg_controllen = sizeof m.room };
            struct cmsghdr* h = CMSG_FIRSTHDR(&msg);
            h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(h), &l, sizeof l);
            if (sendmsg(hand[1], &msg, 0) != 1) _exit(124);
            close(l);
        }
        static char* const envp[] = { "PATH=/system/bin", "HOME=/", "TMPDIR=/data/local/tmp", NULL };
        execve(path, argv, envp);
        dprintf(2, "execve %s: errno=%d (%s)\n", path, errno, strerror(errno));
        _exit(126);
    }
    close(out[1]), close(hand[1]);
    g_listener = -1;
    if (relayed) {
        char c;
        struct iovec io = { &c, 1 };
        union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } m;
        struct msghdr msg = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = m.room, .msg_controllen = sizeof m.room };
        if (recvmsg(hand[0], &msg, MSG_CMSG_CLOEXEC) == 1 && CMSG_FIRSTHDR(&msg)) memcpy(&g_listener, CMSG_DATA(CMSG_FIRSTHDR(&msg)), sizeof(int));
    }
    close(hand[0]);
    static char buf[8192];
    size_t n = 0;
    int status = 0, over = 0, open_out = 1;
    struct pollfd w[2] = { { g_listener, POLLIN, 0 }, { out[0], POLLIN, 0 } };
    while (!over || open_out) {
        w[1].fd = open_out ? out[0] : -1;
        const int k = poll(w, 2, over ? 200 : 100);
        if (k > 0 && (w[0].revents & POLLIN)) {
            struct seccomp_notif c;
            memset(&c, 0, sizeof c);
            if (ioctl(g_listener, SECCOMP_IOCTL_NOTIF_RECV, &c) == 0) handle(&c);
        }
        if (k > 0 && (w[0].revents & (POLLHUP | POLLERR)) && !(w[0].revents & POLLIN)) w[0].fd = -1;
        if (k > 0 && (w[1].revents & (POLLIN | POLLHUP))) {
            const ssize_t got_n = read(out[0], buf + n, sizeof buf - n);
            if (got_n <= 0) open_out = 0;
            else n += got_n;
            said_of(tag, buf, &n, n == sizeof buf);
        }
        if (!over && waitpid(child, &status, WNOHANG) == child) over = 1;
        else if (over && k == 0) break;
        if (now_ms() - started > seconds * 1000.0) {
            say("ISO 3 %s did-not-end after %d s", tag, seconds);
            killpg(child, SIGKILL);
            if (!over) waitpid(child, &status, 0), over = 1;
            break;
        }
    }
    said_of(tag, buf, &n, 1);
    close(out[0]);
    if (g_listener >= 0) close(g_listener);
    const int s = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    say("ISO 3 %s status=%d ms=%.0f calls-trapped=%ld relayed=%ld opens-relayed=%ld", tag, s, now_ms() - started, g_seen, g_relayed, g_opens);
    return s;
}

/* Which calls of a program the application's filter refuses: it is traced, and each refusal is answered as a call that is not there. */
static void refused_calls(const char* tag, const char* path, char* const argv[]) {
    const pid_t child = fork();
    if (child == 0) {
        setpgid(0, 0);
        dup2(open("/dev/null", O_RDWR), 0), dup2(0, 1), dup2(0, 2);
        struct { void* handler; unsigned long flags; void* restorer; unsigned long mask; } dfl = { 0 };
        syscall(__NR_rt_sigaction, SIGSYS, &dfl, NULL, 8);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(120);
        static char* const envp[] = { "PATH=/system/bin", "HOME=/", NULL };
        execve(path, argv, envp);
        _exit(126);
    }
    int st = 0, times = 0, all = 0, last = 0;
    if (child < 0 || waitpid(child, &st, __WALL) < 0 || !WIFSTOPPED(st)) { say("ISO 3 %s not-traced status=%d errno=%d", tag, st, errno); return; }
    ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL);
    ptrace(PTRACE_CONT, child, 0, 0);
    const double started = now_ms();
    static char seen[1024];
    memset(seen, 0, sizeof seen);
    while (now_ms() - started < 20000) {
        const pid_t p = waitpid(-1, &st, __WALL | WNOHANG);
        if (p == 0) { usleep(2000); continue; }
        if (p < 0) break;
        if (WIFEXITED(st) || WIFSIGNALED(st)) { if (p == child) last = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st); continue; }
        int sig = WSTOPSIG(st);
        if (sig == SIGSYS) {
            siginfo_t i;
            struct user_regs_struct r;
            if (ptrace(PTRACE_GETSIGINFO, p, 0, &i) == 0 && ptrace(PTRACE_GETREGS, p, 0, &r) == 0) {
                ++all;
                if (i.si_syscall >= 0 && i.si_syscall < 1024 && !seen[i.si_syscall]) seen[i.si_syscall] = 1, ++times, say("ISO 3 %s refused-call number=%d", tag, i.si_syscall);
                r.rax = -ENOSYS;
                ptrace(PTRACE_SETREGS, p, 0, &r);
                sig = 0;
            }
        } else if (sig == SIGTRAP || sig == SIGSTOP) sig = 0;
        ptrace(PTRACE_CONT, p, 0, sig);
    }
    say("ISO 3 %s distinct-refused=%d refusals=%d status-when-answered-ENOSYS=%d", tag, times, all, last);
}

void run_shell(int sock, const char* native) {
    static char bb[600], starter[600], vb[600], memfd_name[64];
    snprintf(bb, sizeof bb, "%s/libbusybox.so", native);
    snprintf(starter, sizeof starter, "%s/libstarter.so", native);
    snprintf(vb, sizeof vb, "%s/libvbench.so", native);
    signal(SIGPIPE, SIG_IGN);
    static char plain[] = "echo inside; ls /system/etc | wc -l; /system/bin/true & wait $!; echo child=$?; cat /proc/self/attr/current; echo; id";
    static char work[] = "echo inside; ls /work; echo hello-from-inside > /work/new.txt; cat /work/new.txt; /system/bin/true; echo program=$?; (exit 7); echo subshell=$?; "
                         "sleep 1 & wait $!; echo waited=$?; ls /work/dir100 | wc -l; ls -l /work/given.txt; mkdir /work/made && echo x > /work/made/f && cat /work/made/f && rm /work/made/f && rmdir /work/made && echo removed; cat /work/new.txt | wc -c";
    {    /* without the relay and without the loader. busybox takes its applet from argv[0]: the file's name here is libbusybox.so */
        char* argv[] = { "sh", "-c", plain, NULL };
        run_supervised(sock, "busybox-alone", bb, argv, 0, 30);
    }
    {
        char* argv[] = { starter, "-0", "sh", "-C", "/", "/=/", "--", bb, "-c", plain, NULL };
        run_supervised(sock, "loader-alone-busybox", starter, argv, 0, 40);
    }
    {
        char* argv[] = { starter, "-C", "/", "/=/", "--", "/system/bin/sh", "-c", "echo inside; ls /system/etc | wc -l; /system/bin/true & wait $!; echo child=$?", NULL };
        run_supervised(sock, "loader-alone-system-sh", starter, argv, 0, 40);
    }
    {
        char* argv[] = { "sh", "-c", work, NULL };
        run_supervised(sock, "relay-busybox", bb, argv, 1, 40);
    }
    {
        char* argv[] = { starter, "-0", "sh", "-C", "/", "/=/", "--", bb, "-c", work, NULL };
        run_supervised(sock, "loader-and-relay-busybox", starter, argv, 1, 60);
    }
    {    /* the shell's file in memory alone */
        const int from = open(bb, O_RDONLY | O_CLOEXEC), m = iso_memfd("busybox", 0);
        static char b[65536];
        ssize_t k;
        while (from >= 0 && m >= 0 && (k = read(from, b, sizeof b)) > 0) if (write(m, b, k) != k) break;
        if (from >= 0) close(from);
        snprintf(memfd_name, sizeof memfd_name, "/proc/self/fd/%d", m);
        char* argv[] = { starter, "-0", "sh", "-C", "/", "/=/", "--", memfd_name, "-c", "echo from-memory; ls /system/etc | wc -l", NULL };
        run_supervised(sock, "loader-busybox-from-memfd", starter, argv, 0, 40);
        if (m >= 0) close(m);
    }
    {
        char* argv[] = { "sh", "-c", plain, NULL };
        refused_calls("busybox-under-the-app-filter", bb, argv);
    }
    {    /* a program that lies in the application's data, as a compiler's output would: the application put busybox and hello into its work directory */
        static char anon[600], from_data[] = "echo from-the-data-dir; ls /work/dir100 | wc -l; /work/hello; echo hello=$?";
        snprintf(anon, sizeof anon, "%s/libstarteranon.so", native);
        char* argv[] = { starter, "-0", "sh", "-C", "/", "/=/", "--", "/work/busybox", "-c", from_data, NULL };
        run_supervised(sock, "loader-program-in-the-data-dir", starter, argv, 1, 60);
        run_supervised(sock, "loader-that-copies-program-in-the-data-dir", anon, argv, 1, 60);
        char* hello[] = { anon, "-C", "/", "/=/", "--", "/work/hello", NULL };
        run_supervised(sock, "loader-that-copies-hello-in-the-data-dir", anon, hello, 1, 60);
        char* same[] = { anon, "-0", "sh", "-C", "/", "/=/", "--", bb, "-c", work, NULL };
        run_supervised(sock, "loader-that-copies-and-relay-busybox", anon, same, 1, 60);
    }
    /* what a call costs: by itself, under the filter where the name is not ours, and asked of the application */
    { char* argv[] = { vb, "/system/etc", "ro", "inside-no-filter", NULL }; run_supervised(sock, "bench-alone", vb, argv, 0, 60); }
    { char* argv[] = { vb, "/system/etc", "ro", "filter-goes-on", NULL }; run_supervised(sock, "bench-filtered", vb, argv, 1, 60); }
    { char* argv[] = { vb, "/work", "rw", "by-relay", NULL }; run_supervised(sock, "bench-relayed", vb, argv, 1, 90); }
    { char* argv[] = { starter, "-C", "/", "/=/", "--", vb, "/system/etc", "ro", "loader", NULL }; run_supervised(sock, "bench-loader", starter, argv, 0, 60); }
    { char* argv[] = { starter, "-C", "/", "/=/", "--", vb, "/work", "rw", "loader-and-relay", NULL }; run_supervised(sock, "bench-loader-relayed", starter, argv, 1, 90); }
}
