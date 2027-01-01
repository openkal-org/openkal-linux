/* The relay: the application opens what the isolated process names beneath one directory, and hands the descriptor over.
 * A prototype: a name with `..' is refused, and links are not resolved beneath the directory as a real one would have to. */
#include "iso.h"
#include <dirent.h>
#include <netinet/in.h>
#include <pty.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <termios.h>

static int send_with(int sock, const void* p, size_t n, int fd) {
    struct iovec io = { (void*)p, n };
    union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } c;
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1 };
    if (fd >= 0) {
        memset(&c, 0, sizeof c);
        m.msg_control = c.room, m.msg_controllen = sizeof c.room;
        struct cmsghdr* h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &fd, sizeof fd);
    }
    return sendmsg(sock, &m, MSG_NOSIGNAL) < 0 ? -errno : 0;
}

static int inside(const char* base, const char* rel, char* out, size_t room) {
    if (rel[0] == '/') return -1;
    for (const char* s = rel; (s = strstr(s, "..")) != NULL; s += 2)
        if ((s == rel || s[-1] == '/') && (s[2] == 0 || s[2] == '/')) return -1;
    snprintf(out, room, "%s%s%s", base, rel[0] ? "/" : "", rel);
    return 0;
}

static int handed(const struct served* s, const char* name, struct rep* a, int* keep) {
    char p[1200];
    int fd = -1;
    *keep = -1;
    if (strcmp(name, "data-rw") == 0) { snprintf(p, sizeof p, "%s/given.txt", s->work); fd = open(p, O_RDWR | O_CLOEXEC); }
    else if (strcmp(name, "data-ro") == 0) { snprintf(p, sizeof p, "%s/given.txt", s->work); fd = open(p, O_RDONLY | O_CLOEXEC); }
    else if (strcmp(name, "dir") == 0) fd = open(s->work, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    else if (strcmp(name, "dir-path") == 0) fd = open(s->work, O_PATH | O_DIRECTORY | O_CLOEXEC);
    else if (strcmp(name, "data-path") == 0) { snprintf(p, sizeof p, "%s/given.txt", s->work); fd = open(p, O_PATH | O_CLOEXEC); }
    else if (strcmp(name, "data-stub") == 0) { snprintf(p, sizeof p, "%s/stub", s->files); fd = open(p, O_RDWR | O_CLOEXEC); }
    else if (strcmp(name, "data-stub-ro") == 0) { snprintf(p, sizeof p, "%s/stub", s->files); fd = open(p, O_RDONLY | O_CLOEXEC); }
    else if (strcmp(name, "data-hello") == 0) { snprintf(p, sizeof p, "%s/hello", s->files); fd = open(p, O_RDONLY | O_CLOEXEC); }
    else if (strcmp(name, "lib-stub") == 0) { snprintf(p, sizeof p, "%s/libstub.so", s->native); fd = open(p, O_RDONLY | O_CLOEXEC); }
    else if (strcmp(name, "lib-hello") == 0) { snprintf(p, sizeof p, "%s/libhello.so", s->native); fd = open(p, O_RDONLY | O_CLOEXEC); }
    else if (strcmp(name, "apk-asset") == 0) { fd = s->asset_fd >= 0 ? dup(s->asset_fd) : -1; if (fd < 0) errno = ENOENT; a->off = s->asset_off; }
    else if (strcmp(name, "pty") == 0 || strcmp(name, "pty-slave") == 0) {
        static int m = -1, sl = -1;
        if (m < 0 && openpty(&m, &sl, NULL, NULL, NULL) != 0) return -errno;
        fd = dup(strcmp(name, "pty") == 0 ? m : sl);
    } else if (strcmp(name, "inet") == 0) {    /* a connected loopback stream the application made */
        const int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001) };
        socklen_t n = sizeof at;
        if (l < 0 || bind(l, (struct sockaddr*)&at, sizeof at) != 0 || listen(l, 1) != 0 || getsockname(l, (struct sockaddr*)&at, &n) != 0) return -errno;
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0 || connect(fd, (struct sockaddr*)&at, sizeof at) != 0) return -errno;
        *keep = accept(l, NULL, NULL);    /* the other end stays here */
        close(l);
    } else if (strcmp(name, "abstract") == 0) {
        static int l = -1;
        struct sockaddr_un u = { .sun_family = AF_UNIX };
        const int n = snprintf(u.sun_path + 1, sizeof u.sun_path - 1, "iso-app-%d", getpid());
        if (l < 0) {
            l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (l < 0 || bind(l, (struct sockaddr*)&u, offsetof(struct sockaddr_un, sun_path) + 1 + n) != 0 || listen(l, 4) != 0) return -errno;
        }
        memcpy(a->data, u.sun_path + 1, n), a->len = n;
        return -ENODATA;    /* no descriptor: an answer in words */
    } else if (strcmp(name, "pid") == 0) {
        a->off = getpid();
        return -ENODATA;
    } else return -EINVAL;
    return fd < 0 ? -errno : fd;
}

void relay_serve(int sock, const struct served* s) {
    struct req q;
    static __thread struct rep a;
    for (;;) {
        const ssize_t got = recv(sock, &q, sizeof q, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < (ssize_t)(sizeof q - sizeof q.path) || q.op == OP_BYE) break;
        q.path[sizeof q.path - 1] = 0;
        memset(&a, 0, sizeof a - sizeof a.data);
        int fd = -1, keep = -1;
        char p[1700];
        if (q.op == OP_GIVE) {
            const int r = handed(s, q.path, &a, &keep);
            if (r == -ENODATA) { }
            else if (r < 0) a.err = -r, a.result = -1;
            else fd = r;
        } else if (inside(s->work, q.path, p, sizeof p) != 0) {
            a.result = -1, a.err = EACCES;
        } else switch (q.op) {
            case OP_OPEN: {    /* a directory is not handed over: its answer is 1 and what stat says of it */
                struct stat st;
                fd = open(p, q.flags | O_CLOEXEC | O_NOCTTY, q.mode);
                if (fd < 0) a.result = -1, a.err = errno;
                else if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) a.result = 1, memcpy(a.data, &st, sizeof st), a.len = sizeof st, close(fd), fd = -1;
                break;
            }
            case OP_STAT: case OP_LSTAT: {
                struct stat st;
                if ((q.op == OP_STAT ? stat(p, &st) : lstat(p, &st)) != 0) a.result = -1, a.err = errno;
                else memcpy(a.data, &st, sizeof st), a.len = sizeof st;
                break;
            }
            case OP_READDIR: {    /* entries from the `off'th on: a byte of type, the inode, the name */
                DIR* const d = opendir(p);
                if (d == NULL) { a.result = -1, a.err = errno; break; }
                struct dirent* e;
                long at = 0;
                while ((e = readdir(d)) != NULL) {
                    const size_t n = strlen(e->d_name) + 1;
                    if (at++ < q.flags) continue;
                    if (a.len + 9 + n > sizeof a.data) { a.off = at - 1; break; }    /* there is more */
                    a.data[a.len] = e->d_type;
                    const uint64_t ino = e->d_ino;
                    memcpy(a.data + a.len + 1, &ino, 8);
                    memcpy(a.data + a.len + 9, e->d_name, n);
                    a.len += 9 + n;
                    ++a.result;
                }
                closedir(d);
                break;
            }
            case OP_MKDIR: if (mkdir(p, q.mode) != 0) a.result = -1, a.err = errno; break;
            case OP_UNLINK: if (unlink(p) != 0) a.result = -1, a.err = errno; break;
            case OP_RMDIR: if (rmdir(p) != 0) a.result = -1, a.err = errno; break;
            case OP_RENAME: {
                char to[1700];
                const char* second = q.path + strlen(q.path) + 1;
                if (second >= q.path + sizeof q.path || inside(s->work, second, to, sizeof to) != 0 || rename(p, to) != 0) a.result = -1, a.err = errno ? errno : EACCES;
                break;
            }
            case OP_READLINK: {
                const ssize_t n = readlink(p, a.data, sizeof a.data);
                if (n < 0) a.result = -1, a.err = errno;
                else a.result = n, a.len = n;
                break;
            }
            default: a.result = -1, a.err = ENOSYS;
        }
        const int sent = send_with(sock, &a, sizeof a - sizeof a.data + a.len, fd);
        if (sent != 0) {    /* the system would not let this descriptor be handed over: said, and the answer goes without it */
            say("ISO 2 handing-over-%s refused-at-send errno=%d(%s)", q.op == OP_GIVE ? q.path : "opened", -sent, strerror(-sent));
            a.result = -1, a.err = -sent;
            send_with(sock, &a, sizeof a - sizeof a.data + a.len, -1);
        }
        if (fd >= 0) close(fd);
        if (keep >= 0 && strcmp(q.path, "inet") != 0) close(keep);    /* the loopback's other end is kept open */
    }
    close(sock);
}

int relay_call(int sock, const struct req* q, struct rep* a, int* got, int* dropped) {
    const size_t n = sizeof *q - sizeof q->path + (q->len ? q->len : strlen(q->path) + 1);
    *got = -1;
    if (dropped) *dropped = 0;
    if (send(sock, q, n, MSG_NOSIGNAL) < 0) return -errno;
    struct iovec io = { a, sizeof *a };
    union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } c;
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = c.room, .msg_controllen = sizeof c.room };
    ssize_t r;
    do r = recvmsg(sock, &m, MSG_CMSG_CLOEXEC); while (r < 0 && errno == EINTR);
    if (r < 0) return -errno;
    if (r == 0) return -EPIPE;
    for (struct cmsghdr* h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
        if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS && h->cmsg_len >= CMSG_LEN(sizeof(int))) memcpy(got, CMSG_DATA(h), sizeof(int));
    if (dropped) *dropped = (m.msg_flags & MSG_CTRUNC) != 0;
    return a->result < 0 ? -a->err : 0;
}

int relay_ask(int sock, uint32_t op, const char* path, int flags, int mode, struct rep* a, int* got) {
    struct req q = { .op = op, .flags = flags, .mode = mode };
    snprintf(q.path, sizeof q.path, "%s", path);
    return relay_call(sock, &q, a, got, NULL);
}

/* The same work done by the application itself, beside which the relay's numbers stand. */
#define N 1000
static char big[1 << 20];
void direct_bench(const char* work) {
    static double t[N];
    char f4[600], f1[600], d[600];
    snprintf(f4, sizeof f4, "%s/bench4k", work), snprintf(f1, sizeof f1, "%s/bench1m", work), snprintf(d, sizeof d, "%s/dir100", work);
#define TIMES(name, body) do { for (int i = 0; i < N; ++i) { const double s = now_ms(); body; t[i] = now_ms() - s; } say_times("2", "direct-" name, t, N); } while (0)
    TIMES("open-close", close(open(f4, O_RDONLY | O_CLOEXEC)));
    TIMES("stat", struct stat st; stat(f4, &st));
    TIMES("readdir100", DIR* dd = opendir(d); while (dd && readdir(dd)) { } if (dd) closedir(dd));
    TIMES("open-read4k-close", const int fd = open(f4, O_RDONLY); if (read(fd, big, 4096) != 4096) say("ISO 2 direct-short read"); close(fd));
    TIMES("open-write4k-close", const int fd = open(f4, O_WRONLY); if (write(fd, big, 4096) != 4096) say("ISO 2 direct-short write"); close(fd));
    TIMES("open-read1m-close", const int fd = open(f1, O_RDONLY); for (size_t at = 0; at < sizeof big;) { const ssize_t k = read(fd, big + at, sizeof big - at); if (k <= 0) break; at += k; } close(fd));
    TIMES("open-write1m-close", const int fd = open(f1, O_WRONLY); for (size_t at = 0; at < sizeof big;) { const ssize_t k = write(fd, big + at, sizeof big - at); if (k <= 0) break; at += k; } close(fd));
    const int a4 = open(f4, O_RDWR), a1 = open(f1, O_RDWR);
    TIMES("fd-pread4k", if (pread(a4, big, 4096, 0) != 4096) say("ISO 2 direct-short pread"));
    TIMES("fd-pwrite4k", if (pwrite(a4, big, 4096, 0) != 4096) say("ISO 2 direct-short pwrite"));
    TIMES("fd-pread1m", if (pread(a1, big, sizeof big, 0) != (ssize_t)sizeof big) say("ISO 2 direct-short pread"));
    TIMES("fd-pwrite1m", if (pwrite(a1, big, sizeof big, 0) != (ssize_t)sizeof big) say("ISO 2 direct-short pwrite"));
    close(a4), close(a1);
#undef TIMES
}
