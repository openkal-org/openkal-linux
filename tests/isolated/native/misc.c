/* What is counted and what is watched: processes that only sleep, and a tick that says when it stood still. */
#include "iso.h"
#include <signal.h>

void run_sleepers(const char* tag, int n, int seconds) {
    static pid_t p[512];
    int made = 0, e = 0;
    for (; made < n && made < 512; ++made) {
        p[made] = fork();
        if (p[made] < 0) { e = errno; break; }
        if (p[made] == 0) { for (int s = 0; s < seconds + 60; ++s) sleep(1); _exit(0); }
    }
    say("ISO 4 phantom-%s made=%d of %d errno=%d", tag, made, n, e);
    int dead = 0, last_signal = 0;
    const double started = now_ms();
    for (int t = 5; t <= seconds; t += 5) {
        sleep(5);
        int status, fresh = 0;
        while (waitpid(-1, &status, WNOHANG) > 0) ++fresh, last_signal = WIFSIGNALED(status) ? WTERMSIG(status) : -WEXITSTATUS(status);
        dead += fresh;
        say("ISO 4 phantom-%s t=%.0fs alive=%d of %d ended=%d last_signal=%d", tag, (now_ms() - started) / 1000, made - dead, made, dead, last_signal);
    }
    for (int i = 0; i < made; ++i) kill(p[i], SIGKILL);
    while (waitpid(-1, NULL, 0) > 0) { }
    say("ISO 4 phantom-%s over", tag);
}

/* Processes left behind, each further from the one that started it: what is still there after the service has ended is what got away. */
void run_orphans(int sock) {
    static const char* const how[] = { "child", "child-in-a-session-of-its-own", "daemon-forked-twice" };
    for (int i = 0; i < 3; ++i) {
        const pid_t c = fork();
        if (c != 0) { if (i == 2) waitpid(c, NULL, 0); continue; }
        close(sock);
        if (i >= 1) setsid();
        if (i == 2 && fork() != 0) _exit(0);
        say("ISO 5 orphan %s pid=%d", how[i], getpid());
        for (int s = 0; s < 120; ++s) sleep(1);
        _exit(0);
    }
    sleep(1);
}

static long adj(void) {
    char b[32] = { 0 };
    const int fd = open("/proc/self/oom_score_adj", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -9999;
    const ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    return n > 0 ? atol(b) : -9999;
}
static void ticks(const char* who, int seconds) {
    double last = now_ms();
    const double started = last;
    for (int i = 1; now_ms() - started < seconds * 1000.0; ++i) {
        usleep(1000000);
        const double t = now_ms(), gap = t - last;
        last = t;
        if (gap > 1500 || i % 10 == 0 || i == 1) say("ISO 5 tick %s pid=%d n=%d at_s=%.0f gap_ms=%.0f oom_score_adj=%ld", who, getpid(), i, (t - started) / 1000, gap, adj());
    }
    say("ISO 5 tick %s over", who);
}
void run_ticks(int seconds) {
    const pid_t c = fork();
    if (c == 0) { ticks("child-of-isolated", seconds); _exit(0); }
    ticks("isolated", seconds);
    if (c > 0) waitpid(c, NULL, 0);
}
