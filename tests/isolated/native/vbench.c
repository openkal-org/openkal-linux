/* What one call costs where it is made: vbench <directory> ro|rw <name of the arrangement>. A static program. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double now_us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
static int cmp(const void* a, const void* b) { double x = *(const double*)a, y = *(const double*)b; return x < y ? -1 : x > y; }
#define N 1000
static double t[N];
static void out(const char* tag, const char* name, int failed) {
    qsort(t, N, sizeof *t, cmp);
    printf("%s %s median_us=%.1f p99_us=%.1f failed=%d\n", tag, name, t[N / 2], t[N * 99 / 100], failed);
    fflush(stdout);
}
#define TIMES(name, ok) do { int bad = 0; for (int i = 0; i < N; ++i) { const double s = now_us(); if (!(ok)) ++bad; t[i] = now_us() - s; } out(argv[3], name, bad); } while (0)

int main(int argc, char** argv) {
    if (argc < 4) return 2;
    const int rw = strcmp(argv[2], "rw") == 0;
    char f[600];
    snprintf(f, sizeof f, "%s/%s", argv[1], rw ? "bench4k" : "hosts");
    static char b[4096];
    struct stat st;
    int fd;
    TIMES("open-close", (fd = open(f, O_RDONLY)) >= 0 && close(fd) == 0);
    TIMES("stat", stat(f, &st) == 0);
    TIMES("open-read-close", (fd = open(f, O_RDONLY)) >= 0 && read(fd, b, sizeof b) > 0 && close(fd) == 0);
    if (rw) TIMES("open-write4k-close", (fd = open(f, O_WRONLY)) >= 0 && write(fd, b, sizeof b) == sizeof b && close(fd) == 0);
    return 0;
}
