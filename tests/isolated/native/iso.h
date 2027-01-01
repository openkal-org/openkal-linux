/* The prototype's shared parts: what is said, the relay's protocol, and the entry points. Nothing here is for merging. */
#ifndef ISO_H
#define ISO_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* By the kernel's number: the C library of Android 10 has no function for it. */
static inline int iso_memfd(const char* name, unsigned flags) { return (int)syscall(__NR_memfd_create, name, flags); }

/* One line of the result, `ISO <question> <name> <result>': to logcat (tag ISO) in the application, to standard output on Linux. */
void say(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

enum { OP_GIVE = 1, OP_OPEN, OP_STAT, OP_LSTAT, OP_READDIR, OP_MKDIR, OP_UNLINK, OP_RMDIR, OP_RENAME, OP_READLINK, OP_BYE };
struct req { uint32_t op; int32_t flags; int32_t mode; uint32_t len; char path[1024]; };
struct rep { int64_t result; int32_t err; uint32_t len; int64_t off; char data[8192]; };

/* What the application serves: names beneath `work', and the descriptors the probes ask for by a name. */
struct served { char work[512]; char files[512]; char native[512]; char apk[512]; int asset_fd; long asset_off; };
void relay_serve(int sock, const struct served* s);
/* A question to the application: 0, or -errno. A descriptor that came is in *got (-1: none; `dropped': the system took it out). */
int relay_call(int sock, const struct req* q, struct rep* a, int* got, int* dropped);
int relay_ask(int sock, uint32_t op, const char* path, int flags, int mode, struct rep* a, int* got);

void direct_bench(const char* work);
void run_probes(int sock, const char* native);
void run_shell(int sock, const char* native);
void run_sleepers(const char* tag, int n, int seconds);
void run_ticks(int seconds);
void run_orphans(int sock);
int  run_supervised(int sock, const char* tag, const char* path, char* const argv[], int relayed, int seconds);

static inline double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static inline int cmp_double(const void* a, const void* b) { double x = *(const double*)a, y = *(const double*)b; return x < y ? -1 : x > y; }
/* Median and 99th percentile of `n' times in milliseconds, said in microseconds. */
static inline void say_times(const char* q, const char* name, double* t, int n) {
    qsort(t, n, sizeof *t, cmp_double);
    say("ISO %s %s median_us=%.1f p99_us=%.1f n=%d", q, name, t[n / 2] * 1000, t[(n * 99) / 100] * 1000, n);
}
#endif
