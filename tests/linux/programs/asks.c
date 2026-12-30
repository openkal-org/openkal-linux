// What a program asks the kernel that a library does not: places that are not there, a stack that is executed, a thread that is ended while
// it waits, and where a signal is handled.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define SAYS(what, call) do { errno = 0; long r = (call); printf("%s: %s\n", what, r >= 0 ? "done" : strerror(errno)); } while (0)
static int the[2];
static void cleaned(void* what) { printf("cleaned: %s\n", (const char*)what); }
static void* reads(void* what) { char b; pthread_cleanup_push(cleaned, what); if (read(the[0], &b, 1) != 1) puts("read nothing"); pthread_cleanup_pop(0); return 0; }
static void* opens(void* pipe) { return (void*)(long)open(pipe, O_RDONLY); }
static char *low, *high;
static volatile int inside = -1;
static void at_a_signal(int n) { char here; (void)n; inside = &here > low && &here < high; }
static void* waits(void* pipe) {
    pthread_attr_t a; void* at; size_t n;
    pthread_getattr_np(pthread_self(), &a); pthread_attr_getstack(&a, &at, &n); pthread_attr_destroy(&a);
    low = at; high = low + n;
    return opens(pipe);
}
static __attribute__((noinline)) int through(int (*f)(int)) { return f(1); }

int main(int n, char** v) {
    char* const hole = mmap(0, 3 * 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(hole + 65536, 65536);
    char* const nothing = hole + 65536;
    struct stat st;
    char* none[] = { 0 };
    SAYS("open a name that is not there", syscall(SYS_openat, AT_FDCWD, nothing, 0));
    SAYS("stat into nothing", syscall(SYS_newfstatat, AT_FDCWD, "/", nothing, 0));
    SAYS("read a link into nothing", syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/exe", nothing, 100));
    SAYS("where am I, into nothing", syscall(SYS_getcwd, nothing, 4096));
    SAYS("signals that are not there", syscall(SYS_rt_sigprocmask, ~0, nothing, 0, 8));
    SAYS("no such way to hold them", syscall(SYS_rt_sigprocmask, ~0, hole, 0, 8));
    SAYS("start with arguments that are not there", syscall(SYS_execve, "/bin/true", nothing, none));
    SAYS("bind to a name that is not there", bind(socket(AF_UNIX, SOCK_STREAM, 0), (void*)nothing, 20));
    memset(hole + 65536 - 8, '/', 8);
    SAYS("a name that ends where nothing is", syscall(SYS_openat, AT_FDCWD, hole + 65536 - 8, 0));
    strcpy(hole + 65536 - 5, "/usr");
    SAYS("a name that ends just before", stat(hole + 65536 - 5, &st));

    volatile int four = 4;
    int adds(int x) { return x + four; }    // is made on the stack
    printf("on the stack: %d\n", n > 1 ? through(adds) : 0);

    // Its library is opened and closed until its calls are answered without a signal, and after that.
    for (int i = 0; n > 1 && i < 8; ++i) {
        void* const lib = dlopen(v[1], RTLD_NOW);
        long (*opens_it)(const char*) = lib ? (long (*)(const char*))dlsym(lib, "opens_it") : 0;
        const long f = opens_it ? opens_it("/usr") : -1;
        if (f < 0) printf("the library, time %d: %s\n", i, lib ? "cannot open" : dlerror());
        else close((int)f);
        if (lib) dlclose(lib);
    }

    char fifo[4096]; snprintf(fifo, sizeof fifo, "%s/a pipe", getenv("W")); mkfifo(fifo, 0600);
    for (int i = 0; i < 6; ++i) close(open("/usr", O_RDONLY));
    if (pipe(the)) return 1;
    for (int i = 0; i < 4; ++i) {
        pthread_t t; void* r;
        pthread_create(&t, 0, reads, "while it reads"); usleep(50000); pthread_cancel(t); pthread_join(t, &r); printf("ended: %d\n", r == PTHREAD_CANCELED);
    }
    struct sigaction a = { .sa_handler = at_a_signal, .sa_flags = SA_RESTART };
    sigaction(SIGUSR1, &a, 0);
    for (int i = 0; i < 5; ++i) {
        pthread_t t; void* r; inside = -1;
        pthread_create(&t, 0, waits, fifo); usleep(50000); pthread_kill(t, SIGUSR1); usleep(20000);
        const int w = open(fifo, O_WRONLY); pthread_join(t, &r); close(w); close((int)(long)r);
        printf("handled on the thread's own stack: %d, and opened: %d\n", inside, (long)r >= 0);
    }
    return 0;
}
