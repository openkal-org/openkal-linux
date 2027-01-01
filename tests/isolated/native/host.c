/* The same on plain Linux, to try the code before an emulator has it: one process serves, its child asks.
 * host <directory with work/, files/ and the programs> probes|shell */
#include "iso.h"
#include <stdarg.h>

void say(const char* fmt, ...) {
    char b[1200];
    va_list a;
    va_start(a, fmt);
    vsnprintf(b, sizeof b - 1, fmt, a);
    va_end(a);
    strcat(b, "\n");
    if (write(2, b, strlen(b)) < 0) { }
}
int main(int argc, char** argv) {
    if (argc < 3) return 2;
    int p[2];
    struct served s = { .asset_fd = -1 };
    snprintf(s.work, sizeof s.work, "%s/work", argv[1]);
    snprintf(s.files, sizeof s.files, "%s/files", argv[1]);
    snprintf(s.native, sizeof s.native, "%s/native", argv[1]);
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, p)) return 1;
    const pid_t c = fork();
    if (c == 0) {
        close(p[0]);
        if (strcmp(argv[2], "probes") == 0) run_probes(p[1], s.native);
        else run_shell(p[1], s.native);
        _exit(0);
    }
    close(p[1]);
    relay_serve(p[0], &s);
    waitpid(c, NULL, 0);
    if (strcmp(argv[2], "probes") == 0) direct_bench(s.work);
    return 0;
}
