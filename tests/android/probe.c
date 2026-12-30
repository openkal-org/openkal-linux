/* An application that starts the programs a file names, as an application starts them: in its domain (SELinux), beneath its list of calls
 * (seccomp), from the one place it may execute files of. `adb shell' and `run-as' are held to neither in the same way.
 *
 * Its directory has `steps': a line is a command, its words parted by tabs. The first is a program of the package, `x' for `libx.so',
 * or a name from `/'; a `<NAME>=<value>' before it is its environment's, which has the package's programs in $PROGRAMS; `@' in a word is
 * that directory. What they say goes into `said', each ends with `-> <status>', and `done' is there at last.
 */
#include <android/native_activity.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char files[512], programs[512];

/* `@' in a word is `files'. */
static char* word(const char* from) {
    char* out = malloc(strlen(from) + 8 * sizeof files);
    char* at = out;
    for (; *from != 0; ++from) {
        if (*from == '@') at = stpcpy(at, files);
        else *at++ = *from;
    }
    *at = 0;
    return out;
}

static void* steps(void* none) {
    static char line[8192], program[1024];
    if (chdir(files) != 0) return none;
    FILE* const in = fopen("steps", "r");
    const int said = open("said", O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0600);
    while (in != NULL && said >= 0 && fgets(line, sizeof line, in) != NULL) {
        char* words[256] = { 0 };
        int n = 0;
        line[strcspn(line, "\n")] = 0;
        char* rest = NULL;
        for (char* one = strtok_r(line, "\t", &rest); one != NULL && n < 255; one = strtok_r(NULL, "\t", &rest)) words[n++] = word(one);
        if (n == 0) continue;
        int at = 0;
        while (at + 1 < n && strchr(words[at], '=') != NULL) ++at;
        const int whole = words[at][0] == '/';
        snprintf(program, sizeof program, "%s%s%s%s", whole ? "" : programs, whole ? "" : "/lib", words[at], whole ? "" : ".so");
        const pid_t child = fork();
        if (child == 0) {
            dup2(open("/dev/null", O_RDONLY), 0);
            dup2(said, 1), dup2(said, 2);
            setenv("HOME", files, 1), setenv("TMPDIR", files, 1), setenv("PROGRAMS", programs, 1);
            for (int k = 0; k < at; ++k) putenv(words[k]);
            execv(program, words + at);
            dprintf(2, "%s: %s\n", program, strerror(errno));
            _exit(126);
        }
        int status = 0;
        while (child > 0 && waitpid(child, &status, 0) < 0 && errno == EINTR) { }
        dprintf(said, "-> %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status));
    }
    const int over = open("done", O_WRONLY | O_CREAT, 0600);
    if (over >= 0) close(over);
    return none;
}

__attribute__((visibility("default"))) void ANativeActivity_onCreate(ANativeActivity* activity, void* saved, size_t size) {
    static pthread_t one;
    Dl_info self;
    (void)saved, (void)size;
    if (one != 0) return;    /* the same process, turned around */
    snprintf(files, sizeof files, "%s", activity->internalDataPath);
    if (dladdr((void*)&ANativeActivity_onCreate, &self) != 0) snprintf(programs, sizeof programs, "%s", self.dli_fname), *strrchr(programs, '/') = 0;
    pthread_create(&one, NULL, steps, NULL);
}
