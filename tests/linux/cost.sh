#!/usr/bin/env bash
# What names of its own cost a program (src/linux/program.h), beside the same program by itself: the least of several rounds, one of
# each in turn.
#
#   tests/linux/cost.sh <starter> [<rounds>]
#
# On GitHub's machines a build of 120 small files takes 7 to 12 % longer, and a program that bash starts 26 to 47 % longer, 0.12 to 0.3 ms
# (2027-01-01, 0.28.17). These machines differ among each other by half, so a start is held against the same one by itself: where STRICT is
# set, 15 % and 60 % are a failure.
set -uo pipefail
starter="$(realpath "$1")"; rounds="${2:-5}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT; cd "$work"
cc="${CC:-$(command -v gcc || command -v clang)}"; bash="$(realpath "$(command -v bash)")"; true="$(type -P true)"
cat > calls.c <<'C'
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
#define COST(name, call) { double least = 1e9; for (int k = 0; k < 10; ++k) { double a = now(); for (int i = 0; i < 5000; ++i) { call; } a = (now() - a) / 5000; if (a < least) least = a; } printf("%-22s %6.2f us\n", name, least); }
int main(void) {
    struct stat s; sigset_t none; sigemptyset(&none);
    COST("getppid", getppid()) COST("stat, one part", stat("/usr", &s)) COST("stat, three parts", stat("/usr/bin/env", &s))
    COST("open and close", close(open("/usr/bin/env", O_RDONLY))) COST("a name that is not", access("/usr/include/no/thing", 0)) COST("sigprocmask", sigprocmask(SIG_BLOCK, &none, 0))
}
C
cat > starts.c <<'C'
#include <spawn.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
extern char** environ;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e6 + t.tv_nsec / 1e3; }
int main(int n, char** v) {
    for (int i = 1; i < n; ++i) {
        double least = 1e9; struct rusage u;
        for (int k = 0; k < 20; ++k) {
            double a = now();
            for (int j = 0; j < 25; ++j) { pid_t p; int s; char* w[] = { v[i], 0 }; posix_spawn(&p, v[i], 0, 0, w, environ); wait4(p, &s, 0, &u); }
            a = (now() - a) / 25; if (a < least) least = a;
        }
        printf("start of %-13s %6.0f us, %ld page faults\n", i == 1 ? "nothing" : "true", least, u.ru_minflt);
    }
}
C
echo 'int main(void) { return 0; }' > nothing.c
"$cc" -O1 calls.c -o calls; "$cc" -O1 starts.c -o starts; "$cc" -O1 -static nothing.c -o nothing
for i in $(seq 120); do printf '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n#include <sys/stat.h>\n#include <signal.h>\n#include <time.h>\n#include <errno.h>\nint f%d(const char* s) { struct stat t; return (int)strlen(s) + stat(s, &t) + printf("%%s", s); }\n' $i > "s$i.c"; done
printf 'all: $(patsubst %%.c,%%.o,$(wildcard s*.c))\n%%.o: %%.c\n\t@%s -O1 -c $< -o $@\n' "$cc" > Makefile
echo "for i in \$(seq 500); do $true; done" > starts.sh
echo 'rm -f *.o; make -j4' > build.sh
by_itself() { "$@"; }
named() { "$starter" ${HELD:-} -C "$work" /=/ -- "$@"; }
ms() { local a; a=$(date +%s%N); "$@" > /dev/null 2>&1 || echo "it did not go: $*" >&2; echo $((($(date +%s%N) - a) / 1000)); }
least() { sort -n | head -1; }
echo "by itself:"; ./calls; ./starts "$work/nothing" "$true"; echo "with names of its own:"; named "$work/calls"; named "$work/starts" "$work/nothing" "$true"
for what in starts build; do
    for i in $(seq "$rounds"); do ms by_itself "$bash" $what.sh >> $what.itself; ms named "$bash" $what.sh >> $what.named; done
done
a=$(least < starts.itself); b=$(least < starts.named); c=$(least < build.itself); d=$(least < build.named)
awk -v a="$a" -v b="$b" -v c="$c" -v d="$d" -v strict="${STRICT:-}" 'BEGIN {
    more = (b - a) / 500 / 1000; slower = (d - c) * 100 / c
    printf "a start: %.2f ms, %+.3f ms, %+.0f %%\na build: %.0f ms, %+.1f %%\n", a / 500 / 1000, more, (b - a) * 100 / a, c / 1000, slower
    if (strict != "" && ((b - a) * 100 / a > 60 || slower > 15)) { print "more than it may be"; exit 1 } }'
