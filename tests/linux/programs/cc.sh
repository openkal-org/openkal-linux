cc="$(command -v gcc || command -v clang || command -v cc)" || { echo none; exit; }
printf '#include <stdio.h>\n#include <stdlib.h>\n#include <sys/stat.h>\nint main(int n, char** v) { struct stat s; int* p = malloc(12); printf("%%s %%d\\n", __FILE__, stat("/usr/bin", &s)); free(p); return n > 1 ? p[1] : 0; }\n' > a.c
"$cc" -O1 a.c -o a && ./a; "$cc" -O1 -static a.c -o b 2> /dev/null && ./b; "$cc" -g -no-pie a.c -o c && ./c
# The checkers take most of a program's places (kPlace). The one for threads does not start by itself where places are chosen widely.
for f in address undefined; do "$cc" -g -w -fsanitize=$f a.c -o d 2> /dev/null && { ./d; ./d x 2>&1 | grep -oE 'heap-use-after-free|FATAL.*|cannot.*' | head -1; }; done
printf 'all: x1 x2 x3 x4\nx%%: a.c\n\t@"%s" -O1 -DN=$* a.c -o $@\n' "$cc" > Makefile; make -j4 && ls x?
# One that is started beneath a descriptor has the name it was called: a script is told it, and one file that is several programs reads there
# which it is to be. Where links are not followed, a link is not started.
printf '#include <fcntl.h>\n#include <unistd.h>\n#include <sys/syscall.h>\nint main(int n, char** v) { char* const none[] = {0}; return syscall(SYS_execveat, open(v[1], O_PATH | O_DIRECTORY), v[2], v + 2, none, n > 4 ? 0x100 : 0) != 0; }\n' > e.c
printf '#!/bin/sh\necho "${0##*/}" "$@"\n' > says; chmod +x says; mkdir -p in; ln -sf ../says in/other
"$cc" -O1 -w e.c -o e && { ./e in other one; ./e . says two; ./e in other three four; echo $?; ./e in none one; echo $?; }
# A program begins with no stack for its signals, whatever the one before it had.
printf '#include <signal.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\nint main(int n, char** v) { stack_t s; sigaltstack(0, &s); printf("%%d %%zu\\n", s.ss_flags, s.ss_size); fflush(stdout); if (n > 1) return 0; s = (stack_t){ malloc(65536), 0, 65536 }; sigaltstack(&s, 0); execl(v[0], v[0], "again", (char*)0); return 1; }\n' > s.c
"$cc" -O1 -w s.c -o s && ./s
