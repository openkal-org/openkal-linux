cc="$(command -v gcc || command -v clang || command -v cc)" || { echo none; exit; }
printf '#include <stdio.h>\n#include <stdlib.h>\n#include <sys/stat.h>\nint main(int n, char** v) { struct stat s; int* p = malloc(12); printf("%%s %%d\\n", __FILE__, stat("/usr/bin", &s)); free(p); return n > 1 ? p[1] : 0; }\n' > a.c
"$cc" -O1 a.c -o a && ./a; "$cc" -O1 -static a.c -o b 2> /dev/null && ./b; "$cc" -g -no-pie a.c -o c && ./c
# The checkers take most of a program's places (kPlace). The one for threads does not start by itself where places are chosen widely.
for f in address undefined; do "$cc" -g -w -fsanitize=$f a.c -o d 2> /dev/null && { ./d; ./d x 2>&1 | grep -oE 'heap-use-after-free|FATAL.*|cannot.*' | head -1; }; done
printf 'all: x1 x2 x3 x4\nx%%: a.c\n\t@"%s" -O1 -DN=$* a.c -o $@\n' "$cc" > Makefile; make -j4 && ls x?
