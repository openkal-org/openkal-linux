# What asks.c does, over the C library of the system, or over musl.
cat > opens.c <<'C'
#include <fcntl.h>
#include <sys/syscall.h>
long opens_it(const char* name) {
#if defined(__x86_64__)
    long r; register long none __asm__("r10") = 0;
    __asm__ volatile("mov %1, %%eax\n\tsyscall" : "=a"(r) : "i"(SYS_openat), "D"((long)AT_FDCWD), "S"(name), "d"(0L), "r"(none) : "rcx", "r11", "memory");
    return r;
#else
    register long n __asm__("x8") = SYS_openat, a __asm__("x0") = AT_FDCWD, c __asm__("x2") = 0, d __asm__("x3") = 0; register const char* b __asm__("x1") = name;
    __asm__ volatile("svc 0" : "+r"(a) : "r"(n), "r"(b), "r"(c), "r"(d) : "memory");
    return a;
#endif
}
// The same as a compiler puts it that has the other arguments to move: between the call's number and the call.
long opens_so(const char* name) {
#if defined(__x86_64__)
    long r; register long none __asm__("r10") = 0;
    __asm__ volatile("mov %1, %%eax\n\tmov %2, %%rsi\n\tmov %3, %%edi\n\txor %%edx, %%edx\n\tsyscall" : "=&a"(r) : "i"(SYS_openat), "r"(name), "i"(AT_FDCWD), "r"(none) : "rcx", "rdx", "rsi", "rdi", "r11", "memory");
    return r;
#else
    return opens_it(name);
#endif
}
C
made() { "$@" 2> said || { cat said; exit 1; }; }    # a linker may warn of the stack that is executed, which is what is looked at
if [ "${1:-}" = musl ]; then made musl-gcc -O1 -w -static asks.c -o asks-musl; ./asks-musl; exit; fi    # it ends a thread by where that stands in a call
# One whose code comes first, with room behind it, and one whose code lies between other parts.
made /usr/bin/gcc -O1 -shared -fPIC -Wl,-z,noseparate-code opens.c -o libopens.so; made /usr/bin/gcc -O1 -shared -fPIC -Wl,-z,separate-code opens.c -o libparts.so; made /usr/bin/gcc -O1 -w asks.c -o asks -ldl -lpthread
./asks "$W/libopens.so" "$W/libparts.so"
