// What this implementation asks by a name itself, where the program it is of is an image that was started with names of its own and the
// kernel gives none (program.h). Included by sys.h, whose types it uses.
#pragma once

namespace okl::lnx {

// This process is a loader that runs an image under such names.
extern bool g_image;

struct six { okl_long x[6]; };
okl_long asked_by_the_image(okl_long n, six x);

constexpr bool carries_a_name(okl_long n) {
    switch (n) {
#if defined(__x86_64__)
        case 257: case 262: case 332: case 269: case 439: case 267: case 59: case 322: case 79: case 80: case 263: case 258: case 259:    // openat newfstatat statx faccessat faccessat2 readlinkat execve execveat getcwd chdir unlinkat mkdirat mknodat
        case 264: case 316: case 265: case 266: case 268: case 452: case 260: case 280: case 76: case 137:                                // renameat renameat2 linkat symlinkat fchmodat fchmodat2 fchownat utimensat truncate statfs
        case 188: case 189: case 191: case 192: case 194: case 195: case 197: case 198: case 254: case 42: case 49: case 50: case 44:     // the attributes; inotify_add_watch connect bind listen sendto
#elif defined(__aarch64__)
        case 56: case 79: case 291: case 48: case 439: case 78: case 221: case 281: case 17: case 49: case 35: case 34: case 33:
        case 38: case 276: case 37: case 36: case 53: case 452: case 54: case 88: case 45: case 43:
        case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15: case 27: case 203: case 200: case 201: case 206:
#endif
            return true;
        default: return false;
    }
}

}  // namespace okl::lnx
