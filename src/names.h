// A descriptor by its name: what the calls take that take a name and no descriptor.
#pragma once
#include "sys.h"
#include <openkal/types.h>

namespace okl {

kal_uintptr volume_props_of(int fd);

// Whether /proc tells of descriptors, and so has names for them (fs.cpp).
bool descriptor_names();
// Whether who may use a file is recorded on the volume of a directory, and can be carried over (rename.cpp).
bool carries_access(int directory);

// The name the kernel has for one of this program's descriptors.
struct descriptor_name {
    char buf[32] = "/proc/self/fd/";
    explicit descriptor_name(okl_long fd) {
        okl_uptr at = 14;
        char digits[20]; int n = 0;
        okl_ulong v = static_cast<okl_ulong>(fd);
        do { digits[n++] = static_cast<char>('0' + v % 10); v /= 10; } while (v);
        while (n) buf[at++] = digits[--n];
        buf[at] = '\0';
    }
};

}  // namespace okl
