// A program's file: what the head of it says (ELF, 64 bits).
#pragma once
#include "raw.h"

namespace okl::lnx {

struct header {
    unsigned char mark[16];
    unsigned short type, machine;
    unsigned version;
    okl_u64 entry, parts, sections;
    unsigned flags;
    unsigned short size, part_size, part_count, section_size, section_count, names;
};
struct part { unsigned type, flags; okl_u64 offset, at, physical, in_file, in_memory, align; };
inline constexpr unsigned kLoaded = 1, kInterpreter = 3, kNote = 4, kStack = 0x6474e551;
inline constexpr unsigned short kFixed = 2, kAnywhere = 3;
#if defined(__x86_64__)
inline constexpr unsigned short kMachine = 62;
#else
inline constexpr unsigned short kMachine = 183;
#endif
inline constexpr int kParts = 64;

inline bool is_ours(const header& h, okl_long read) {
    return read >= static_cast<okl_long>(sizeof h) && h.mark[0] == 0x7f && h.mark[1] == 'E' && h.mark[2] == 'L' && h.mark[3] == 'F' && h.mark[4] == 2
        && h.machine == kMachine && (h.type == kFixed || h.type == kAnywhere) && h.part_size == sizeof(part) && h.part_count != 0 && h.part_count <= kParts;
}

// The beginning of a program's file, in which its parts are told as a rule: what is asked for with one call.
struct beginning {
    alignas(8) char at[1024];
    okl_uptr        n = 0;
    part            all[kParts];
    const header& head() const { return *reinterpret_cast<const header*>(at); }
    // Its parts; nullptr: it is no program of this machine.
    const part* parts(okl_long f) {
        const header& h = head();
        if (!is_ours(h, static_cast<okl_long>(n))) return nullptr;
        const okl_uptr bytes = h.part_count * sizeof(part);
        if (h.parts % alignof(part) == 0 && h.parts + bytes <= n) return reinterpret_cast<const part*>(at + h.parts);
        return ask(nr_pread64, f, reinterpret_cast<okl_long>(all), static_cast<okl_long>(bytes), static_cast<okl_long>(h.parts)) == static_cast<okl_long>(bytes) ? all : nullptr;
    }
    okl_long read(okl_long f) {
        const okl_long k = ask(nr_pread64, f, reinterpret_cast<okl_long>(at), sizeof at - 1, 0);
        if (failed(k)) return k;
        n = static_cast<okl_uptr>(k);
        at[n] = 0;
        return k;
    }
};

}  // namespace okl::lnx
