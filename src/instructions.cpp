// Which instructions a program may use (openkal 0.27.13, clause 7.33).
//
// ON 64-BIT ARM THE KERNEL READS THE REGISTERS FOR A PROGRAM. The instruction that reads one is not a program's; the kernel
// takes the fault, and answers with what it lets a program use on every processor that it runs: a field of which it says
// nothing it gives the value of an absence. It states that it does (HWCAP_CPUID, from Linux 4.11); an older kernel ends a program
// that reads one, and nothing is claimed there.
//
// TWO ARE READ ONLY WHERE THE KERNEL HAS SAID THAT SOMETHING IS IN THEM: an emulator of a program alone (qemu-user 7.2) says that
// it answers for the registers and ends a program that reads either.
#include "sys.h"
#include "internal.h"
#include "interface.h"
#include <openkal/task.h>

namespace okl {
okl_ulong auxval(okl_ulong key);

bool instructions_are_told() {
#if defined(__aarch64__)
    return (auxval(16 /* AT_HWCAP */) >> 11 & 1) != 0;   // HWCAP_CPUID
#else
    return false;   // this processor answers a program itself
#endif
}
}  // namespace okl

extern "C" int kal_task_instructions(kal_uintptr word, kal_u64* out) {
    if (!okl::instructions_are_told()) return kal_err_not_supported;
#if defined(__aarch64__)
    if (!out) return kal_err_invalid;
    // The register is part of the instruction that reads it: one instruction for each of the thirty-two.
    kal_u64 value = 0;
    if (word == 0xc025 /* ID_AA64SMFR0_EL1 */ && !(okl::auxval(26 /* AT_HWCAP2 */) >> 23 & 1)) { *out = 0; return kal_ok; }   // HWCAP2_SME
    if (word == 0xc03a /* ID_AA64MMFR2_EL1 */ && !(okl::auxval(16 /* AT_HWCAP */) >> 25 & 1)) { *out = 0; return kal_ok; }    // HWCAP_USCAT
    switch (word) {
#define OKL_READS(m, n) case 0xc000 | (m) << 3 | (n): __asm__ volatile("mrs %0, S3_0_C0_C" #m "_" #n : "=r"(value)); break;
#define OKL_READS_ALL(m) OKL_READS(m, 0) OKL_READS(m, 1) OKL_READS(m, 2) OKL_READS(m, 3) OKL_READS(m, 4) OKL_READS(m, 5) OKL_READS(m, 6) OKL_READS(m, 7)
        OKL_READS_ALL(4) OKL_READS_ALL(5) OKL_READS_ALL(6) OKL_READS_ALL(7)
#undef OKL_READS_ALL
#undef OKL_READS
        default: return kal_err_invalid;
    }
    *out = value;
    return kal_ok;
#else
    (void)word; (void)out;
    return kal_err_not_supported;
#endif
}
