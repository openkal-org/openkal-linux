// A CALL THAT COMES HERE WITHOUT A SIGNAL (program.h).
//
// The signal costs some microseconds, most of it the kernel's. Where a program asks from the same place again, the instruction there is
// replaced by a jump, and the call comes here as a function's does. The program's file is not changed: the page is this process's own.
#pragma once
#include "numbers.h"
#include "program.h"

namespace okl::lnx {

// THE STACKS calls are answered on: taken and given back without a lock, for an answer may be interrupted by a signal of the program's
// whose handler asks for a name in turn. 0: none is free; a handler that left an answer by a jump has kept one.
okl_uptr take_stack();                      // its end, a multiple of 16
void     give_stack(okl_uptr end);
int*     taken_mark(const void* here);      // of the stack `here' is on; nullptr: none of these

// THE PROGRAM'S SIGNAL STACKS. A call that is made on one comes by the signal always: the kernel would lay the next signal over what is
// there while the answer is on another stack.
void signal_stack(okl_uptr at, okl_uptr bytes, bool is);

// The call that ended at `after', number `n', came by the signal once more. From the third time on it is made to come without.
void again(okl_uptr after, okl_long n);

okl_uptr page_size();    // load.cpp

// Calls that carry a name, or a set of signals, only with something in this argument.
struct where { okl_long call; unsigned argument; };
inline constexpr where kWith[] = { { c_ppoll, 3 }, { c_epoll_pwait, 4 }, { c_epoll_pwait2, 4 }, { c_pselect6, 5 }, { c_sendto, 4 }, { c_recvfrom, 4 }, { c_accept, 1 }, { c_accept4, 1 } };

inline constexpr int kDuplicates[] = { 0 /* F_DUPFD */, 1030 /* F_DUPFD_CLOEXEC */ };
inline bool makes_a_descriptor(okl_long command) { return static_cast<int>(command) == kDuplicates[0] || static_cast<int>(command) == kDuplicates[1]; }

// How a terminal is set, asked in the later way: with speeds of any number (untold.h).
inline constexpr unsigned kTerminal[] = { 0x802c542a /* TCGETS2 */, 0x402c542b /* TCSETS2 */, 0x402c542c /* TCSETSW2 */, 0x402c542d /* TCSETSF2 */ };
inline bool is_of_a_terminal(okl_long request) {
    for (const unsigned r : kTerminal) if (static_cast<unsigned>(request) == r) return true;
    return false;
}

// WHETHER THE PROGRAM HAS SAID WHAT IT DOES AT A SIGNAL that may come at any time: only then are they held while a call is answered. What
// its own instructions raise does not come from an answer.
void says_what_it_does(int signal, const k_sigaction& a);
bool may_be_interrupted();

// What an answer that came without a signal leaves for its end (caught.cpp), at the end of its stack.
struct direct { interrupted by; ksigset mask; };
inline constexpr okl_uptr kDirect = 4608;
static_assert(sizeof(direct) <= kDirect);

// WHAT A PLACE JUMPS TO, `kPart' bytes for each, and the jump. Only how far they are from each other counts, so the numbers may be from
// anywhere. `after': where the program goes on.
inline constexpr okl_uptr kPart = 64;
#if defined(__x86_64__)
inline constexpr okl_uptr kFurthest = okl_uptr{1} << 30;
#else
inline constexpr okl_uptr kFurthest = okl_uptr{120} << 20;
#endif
struct spot {
    const unsigned char* at = nullptr;    // where the jump is written; nullptr: this place is left as it is
    okl_uptr             between = 0;     // bytes behind what it lies over that are done where it goes, for they come before the call (x86_64)
    okl_long             n = -1;          // the call; -1: it is not said before it (aarch64)
};
inline constexpr okl_uptr kWritten = 5;     // the bytes of a jump, and of what it lies over
inline constexpr okl_uptr kBetween = 24;    // as much of that as there is room for
// Of the call whose instruction ends at `after', with nothing read before `from'. In this process's memory, or in a copy of it.
spot spot_of(const unsigned char* after, const unsigned char* from);
void write_part(char* to, okl_uptr at, okl_uptr after, const spot& it);
void write_jump(char* to, okl_uptr from, okl_uptr there);
void seen_by_instructions(char* at, okl_uptr n);

// Whether call `n' is one of those that are answered here, in some cases at least.
bool answered_here(okl_ulong n);

}  // namespace okl::lnx
