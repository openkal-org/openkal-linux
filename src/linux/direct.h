// A CALL THAT COMES HERE WITHOUT A SIGNAL (program.h).
//
// The signal costs some microseconds, most of it the kernel's. Where a program asks from the same place again, the instruction there is
// replaced by a jump, and the call comes here as a function's does. The program's file is not changed: the page is this process's own.
#pragma once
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

// WHAT A PLACE JUMPS TO, `kPart' bytes for each, and the jump. Only how far they are from each other counts, so the numbers may be from
// anywhere. `after': where the program goes on.
inline constexpr okl_uptr kPart = 64;
#if defined(__x86_64__)
inline constexpr okl_uptr kFurthest = okl_uptr{1} << 30;
#else
inline constexpr okl_uptr kFurthest = okl_uptr{120} << 20;
#endif
void write_part(char* to, okl_uptr at, okl_uptr after, okl_long n);
void write_jump(char* to, okl_uptr from, okl_uptr there);
void seen_by_instructions(char* at, okl_uptr n);

// Whether call `n' is one of those that are answered here, in some cases at least.
bool answered_here(okl_ulong n);

}  // namespace okl::lnx
