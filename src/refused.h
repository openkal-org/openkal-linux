// What the system refuses by a signal, answered as what it does not have (refused.cpp).
#pragma once
#include "sys.h"

namespace okl::refused {

inline constexpr int signal = 31;    // SIGSYS, on every architecture here

// Before the first call that may be refused.
void answer_from_now_on();
bool is_answered_by(const void* handler);

// Every signal but the one a refused call raises. That one is not to be held: the kernel ends the program
// where a call is refused and it is.
inline constexpr ksigset every_other = ~(ksigset{1} << (signal - 1));

}  // namespace okl::refused
