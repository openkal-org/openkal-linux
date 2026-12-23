// The role of a machine's first program (first.cpp).
#pragma once
#include "sys.h"

namespace okl::first {

// Whether this start is a machine's first program: process 1, under the name `init', where no /proc is mounted.
bool asked(const char* name);
[[noreturn]] void run(const char* self);    // `self' is where this program is

}  // namespace okl::first
