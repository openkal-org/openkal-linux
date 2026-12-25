// A program bound to this one's life (KAL_SPAWN_BOUND_LIFETIME).
#pragma once
#include "sys.h"

namespace okl {

// THE KERNEL BINDS A PROGRAM TO THE CONTEXT THAT CREATED IT (PR_SET_PDEATHSIG, prctl(2)), and openkal to the image that
// context is of. A context that started a bound program and ended took the program with it, while the image went on: a
// host that starts others from a pool of contexts lost them one by one. So a bound program is created by a context made
// for it, which ends when the program has ended, or with the image.
//
// THAT CONTEXT IS CLONED FROM THE CALLER, because what a program has of its creator beside memory and descriptors is the
// creating context's own: its credentials, what confines it, the processors it may use. It is no thread of a C library
// and shares the caller's thread pointer, so it runs nothing but system calls, with every signal withheld.
//
// THE FIRST CONTEXT OF AN IMAGE NEEDS NONE: it ends with the image, and a C library's `execve' composed of a start and a
// wait (openkal-musl) costs what a start costs. Not in a process that is another's (lent.h), whose first context is
// that program's to end.
bool in_the_first_context();

class keeper {
public:
    // As `clone_on_stack' does it, the started image replaced or ended when this returns.
    okl_long start(int (*fn)(void*), void* stack, int flags, void* arg);
    // What became of the start: the program's number, whose end the context waits for; zero, and it ends now.
    void keep(okl_long program);

private:
    struct shared;
    static int run(void* s);
    shared* s_ = nullptr;
};

}  // namespace okl
