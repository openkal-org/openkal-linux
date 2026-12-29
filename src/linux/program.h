// A LINUX PROGRAM THAT FINDS NAMES OF ITS OWN WHERE THE KERNEL GIVES IT NONE.
//
// A start that grants names has them from a namespace (view.h). Android lets no application make one, and lets it
// start no file of its own. There the program is mapped here, as the kernel would have, and what it asks of the
// kernel by a name is answered here:
//
//   names.cpp   a name of the program's becomes one outside
//   calls.cpp   the calls that carry a name, and those that would end this arrangement
//   caught.cpp  how such a call comes here: a filter turns it into a signal
//   direct.cpp  how one that is repeated comes without
//   load.cpp    a program is started by another one, and laid out in this image
//   begin.cpp   the first program of a start
//   image.cpp   an image in such a start, which this image runs itself
//
// IT IS NO BOUNDARY. The program shares its memory with this and could jump into it. A start therefore claims that
// names are found, and does not claim that nothing else is.
//
// THIS IMAGE LIES AT A PLACE OF ITS OWN (`kPlace'), by which the filter knows its calls: whoever is linked with it is laid there
// (`--image-base'), and has this elsewhere not (`available'). No program is there by itself, and the compilers' checkers (address,
// memory, thread) have it as a program's: what lies outside of a program's places is taken by them.
#pragma once
#include "names.h"

namespace okl::view { struct order; }

namespace okl::lnx {

#if defined(__x86_64__)
inline constexpr okl_uptr kPlace = 0x550000000000;
#else
inline constexpr okl_uptr kPlace = 0x400000000;     // a phone's programs have 512 GiB
#endif

// This image is to take a program's place where its environment begins with `kRole' and what `start' wrote behind it. Its arguments are the
// program's own, for the kernel shows them to others from where they lie. nullptr: it is not.
inline constexpr char kRole[] = "openkal-linux-program=";
const char* role(char** envp);
[[noreturn]] void run(long* stack, const char* told);
// The same where what is to be run is an image (openkal, clause 12): this program goes on as the loader it is, and its own calls find the
// names of the start. False: it is no image, and `run' takes its place.
bool runs_image(long* stack, const char* told);

// Takes this image's value out of the environment the kernel laid on the stack.
void out_of_the_environment(long* stack);

// Starts `name' with this image, in the place of whoever calls: what `execve' does. It returns where that did not go.
okl_long start(const char* name, char* const* argv, char* const* envp);

// Whether this kernel lets a program answer its own calls. And the first program of a start (view.h).
bool available();
[[noreturn]] void begin(const view::order& o, char** argv, char** envp);

// What of the program the kernel has laid down where a signal brought its call here, and takes up again as the signal ends.
struct stack { void* at; int flags; okl_uptr bytes; };    // stack_t
struct interrupted {
    ksigset* held;        // the signals it holds
    stack*   signals;     // the stack it has for them
    okl_uptr at;          // where its own stack is
};
// Answers call `n' with its six arguments. nullptr: the call came without a signal, and the kernel has all that.
okl_long answer(okl_long n, okl_long* x, const interrupted* by);

// The calls that come here from now on, in this program and all it starts: `kept' is not to be closed. Once for a
// start; `listen' in each image.
okl_long hold(int kept);
void     listen();
// This image's memory for the answer that ends in another image is free again when that is there.
void     leaves_for_good(bool does);

}  // namespace okl::lnx
