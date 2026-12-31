// A PROGRAM HELD TO WHAT IT FINDS, WHERE THE KERNEL GIVES NO NAMESPACE (openkal 0.27.8, clauses 7.27 and 7.28).
//
// What finds a program its names shares its memory and is no boundary (program.h). What holds it is the kernel, by two things a program
// may ask for itself and never take back:
//
//   Landlock   what is opened, made, moved, started and removed lies beneath a grant, with that one's rights
//   a filter   refuses what Landlock knows nothing of: to connect, to signal another, to change a file's attributes by its name, and
//              what reaches others in ways a program here has no need of
//
// Some of what is refused a held program is to have all the same: a connection of its own, its own `/proc', a file's attributes. It asks
// THE GUARD (guard.cpp) for these, a process of the start that is held to nothing, over a socket that every program of the start has. The
// guard looks whether the thing asked about is of the start, and does it. A program that goes around what finds it its names, and
// asks the guard itself, is one more that asks: what it says is believed by nobody.
//
// WHOM A PROGRAM SIGNALS the kernel looks at from the sixth version of Landlock (Linux 6.12). Before that it asks the guard at each
// signal, as it does where a program says how another is to run, and the program then does it itself: who sent a signal is told to who gets it, and a C library believes only itself (glibc's
// pthread_cancel).
#pragma once
#include "raw.h"

namespace okl::lnx {

struct book;

// Whether this kernel holds a program so: Landlock from its third version (Linux 6.2), without which a file may be cut short.
bool can_hold();
// And this program may ask for it: one that is held itself cannot (begin.cpp).
bool may_hold();
// What a program finds and the kernel lets it have nothing of: each thing there is asked of the guard.
inline bool is_the_guards(const char* name) { return equal(name, "/proc") || equal(name, "/dev/pts"); }

// WHAT A GRANT'S NAME COVERS OF ANOTHER ONE is not to be reached by its own path either (openkal, clause 7.27, rule 1). Landlock gives all
// beneath a directory what the directory has, so one of which a part is covered is given by what is in it, without that part. That is of a
// directory that is only read: in a written one nothing new could be made then, and such a start is refused. A part that
// holds no file is none.
struct covered {
    struct { okl_u32 of, at, n; } all[64];    // the grant that has it, and where it lies, in `text'
    okl_u32 count, end;
    char    text[32768];
};
okl_long find_covered(const book& b, covered& out);

// In the first program of a start, before it is held: the guard is begun, and the descriptor it is asked by is the third that is
// kept. `top': a directory that is taken away when the last program has ended, or nullptr.
okl_long begin_guard(const book& b, const covered& parts, const char* top);
void take_away_top(const char* top);
// From here on the kernel holds this program and all it starts.
okl_long hold_to_grants(const book& b, const covered& parts);
// The guard is given what the kernel asks somebody about (guard.cpp).
okl_long begin_judging(okl_long listener);

// --- asked of the guard ----------------------------------------------------------------------

okl_long guarded_connect(okl_long socket, const void* address, okl_long size, bool may_wait);
okl_long guarded_listen(okl_long socket, okl_long backlog);
okl_long guarded_bind(okl_long socket, const void* address, okl_long size);
okl_long guarded_proc(const char* name, okl_long flags);          // a file of `/proc', as it is outside
okl_long guarded_listing(const char* name, okl_long flags);       // a directory of which a part is covered, to be listed
// The attributes of a file, by its name outside, or of the one that is open as `descriptor'.
okl_long guarded_change(okl_long call, const char* name, const okl_long* x, okl_long descriptor = -1);
okl_long own_terminal(const char* name, okl_long flags);          // `/dev/pts/<n>' that this program has, or whose other end

}  // namespace okl::lnx
