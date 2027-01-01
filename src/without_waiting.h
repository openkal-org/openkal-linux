// Waiting and transferring apart (openkal 0.27.9, clause 6.6).
//
// SEVERAL CONTEXTS MAY WAIT FOR ONE THING, AND A REPORT OF READINESS IS MADE TO EACH OF THEM. What
// is there is had by one; a transfer that another then begins waits for what comes next, and has no
// bound to wait within. So whoever has a bound waits for the report and then makes a transfer that
// does not wait, and where that finds nothing it waits again for what is left of its bound.
//
// NOTHING OF THE OPEN FILE IS CHANGED. O_NONBLOCK belongs to the open file description, which every
// holder of the descriptor shares, in this program and in others.
#pragma once
#include "sys.h"
#include <openkal/conn.h>

namespace okl {

// The monotonic clock's reading at which a bound of `ns' from now is over; 0 where `ns' states none.
okl_u64 deadline(okl_u64 ns);
// Whether it is over. No bound never is.
bool over(okl_u64 until);

// Waits for a report upon `fd', no later than `until'. kal_ok, kal_err_again where the bound is
// over, or what the kernel said. A report already there is taken though the bound is over.
int await(int fd, short events, okl_u64 until);

// A report was followed by nothing, for the `missed'th time in a row: another context had it, or
// the report promised nothing about this transfer. After a few, a moment passes before the next.
void step_back(unsigned missed, okl_u64 until);

// ONE TRANSFER THAT DOES NOT WAIT: what moved, or the kernel's negated reason, -e_again where
// nothing could move now. A file of a volume is read and written as ever: it waits for no program.
okl_long take_now(int fd, void* buf, okl_uptr len);
okl_long give_now(int fd, const void* bytes, okl_uptr len);

// The next connection at a listener of this module, which does not wait (net.cpp, channel.cpp).
int accept_now(int fd, kal_conn* out);

// One context of this program at a time between a look at a descriptor and the taking of what
// was seen. `claim' is false where another is there.
bool claim(int fd);
void unclaim(int fd);
// In a copy of this program (space.cpp): the contexts that had one are not in it.
void unclaim_all();

}  // namespace okl
