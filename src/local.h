// A name in a directory as the address of a socket (net.cpp), for the shapes openkal.conn has.
#pragma once
#include "sys.h"
#include <openkal/types.h>

namespace okl {

// The address of a name beneath the directory `dir', for as long as that is held.
int local_address(int dir, const char* name, kal_uintptr len, unsigned char (&addr)[110], okl_long& alen);

// The address of whoever listens at such a name, for as long as this is there.
struct listener_at {
    int e;
    listener_at(int dir, const char* name, kal_uintptr len, unsigned char (&addr)[110], okl_long& alen);
    ~listener_at();
    listener_at(const listener_at&) = delete;
    listener_at& operator=(const listener_at&) = delete;
private:
    okl_long node_;
};

// A connect that waits at most `ns' (0: as long as it lasts): zero, or a negated error, -e_again for the bound.
okl_long connected(okl_long fd, const void* addr, okl_long len, okl_u64 ns);

}  // namespace okl
