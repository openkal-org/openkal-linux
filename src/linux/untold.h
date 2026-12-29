// WHAT THE SYSTEM DOES NOT TELL A PROGRAM.
//
// Android refuses an application the list of the network's links, and files of `/proc' that say when the system started and how busy it
// is. Tools of every day ask for both: a server that prints its addresses, `ps', a runtime that counts processors. Where the system
// refuses, and only there, the answer is made here of what it does tell.
#pragma once
#include "raw.h"

namespace okl::lnx {

// The file `outside', which was refused, as a file of memory; an error's number where nothing is known of it.
okl_long untold_file(const char* outside, okl_long flags);

// The program's calls on a socket of the network's list (netlink): a port, a message, its name. `x' as the call has it.
constexpr unsigned short kNetlink = 16;
okl_long netlink_bind(const okl_long* x);
okl_long netlink_send(const okl_long* x);
okl_long socket_name(const okl_long* x);

}  // namespace okl::lnx
