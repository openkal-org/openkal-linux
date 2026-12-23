// A directory whose changes are kept apart (openkal 0.27.4, clause 7.30), and what the rest of this
// implementation needs to know of one: that a handle is of such a directory, and by which namespaces a start
// and a receiver reach it.
#pragma once
#include "sys.h"

namespace okl::apart {

// Whether this program holds one; every question below is nothing where it does not.
extern volatile bool g_any;

// Whether `fd' is of one, and its namespaces' descriptors, which stay this program's.
bool of(int fd, int* user, int* mount);
// One more handle of the mount `fd' is of: opened beneath it, or a second one.
void held(int fd);
// One received in a message with its namespaces' descriptors, which become this program's. False where there
// is no room, and they are still the caller's.
bool adopt(int fd, int user, int mount);
// A handle about to be closed.
void forget(int fd);

// Whether a volume of this format can keep changes (KAL_FS_PROP_APART), and whether a flush of a file on it
// outlasts the loss of power (KAL_FS_PROP_DURABLE_FLUSH).
bool can_keep(okl_ulong format);
bool is_durable(okl_ulong format);

}  // namespace okl::apart
