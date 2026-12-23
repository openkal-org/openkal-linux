// A unit that keeps its programs (openkal 0.27.4, clause 7.26): a control group of its own, held by a
// descriptor of its directory. process.cpp asks here first; a unit that is none of these is a process
// group, and is answered there.
#pragma once
#include "sys.h"
#include <openkal/process.h>

namespace okl::unit {

// Whether a start may ask for one where this program runs (KAL_PROCESS_PROP_KEEP_UNIT).
bool can_keep();

// What a start and the image it starts say to one another. The image shares this program's memory until it
// is replaced (process.cpp), and writes here where the group is.
struct forming {
    char    name[64];
    char    path[640];
    okl_u64 inode;
};
void     prepare(forming& f);                          // before the start
okl_long enter_new(forming& f);                        // the started image, into a group of its own
okl_long enter(int directory);                         // the started image, into one that exists
kal_uintptr keep(const forming& f, okl_long leader);   // after the start: the unit's word, or 0

// A word names a kept unit, whatever has become of it.
bool names(kal_uintptr word);
// Its directory; negative where its group is gone, or the word names none.
int  directory(kal_uintptr word);
// The process group its first program leads, or 0.
okl_long leader(kal_uintptr word);
bool paused(kal_uintptr word);
bool holds_caller(kal_uintptr word);

int  members(kal_uintptr word, kal_u64* ids, kal_uintptr capacity, kal_uintptr* count);
int  pause(kal_uintptr word, bool on);
int  terminate(kal_uintptr word);
bool usage(kal_uintptr word, kal_u32& programs, okl_u64& memory, okl_u64& processor);
// The kernel's own ceiling beside the supervisor's, where the group has one.
void ceiling(kal_uintptr word, okl_u64 bytes);
bool exceeded(kal_uintptr word);
// Waits as long as `ns', or until the kernel has ended a unit at its ceiling.
void wait_for_ceiling(okl_u64 ns);
// The kept unit an ended program not yet collected was in, or 0.
kal_uintptr of_ended(okl_long pid);

int  refer(kal_uintptr word, char* reference, kal_uintptr capacity, kal_uintptr* used);
bool is_reference(const char* reference, kal_uintptr length);
int  open_reference(const char* reference, kal_uintptr length, kal_uintptr* word);
int  observe(kal_uintptr word, const char* reference, kal_uintptr length, kal_u32* state);

// A directory received in a message, as a unit of this program's; 0 where it is not a group's or there is
// no room, and the descriptor is then still the caller's.
kal_uintptr received(int directory);
void close(kal_uintptr word);

// The group a machine's first program runs in (first.cpp). Its units are made in the group above it, which
// holds no program and so can hand controllers down to them.
inline constexpr char kProgramGroup[] = "openkal.program";

// The reaper of a program's own process space (view.cpp) is in the unit and is no program of it.
inline constexpr char kReaper[] = "openkal-reaper";

}  // namespace okl::unit
