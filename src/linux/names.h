// THE NAMES A LINUX PROGRAM USES, WHERE THE KERNEL CANNOT GIVE IT NAMES OF ITS OWN (program.h).
//
// The program is given directories, each at a name. A name it uses is one of what it finds; where that lies
// outside is worked out here, and the kernel is asked with the name outside.
#pragma once
#include "raw.h"

namespace okl::lnx {

inline constexpr okl_uptr kName = 4096;      // PATH_MAX
inline constexpr okl_uptr kGrants = 68;      // what a start may give, and what is found beside it (begin.cpp)

// WHAT ALL PROGRAMS OF ONE START SHARE: what they find, and how often something they found became another thing.
// It lies in a file with no name, whose descriptor `kept' every program of the start holds; a program that is
// started in turn finds it there.
struct grant {
    okl_u32 name, n;         // as the program finds it, without the last `/': the root is empty
    okl_u32 source, m;       // where it is outside, likewise
    okl_u32 read_only;
};
// A file whose calls are replaced already (ready.h).
struct replaced { okl_uptr from, bytes; okl_long at; okl_uptr parts, near; bool behind; };
struct prepared {
    okl_u64  device, node, size, changed;    // which file it is
    okl_u32  state, met;
    bool     laid_here;                      // by this image, or by a library's loader
    replaced is;
};
inline constexpr okl_uptr kPrepared = 64;

// The programs of a start by their numbers, for the kernel knows each as this image. One whose name is longer is not told.
struct running { okl_u32 number; char name[124]; };
inline constexpr okl_u32 kRunning = 1024;
// A socket the kernel knows by another name than the program gave it, for that was too long outside (calls.cpp).
struct socket_said { okl_u64 state; char outside[108], given[108]; };
inline constexpr okl_u32 kSockets = 256;

struct book {
    okl_u32 size, version;
    okl_u32 links;           // counted up where a name may have become a link (`changed')
    int     kept;            // its descriptor; the next one is this image's file, by which every program is started, and then the guard's door
    okl_u32 held;            // whether the filter is on
    okl_u32 images;          // whether this image, a loader of images, runs those the programs start (openkal, clause 7.29)
    okl_u32 count;
    okl_u32 several;         // whether something is found by more than one grant (`whose')
    okl_u32 guarded;         // whether the kernel holds the programs (held.h): 1, to a network; 2, to what they find. The guard's door is `kept + 2'
    okl_u32 network;         // guarded, with a loopback of the start's own
    int     making;          // one file is made ready at a time
    okl_u64 end;             // of what is written behind this
    okl_u64 loader_device, loader_node;    // this image's file
    grant    all[kGrants];
    prepared files[kPrepared];
    running     programs[kRunning];
    socket_said sockets[kSockets];
    const char* text(okl_u32 at) const { return reinterpret_cast<const char*>(this) + at; }
};
inline constexpr okl_u32 kVersion = 4;
inline constexpr int kKept = 3;              // descriptors, from `kept' on, that no program of the start closes
inline constexpr okl_long kBookBytes = sizeof(book) + 2 * kGrants * kName;    // of which there is as much as is written

void use(book* b);
void called(const char* name);               // the program that runs here, as it finds it: it stays there
const char* own_name();
// The name of the program that process `number' runs, where it is one of this start; nullptr: it is not known.
const char* name_of(okl_u64 number);
// A name that is found as it is outside, whatever is given: this image's file, by which an image starts another.
void beside(const char* name);
book& shared();

// What a call does with a link that its name ends in. `itself': it makes, removes or moves what has the name, so a link is not followed
// though the name ends in `/', and that, `.' or `..' at the end are the kernel's to judge.
enum class last { followed, kept, itself };

// A name outside, and, where `found' has room for it (kName), the program's own for it, in which nothing is a link.
struct place {
    okl_uptr n;
    char*    found = nullptr;
    bool     read_only;
    bool     nowhere = false;    // a directory on the way to it is not there
    int      by;           // the number of the grant that shows it; -1: none does (`beside')
    enum { none, at_it, above_it } point;    // asked for with `last::itself': whether it is the place of a grant, or one lies beneath it
    char     at[kName];    // the last, for as a rule its beginning is all that is touched
};
// Where the program's `name' is, beneath a directory (a descriptor, or AT_FDCWD); an error's number where it is
// not among what the program finds. A name that is there may be of nothing: the kernel says so.
okl_long find(okl_long beneath, const char* name, last how, place& out);

// The name the program finds something at that is `outside'; -ENOENT: at none. The length without the zero. It may have several:
// `whose' is the grant it was found by (0: not known), counted from 1.
okl_long told(const char* outside, char* name, okl_uptr room, okl_u32 whose = 0, int* by = nullptr);

// BY WHICH GRANT something was found that the kernel tells by its name outside alone: where the program is, and what a descriptor is of.
// Where two grants show one directory they may differ in what may be done with it. Kept only where it is not what `told' says by itself.
void    is_here(int by, const char* outside);
void    is_of(okl_long descriptor, int by, const char* outside);
okl_u32 whose_here();
okl_u32 whose_is(okl_long descriptor);
void    is_of_the_same(okl_long descriptor, okl_long other);
void    is_where(okl_long descriptor);         // the program went to what it is of
okl_u32 whose_link(const char* outside);       // `/proc/<this process>/cwd' or `fd/<n>'; 0: another name
void    began_here(okl_u32 whose);              // as the program before it in this process left it
// This program is one of the start from now on, by its number and the name it was `called'.
void    is_run();
// What `/proc/<process>/fd/<n>' or `cwd' leads to is found by a grant that may only be read.
bool    leads_to_read_only(const char* outside);

// Whether `name' finds the file that the descriptor is of.
bool finds(const char* name, okl_long descriptor);

// A link was made, or something that is no plain file was moved: what was no link may be one.
void changed();

}  // namespace okl::lnx
