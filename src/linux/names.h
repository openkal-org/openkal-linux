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
struct replaced { okl_uptr from, bytes; okl_long at; okl_uptr parts, near; };
struct prepared {
    okl_u64  device, node, size, changed;    // which file it is
    okl_u32  state, met;
    bool     laid_here;                      // by this image, or by a library's loader
    replaced is;
};
inline constexpr okl_uptr kPrepared = 64;

struct book {
    okl_u32 size, version;
    okl_u32 links;           // counted up where a name may have become a link (`changed')
    int     kept;            // its descriptor; the next one is this image's file, by which every program is started
    okl_u32 held;            // whether the filter is on
    okl_u32 images;          // whether this image, a loader of images, runs those the programs start (openkal, clause 7.29)
    okl_u32 count;
    int     making;          // one file is made ready at a time
    okl_u64 end;             // of what is written behind this
    okl_u64 loader_device, loader_node;    // this image's file
    grant    all[kGrants];
    prepared files[kPrepared];
    const char* text(okl_u32 at) const { return reinterpret_cast<const char*>(this) + at; }
};
inline constexpr okl_u32 kVersion = 1;
inline constexpr okl_long kBookBytes = sizeof(book) + 2 * kGrants * kName;    // of which there is as much as is written

void use(book* b);
void called(const char* name);               // the program that runs here, as it finds it: it stays there
const char* own_name();
// A name that is found as it is outside, whatever is given: this image's file, by which an image starts another.
void beside(const char* name);
book& shared();

// What a call does with a link that its name ends in.
enum class last { followed, kept };

// A name outside, and, where `found' has room for it (kName), the program's own for it, in which nothing is a link.
struct place {
    okl_uptr n;
    char*    found = nullptr;
    bool     read_only;
    char     at[kName];    // the last, for as a rule its beginning is all that is touched
};
// Where the program's `name' is, beneath a directory (a descriptor, or AT_FDCWD); an error's number where it is
// not among what the program finds. A name that is there may be of nothing: the kernel says so.
okl_long find(okl_long beneath, const char* name, last how, place& out);

// The name the program finds something at that is `outside'; -ENOENT: at none. The length without the zero.
okl_long told(const char* outside, char* name, okl_uptr room);

// A link was made, or something that is no plain file was moved: what was no link may be one.
void changed();

}  // namespace okl::lnx
