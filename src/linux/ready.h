// FILES WHOSE CALLS COME WITHOUT A SIGNAL FROM THE FIRST ONE ON (ready.cpp), shared by the programs of one start.
#pragma once
#include "program.h"

namespace okl::lnx {

// Of a program's file or of what lays programs out, which this image maps itself: its number among those that are ready, or -1. A file
// that is met again and again is made ready by whoever meets it the third time.
int ready(okl_long file, const kstat& st);

// `is.from', `is.bytes': its executable part, where in the file, and how long, whole pages. `is.at': where in the kept file the same is with
// its calls replaced. `is.parts', `is.near': what they jump to, how long, and where it goes, from the beginning of that part in memory;
// `is.behind': that is behind the whole of it.
const replaced& of_ready(int number);

// What a program maps itself, a library as a rule: as it asked, and where its file is ready, that. The same for what it forbids: the
// loader of glibc takes every permission from what lies between a library's parts. And for what it takes away.
okl_long mapped(okl_long* x);
okl_long forbidden(okl_long* x);
okl_long unmapped(okl_long* x);

}  // namespace okl::lnx
