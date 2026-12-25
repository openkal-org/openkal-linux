// A PROCESS IS THE PROGRAM'S OWN UNLESS THE PROGRAM SAYS OTHERWISE (openkal 0.27.5, clause 10.2):
// its definition, where it has one, is the one the linker keeps.
//
// NOTHING ELSE IS IN THIS FILE. A compiler takes a constant whose value it has seen for that
// value, weak or not (GCC 16, at every level of optimisation), so whatever read the name here
// would be compiled as though no program ever defined it.
#include <openkal/process.h>

extern "C" [[gnu::weak]] const int openkal_process_lent = 0;
// The program's own word, where what it is composed with has defined the other.
extern "C" [[gnu::weak]] const int openkal_process_own = 0;
