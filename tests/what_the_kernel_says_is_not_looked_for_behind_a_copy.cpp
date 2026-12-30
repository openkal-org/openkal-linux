// A program that set a named value has its environment in memory of its own, and `environ' is that. A library that is opened afterwards, as
// every library of an application of Android, begins with it: what the kernel says of the program does not lie behind it (src/env.cpp).
#include <cstring>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
import openkal.types;
import openkal.env;
import openkal.memory;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
extern "C" char** environ;

namespace {
char** g_was;
// Before openkal's own initialisers (101): an array with nothing before it, as one with no arguments, and nothing behind it that can be read.
[[gnu::constructor(100)]] void moves() {
    const long page = ::sysconf(_SC_PAGESIZE);
    auto* const two = static_cast<char*>(::mmap(nullptr, static_cast<std::size_t>(2 * page), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    ::mprotect(two + page, static_cast<std::size_t>(page), PROT_NONE);
    auto** const end = reinterpret_cast<char**>(two + page);
    static char value[] = "MOVED=yes";
    end[-4] = nullptr, end[-3] = nullptr, end[-2] = value, end[-1] = nullptr;
    g_was = environ;
    environ = end - 2;
}

UTest t{"what_the_kernel_says_is_not_looked_for_behind_a_copy", [] {
    environ = g_was;
    expect(eq(kal_memory_granularity(), static_cast<kal_uintptr>(::sysconf(_SC_PAGESIZE))));
    char b[4096];
    const auto n = kal::env::arg(0, b, sizeof b);
    expect(n > 0) << "and its arguments are known";
}};
}  // namespace
