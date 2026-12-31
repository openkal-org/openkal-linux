// What a program is shown where a start asks for more than the caller's own view (openkal 0.27.4, clauses 7.27
// to 7.29): its grants at their names, nothing outside them, a network of its own, images as programs.
#pragma once
#include "sys.h"

namespace okl { okl_long clone_on_stack(int (*fn)(void*), void* stack, int flags, void* arg); }   // task.cpp

namespace okl::view {

// What a start asks for. The first four are the caller's flags; the others are what the last steps of any
// start need to know, which a view takes in another process than the one that began them.
enum : okl_u32 {
    names    = 1u << 0,    // KAL_SPAWN_GRANT_NAMES
    confine  = 1u << 1,    // with KAL_SPAWN_CONFINE
    network  = 1u << 2,    // KAL_SPAWN_OWN_NETWORK
    images   = 1u << 3,    // KAL_SPAWN_STARTS_IMAGES
    session  = 1u << 4,    // KAL_SPAWN_NO_TERMINAL
    group    = 1u << 5,    // leads a process group of its own
    front    = 1u << 6,    // KAL_SPAWN_FOREGROUND, and the caller's group holds the terminal
    bound    = 1u << 7,    // KAL_SPAWN_BOUND_LIFETIME
    offline  = 1u << 8,    // KAL_SPAWN_NO_NETWORK
    pipes    = 1u << 9,    // SIGPIPE is to be the default again
    apart    = 1u << 10,   // no start: a directory whose changes are kept apart (apart.cpp)
};

inline constexpr okl_uptr kMaxGrants = 64;

// WHAT A START SHOWS, AS DATA: composed by the caller, used by the image it starts. Where this program may not
// make the namespaces itself, a program the administrator allowed to is given the same data in a file
// (`by_helper').
struct shown {
    int     directory;     // the caller's handle
    int     user, mount;   // the namespaces of a directory kept apart (apart.cpp), or -1
    int     read_only;
    okl_u32 name;          // where it is found, from the order's first byte
    okl_u32 source;        // what the caller finds it as
};
struct order {
    okl_u32 size;          // of the whole
    okl_u32 version;
    okl_u32 flags;
    int     report;        // where a failure, or the program's number, is written
    int     work;          // the directory it runs in
    int     program;       // the program, opened to be started
    okl_u32 work_name, program_name;   // what the caller finds them as
    okl_u32 loader;        // the program that runs images: its name
    okl_u32 count;
    okl_u64 mask;          // the signals the program begins with held: none (0.28.14; what the caller held, before)
    shown   grants[kMaxGrants];

    const char* text(okl_u32 at) const { return reinterpret_cast<const char*>(this) + at; }
    char*       text(okl_u32 at)       { return reinterpret_cast<char*>(this) + at; }
};
inline constexpr okl_u32  kVersion = 1;
inline constexpr okl_uptr kOrderBytes = okl_uptr{1} << 20;   // reserved; what is written is what is used

// Which of names, confine, network and images a start may ask for where this program runs.
okl_u32 available();
// Whether a confined program uses a directory it is sent: one that is held by what it is shown does, and one that the kernel holds to
// places (Landlock) does not.
bool takes_directories();
#if defined(OKL_LINUX_PROGRAMS)
// Whether this image has to start what the system lets nobody here start: a file that did not come with the system or the application.
bool starts_what_the_system_refuses();
// Whether this program is held by who judges programs by the names of their files: what it is refused then is refused on purpose.
bool held_by_names();
#endif
// Whether this kernel has the union of two directories a directory kept apart is (apart.cpp).
bool overlays();
// Whether a program the administrator allowed makes the namespaces.
bool by_helper();
// Whether this image lays the started program out itself (linux/program.h).
bool by_this_image();
// Whether the kernel is of a version or later.
bool kernel_from(int major, int minor);

// In the started image, its descriptors placed and its unit entered. Neither returns: a failure is reported
// and the image ends. `stack' is the end of memory for the images they start in turn, kStacks bytes.
inline constexpr okl_uptr kStacks = 192 * 1024;
[[noreturn]] void enter(order& o, char** argv, char** envp, char* stack);
[[noreturn]] void enter_by_helper(const order& o, char** argv, char** envp);

// THE HELPER. Where unprivileged programs may not use a namespace they make (Ubuntu since 23.10), a program at
// this path may, by a rule its administrator installed; it has no privilege besides. Any program for which this
// implementation is the whole environment is one when it is started under this name (start.cpp), so the program
// that is installed is the loader the user already has.
inline constexpr char kHelper[] = "/usr/local/libexec/openkal-start";
[[noreturn]] void help(char** argv, char** envp);   // `argv' is its own
[[noreturn]] void prepare();                        // installs it, for an administrator (prepare.cpp)
[[noreturn]] void unprepare();                      // takes back what prepare() installed

// THE LAST STEPS OF A START, WHICH EVERY START TAKES (process.cpp): the unit's process group, the terminal,
// the caller's end, the signals. `caller' is the caller's number where this image can see it, or 0.
okl_long settle(okl_u32 flags, int report, okl_long caller, okl_u64 mask);
// The digits of the number an environment's values were written for (process.cpp, `vector::stamp').
void stamp(char** envp);

// A directory whose changes are kept apart (apart.cpp): made in this image, which ends; the answer goes to
// `report', a socket. And a detached copy of one, made where it is mounted: its descriptor.
[[noreturn]] void make_apart(order& o, char* stack);
okl_long copy_of_apart(const shown& g, const char* beneath, char* stack);

// The kernel's calls the two arrangements share.
okl_long copy_of(const char* name, okl_long flags);              // a detached copy of a tree, by its name
okl_long attach(okl_long tree, const char* at);                  // at a name; the descriptor is released
okl_long read_only(okl_long directory, const char* name, okl_long flags);
okl_long mount(const char* what, const char* at, const char* kind, okl_long flags, const char* options);
okl_long refused(okl_long r);
inline constexpr char kFormats[] = "/proc/sys/fs/binfmt_misc";
// A list of program formats that has `loader' run images, and those of `also' (as the list takes them, `count' of them): its descriptor.
okl_long register_images(const char* loader, const char* const* also = nullptr, int count = 0);
okl_long raise_loopback();                                        // the network's `lo', brought up
okl_long make_directories(const char* path);                     // every one of `path' that is not there

// This process's names and numbers mapped to themselves in the namespace it has just entered, or `inside' for
// both.
okl_long map_ids(okl_long self, okl_long inside_user, okl_long user, okl_long inside_group, okl_long group);

}  // namespace okl::view
