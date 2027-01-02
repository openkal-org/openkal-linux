// Whose process this is (openkal 0.27.5, SPEC.md clause 10.2).
//
// A program written above openkal has a process of its own, and this implementation arranges
// it before the program begins. A program of this system that opens an image has one that is
// that program's: how a signal is treated, the directory it works in, its root and its named
// values are what the program made them, and it changes them when it likes. Such a program
// defines `openkal_process_lent' (process.h), or what it is composed with does for every
// program it is put in; one written above openkal says then that its process is its own by
// `openkal_process_own', which stands over it. Whatever is arranged for a process asks here
// first.
#pragma once
#include "handle.h"
#include "interface.h"

namespace okl {

inline bool lent() { return openkal_process_lent != 0 && openkal_process_own == 0; }

// The named values: those the program was started with, or, in another's process, those that
// program has now (env.cpp).
char** environment();

// Where a program that ends itself was, for whoever keeps its reports (observe.cpp).
void report_abort(const char* msg, okl_uptr len, void* frame);

// execve(2) and execveat(2), for the program that takes this one's place or that of an image of it: it is begun with
// as many descriptors as this one was (env.cpp). Returns only where it was not replaced.
okl_long replace(okl_long number, okl_long a, okl_long b, okl_long c, okl_long d = 0, okl_long e = 0);

// write(2), without the signal this kernel raises at whoever writes to what nobody reads
// (lent.cpp).
okl_long put(okl_long fd, const void* bytes, okl_uptr len);

// The same for another call that writes `len' bytes to a pipe: `write' makes it, with `what'.
okl_long without_sigpipe(okl_long (*write)(void*), void* what, okl_uptr len);

// THE TWO DIRECTORIES OF ANOTHER'S PROCESS ARE NAMED AND NOT HELD. The one the program works
// in and its root are what they are whenever a name beneath them is used. A descriptor kept
// of either would go on naming the one the program has left, keep its volume from being
// unmounted, lead past a `chroot', and end when the program closes what it did not open. Two
// words that no descriptor has stand for them.
inline constexpr okl_uptr kWorkingDirectory = kMaxDescriptor + 1, kRootDirectory = kMaxDescriptor + 2;

inline const char* directory_named(okl_uptr h) {
    if (h != kWorkingDirectory && h != kRootDirectory) return nullptr;
    return !lent() ? nullptr : h == kWorkingDirectory ? "." : "/";
}

// Whether a handle is a directory's that is open, or one of the two.
inline bool is_open_directory(okl_uptr h) { return unpack(h) >= 0 || directory_named(h) != nullptr; }

// The descriptor of a directory handle for the length of an operation: the handle's own, or
// one opened for the operation and closed after it. Negative where the handle names none, as
// `unpack' answers.
class directory {
public:
    directory() = default;
    explicit directory(okl_uptr h) { open(h); }
    directory(const directory&) = delete;
    directory& operator=(const directory&) = delete;
    ~directory() { if (opened_) sys(nr_close, fd_); }

    int open(okl_uptr h) {
        fd_ = unpack(h);
        if (const char* name = directory_named(h); name != nullptr) {
            const okl_long r = openat(at_fdcwd, reinterpret_cast<okl_long>(name), o_path | o_directory | o_cloexec, 0);
            opened_ = !failed(r);
            fd_ = opened_ ? static_cast<int>(r) : -1;
        }
        return fd_;
    }
    operator int() const { return fd_; }

private:
    int  fd_ = -1;
    bool opened_ = false;
};

}  // namespace okl
