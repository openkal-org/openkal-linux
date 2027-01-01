#include "lent.h"

namespace okl {

// WHOEVER WRITES TO A PIPE OR A SOCKET THAT NOBODY READS IS SENT SIGPIPE, whose default ends
// the program; `kal_stream_write' reports the condition instead. In a process of its own the
// signal is ignored once, before the program begins (env.cpp). In another's the treatment is
// that program's, so the signal is withheld from this context for the length of the write,
// and the one the write raised is taken back before it is let through again. It is raised at
// the writing context and taken from what waits for that context, so no other write of the
// program loses one.
//
// A WRITE THAT MOVED SOME BYTES MAY HAVE RAISED IT AS WELL: a reader that goes away while a
// large write waits for room ends the write with the bytes it moved, and the signal.
okl_long without_sigpipe(okl_long (*write)(void*), void* what, okl_uptr len) {
    if (!lent()) return write(what);
    const ksigset pipe = ksigset{1} << (13 /* SIGPIPE */ - 1);
    ksigset before = 0, waiting = 0;
    sys(nr_rt_sigprocmask, 0 /* SIG_BLOCK */, reinterpret_cast<okl_long>(&pipe), reinterpret_cast<okl_long>(&before), sizeof pipe);
    // Where the program withholds the signal itself, one may be waiting already, and is its.
    const bool withheld = (before & pipe) != 0;
    if (withheld) sys(nr_rt_sigpending, reinterpret_cast<okl_long>(&waiting), sizeof waiting);
    const okl_long r = write(what);
    const bool may_have_raised = r == -e_pipe || (!failed(r) && static_cast<okl_uptr>(r) < len);
    if (may_have_raised && (waiting & pipe) == 0) {
        const ktimespec at_once{ 0, 0 };
        okl_long t;
        do t = sys(nr_rt_sigtimedwait, reinterpret_cast<okl_long>(&pipe), 0, reinterpret_cast<okl_long>(&at_once), sizeof pipe);
        while (interrupted(t));
    }
    if (!withheld) sys(nr_rt_sigprocmask, 2 /* SIG_SETMASK */, reinterpret_cast<okl_long>(&before), 0, sizeof before);
    return r;
}

namespace {
struct written { okl_long fd; const void* bytes; okl_uptr len; };
okl_long write_of(void* of) {
    const written& w = *static_cast<const written*>(of);
    return sys(nr_write, w.fd, reinterpret_cast<okl_long>(w.bytes), static_cast<okl_long>(w.len));
}
}  // namespace

okl_long put(okl_long fd, const void* bytes, okl_uptr len) {
    written w{ fd, bytes, len };
    return without_sigpipe(&write_of, &w, len);
}

}  // namespace okl
