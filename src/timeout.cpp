#include "sys.h"
#include "handle.h"
#include "endpoint.h"
#include "internal.h"
#include "interface.h"
#include "without_waiting.h"
#include <openkal/timeout.h>
#include <openkal/time.h>

namespace okl { int child_outcome(okl_long pid, bool block, int* status, int* terminated, bool& ended); }

// openkal.timeout upon ppoll(2), transfers that do not wait, and wait4(2).
//
// A BOUNDED OPERATION IS A BOUNDED WAIT FOR READINESS AND A TRANSFER THAT DOES NOT WAIT, for as long
// as one finds nothing and the bound is not over (without_waiting.h). Readiness is reported to every
// context that waits for one thing, so a report is no promise that the thing is still there; a
// transfer that waited would wait for the next, past the bound (openkal 0.27.9, clause 6.6).
//
// The bound is therefore upon the WAIT: a transfer that has begun is not interrupted. What cannot be
// held is said in without_waiting.cpp.

namespace {

// The bound over `once', a transfer that does not wait: what it answers, or -kal_err_again.
template <class F>
kal_intptr within(int fd, short events, okl_u64 until, F once) {
    for (unsigned missed = 0;;) {
        if (const int rc = okl::await(fd, events, until); rc != kal_ok) return -rc;
        const okl_long r = once();
        if (okl::interrupted(r)) continue;
        if (r != -okl::e_again) return okl::failed(r) ? -okl::translate(r) : static_cast<kal_intptr>(r);
        if (okl::over(until)) return -kal_err_again;
        okl::step_back(++missed, until);
    }
}

// A STREAM HANDLE IS A DESCRIPTOR AND IS NOT DECODED. stream.cpp states it in
// terms, kal_stream_read and kal_stream_write take it as one, and so must the
// wait that precedes them: the wait and the transfer that follows it have to
// name the same object or the wait answers about something else.
//
// THIS FILE USED TO DECODE IT AS AN OWNED HANDLE, AND THE DECODE SUCCEEDED.
// handle.h packs an owned handle as (generation << 32) | (fd + 1), so a bare
// descriptor N has exactly the shape of a packed handle naming N-1, and
// okl::unpack accepts it whenever generation N-1 is still zero -- which is
// every index at which no owned handle has yet been released. The wait was
// therefore performed upon descriptor N-1 and the transfer upon N.
//
// The former reading tested `unpack` and fell back when it failed, on the
// stated ground that the standard streams are not packed. That ground is
// correct and the conclusion drawn from it was not: NO stream handle is packed
// here, and of the three standard ones only kal_stdin, whose handle is zero,
// fails to decode. kal_stdout decoded to descriptor 0 and kal_stderr to 1.
//
// What a caller observed was an expiry for a stream that had bytes waiting, or
// a wait without bound inside an operation that states one, according to what
// happened to occupy the descriptor below. Both are functions of the process's
// descriptor history, so the same program answered differently when run alone
// and when run after something else -- and the index healed for good once an
// owned handle at N-1 had been released, because that advances the generation
// and makes the decode fail correctly.
int stream_fd(kal_stream s) { return static_cast<int>(s.h); }

}  // namespace

extern "C" {

kal_intptr kal_timeout_read(kal_stream s, void* buf, kal_uintptr len, kal_u64 ns) {
    // A transfer of zero bytes does not wait and is not bounded. Waiting first
    // would turn a call that always succeeds into one that can expire.
    if (len == 0) return 0;

    const int fd = stream_fd(s);
    return within(fd, okl::poll_in, okl::deadline(ns), [&] { return okl::take_now(fd, buf, len); });
}

// The whole buffer, or what had moved when the bound was over or a condition was met (clause 7.4):
// the room a report stands for may be less than what is to be written.
kal_intptr kal_timeout_write(kal_stream s, const void* buf, kal_uintptr len, kal_u64 ns) {
    if (len == 0) return 0;

    const int fd = stream_fd(s);
    const okl_u64 until = okl::deadline(ns);
    const auto* from = static_cast<const unsigned char*>(buf);
    kal_uintptr done = 0;
    for (;;) {
        const kal_intptr n = within(fd, okl::poll_out, until, [&] { return okl::give_now(fd, from + done, len - done); });
        if (n <= 0) return done != 0 ? static_cast<kal_intptr>(done) : n;
        done += static_cast<kal_uintptr>(n);
        if (done == len || okl::over(until)) return static_cast<kal_intptr>(done);
    }
}

// THE TWO OPERATIONS BELOW DO DECODE, AND THAT IS NOT AN INCONSISTENCY WITH THE
// TWO ABOVE. A listener and a datagram are owned: their handles are made by
// okl::pack and released by okl::retire, so the decode is the operation that
// recovers the descriptor and its failure is how a released handle is refused.
// A stream is borrowed and carries no generation. The four call sites divide
// exactly along that line, and the two that were wrong were the two that had a
// borrowed handle in hand.
int kal_timeout_accept(kal_listener l, kal_u64 ns, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const int fd = okl::unpack(l.h);
    if (fd < 0) return kal_err_invalid;

    const okl_u64 until = okl::deadline(ns);
    for (unsigned missed = 0;;) {
        if (const int rc = okl::await(fd, okl::poll_in, until); rc != kal_ok) return rc;
        const int e = okl::accept_now(fd, out);   // a stream or a message listener (openkal 0.27)
        if (e != kal_err_again) return e;
        if (okl::over(until)) return kal_err_again;
        okl::step_back(++missed, until);
    }
}

int kal_timeout_conn_open(kal_uintptr shape, const kal_place* at, kal_u64 ns, kal_conn* out) {
    return okl_conn_open(shape, at, ns, out);
}

kal_intptr kal_timeout_recv_from(kal_datagram d, void* buf, kal_uintptr len,
                                 kal_endpoint* from, kal_u64 ns) {
    const int fd = okl::unpack(d.h);
    if (fd < 0) return -kal_err_invalid;

    const okl_u64 until = okl::deadline(ns);
    for (unsigned missed = 0;;) {
        if (const int rc = okl::await(fd, okl::poll_in, until); rc != kal_ok) return -rc;
        const kal_intptr n = okl_datagram_recv(d, buf, len, from, false);
        if (n != -kal_err_again) return n;
        if (okl::over(until)) return n;
        okl::step_back(++missed, until);
    }
}

int kal_timeout_wait_process(kal_process p, kal_u64 ns, int* status, int* terminated) {
    if (p.h == 0) return kal_err_invalid;
    const okl_long pid = static_cast<okl_long>(p.h & 0xffffffffu);

    // THE PROGRAM'S OWN DESCRIPTOR, WHERE THE KERNEL GIVES ONE (5.3 and later,
    // openkal-linux 0.21): it becomes readable when the program ends, so the
    // wait is the kernel's own bounded wait upon it rather than a loop. Where
    // there is none, the loop below remains --- `wait4' either blocks or does
    // not wait at all, and a handler for SIGCHLD would take a facility away
    // from the program above. Either way the program is not collected here;
    // `okl_process_close' collects it, as after `kal_process_wait'.
    // A kernel that has none is asked once: a wait in short steps would ask at each, and where the call is
    // refused by a signal every asking costs one (refused.cpp).
    static int none = 0;
    const okl_long fd = __atomic_load_n(&none, __ATOMIC_RELAXED) ? -okl::e_nosys : okl::sys(okl::nr_pidfd_open, pid, 0);
    if (fd == -okl::e_nosys) __atomic_store_n(&none, 1, __ATOMIC_RELAXED);
    constexpr okl_u64 interval_ns = 1000000ull;   // one millisecond, without a descriptor
    okl_u64 waited = 0;
    for (;;) {
        bool ended = false;
        const int e = okl::child_outcome(pid, false, status, terminated, ended);
        if (e != kal_ok || ended) {
            if (!okl::failed(fd)) okl::sys(okl::nr_close, fd);
            return e;
        }
        if (ns != 0 && waited >= ns) {
            if (!okl::failed(fd)) okl::sys(okl::nr_close, fd);
            return kal_err_again;
        }
        if (!okl::failed(fd)) {
            const okl_u64 left = ns == 0 ? 0 : ns - waited;
            struct { int fd; short events, revents; } pfd{ static_cast<int>(fd), 1 /* POLLIN */, 0 };
            okl::ktimespec ts{ static_cast<okl_i64>(left / 1000000000u), static_cast<okl_i64>(left % 1000000000u) };
            const okl_u64 t0 = kal_time_monotonic();
            okl::sys(okl::nr_ppoll, reinterpret_cast<okl_long>(&pfd), 1,
                     ns == 0 ? 0 : reinterpret_cast<okl_long>(&ts), 0, 0);
            waited += kal_time_monotonic() - t0;
            continue;
        }
        okl::ktimespec ts{ 0, static_cast<okl_i64>(interval_ns) };
        okl::nanosleep(&ts, nullptr);
        waited += interval_ns;
    }
}

// The kernel states a bound in nanoseconds and the clock advances at the
// scheduler's resolution, so a bound finer than a tick is rounded up by the
// scheduler rather than refused. One millisecond is reported because it is the
// interval the child-waiting loop above polls at, and a caller asking for less
// than the coarsest of the operations here would otherwise be told a number one
// of them cannot meet.
kal_u64 kal_timeout_granularity(void) { return 1000000u; }

}  // extern "C"
