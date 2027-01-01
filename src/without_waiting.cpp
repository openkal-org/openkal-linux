// Transfers that do not wait, upon what this kernel gives (without_waiting.h).
//
// WHAT EACH KIND OF DESCRIPTOR HAS, asked in this order:
//
//   a socket            recv(2) and send(2) with MSG_DONTWAIT, on every kernel
//   what takes it       preadv2(2) and pwritev2(2) with RWF_NOWAIT: a pipe of pipe(2), an
//                       eventfd, and more as the kernel is newer
//   a file of a volume  the ordinary call: it waits for the device or for who holds the volume
//                       (a disk, a server, a FUSE program), which a report of readiness never
//                       covered and no flag shortens
//   a named pipe, and a pipe of an older kernel
//                       splice(2) with SPLICE_F_NONBLOCK, by way of a pipe made for the call
//   a terminal          the same terminal opened once more, without waiting, by the descriptor's
//                       name in /proc
//
// WHAT REMAINS: a terminal's master side, a terminal that cannot be opened again (no /proc, not
// this user's, held for one opener), another character device, and on a kernel without
// RWF_NOWAIT an eventfd or the like. There the contexts of this program take turns: one looks
// again and makes the ordinary call, the others wait out their bounds. A context that reads or
// writes without a bound, or another program that holds the same end, can still take what was
// seen in between, and the call then waits past the bound. A write there is made in pieces small
// enough for the room a report stands for, which a terminal's master side does not promise.
#include "without_waiting.h"
#include "handle.h"
#include "lent.h"
#include "names.h"
#include <openkal/time.h>

namespace {

constexpr okl_long rwf_nowait = 0x00000008, splice_f_nonblock = 2, o_noctty = 0400;
constexpr okl_long tiocgptn = 0x80045430, tiocgdev = 0x80045432;
constexpr okl_uptr kRoomOfAPipe = 4096, kRoomOfATerminal = 128, kThroughAPipe = 65536;
constexpr okl_long kUntried = -4096;   // no pipe to go through: not an answer of the kernel's

struct kiovec { const void* base; okl_uptr len; };

// Whether the kernel answered that it has no such way, rather than what came of it.
bool refused(okl_long r) {
    return r == -okl::e_opnotsupp || r == -okl::e_nosys || r == -okl::e_inval || r == -okl::e_perm;
}

okl_u32 kind_of(int fd) {
    okl::kstat st{};
    return okl::failed(okl::fstat(fd, &st)) ? 0u : st.mode & okl::s_ifmt;
}
constexpr okl_u32 kFifo = 0010000, kCharacter = 0020000, kBlock = 0060000;
bool of_a_volume(okl_u32 kind) { return kind == okl::s_ifreg || kind == okl::s_ifdir || kind == kBlock; }
bool does_not_wait(int fd) {
    const okl_long f = okl::sys(okl::nr_fcntl, fd, 3 /* F_GETFL */);
    return !okl::failed(f) && (f & okl::o_nonblock) != 0;
}

bool terminal(int fd, okl::ktermios& t) {
    return !okl::failed(okl::sys(okl::nr_ioctl, fd, 0x5401 /* TCGETS */, reinterpret_cast<okl_long>(&t)));
}

// What poll reports of `fd' at this moment.
short now_of(int fd, short events) {
    okl::kpollfd p{ fd, events, 0 };
    const okl::ktimespec at_once{ 0, 0 };
    const okl_long r = okl::sys(okl::nr_ppoll, reinterpret_cast<okl_long>(&p), 1, reinterpret_cast<okl_long>(&at_once), 0, 0);
    return r > 0 ? p.revents : short{0};
}

okl_long read_of(int fd, void* buf, okl_uptr len) {
    return okl::sys(okl::nr_read, fd, reinterpret_cast<okl_long>(buf), static_cast<okl_long>(len));
}

// THE SAME TERMINAL OPENED ONCE MORE has flags of its own. Never a master side, whose name opens
// another pair; and only where the kernel says that both are one device.
okl_long opened_again(int fd, okl_long access) {
    unsigned number = 0, mine = 0, its = 0;
    if (!okl::failed(okl::sys(okl::nr_ioctl, fd, tiocgptn, reinterpret_cast<okl_long>(&number)))) return -1;
    const okl::descriptor_name name(fd);
    const okl_long again = okl::openat(okl::at_fdcwd, reinterpret_cast<okl_long>(name.buf),
                                       access | okl::o_nonblock | o_noctty | okl::o_cloexec, 0);
    if (okl::failed(again)) return -1;
    if (okl::failed(okl::sys(okl::nr_ioctl, fd, tiocgdev, reinterpret_cast<okl_long>(&mine)))
        || okl::failed(okl::sys(okl::nr_ioctl, again, tiocgdev, reinterpret_cast<okl_long>(&its))) || mine != its) {
        okl::sys(okl::nr_close, again);
        return -1;
    }
    return again;
}

okl_long splice(int from, int to, okl_uptr len) {
    return okl::sys(okl::nr_splice, from, 0, to, 0, static_cast<okl_long>(len), splice_f_nonblock);
}

// Out of a pipe into one made for the call, which takes no more than there is room for in `buf'
// and waits for nothing; then out of that one, which holds it.
okl_long taken_through_a_pipe(int fd, void* buf, okl_uptr len) {
    int through[2] = { -1, -1 };
    if (okl::failed(okl::sys(okl::nr_pipe2, reinterpret_cast<okl_long>(through), okl::o_cloexec | okl::o_nonblock)))
        return kUntried;
    okl_long n = splice(fd, through[1], len < kThroughAPipe ? len : kThroughAPipe);
    okl_long had = 0;
    while (had < n) {
        const okl_long r = read_of(through[0], static_cast<char*>(buf) + had, static_cast<okl_uptr>(n - had));
        if (okl::interrupted(r)) continue;
        if (r <= 0) break;
        had += r;
    }
    okl::sys(okl::nr_close, through[0]);
    okl::sys(okl::nr_close, through[1]);
    return n > 0 ? had : n;
}

// Into a pipe made for the call, and from there as much as the other takes without waiting; the
// rest goes with the pipe. What a pipe takes whole (PIPE_BUF) is one piece of it, and is moved whole.
struct moving { int from, to; okl_uptr len; };
okl_long move(void* of) {
    const moving& m = *static_cast<const moving*>(of);
    return splice(m.from, m.to, m.len);
}
okl_long given_through_a_pipe(int fd, const void* bytes, okl_uptr len) {
    int through[2] = { -1, -1 };
    if (okl::failed(okl::sys(okl::nr_pipe2, reinterpret_cast<okl_long>(through), okl::o_cloexec | okl::o_nonblock)))
        return kUntried;
    okl_long r = okl::sys(okl::nr_write, through[1], reinterpret_cast<okl_long>(bytes),
                          static_cast<okl_long>(len < kThroughAPipe ? len : kThroughAPipe));
    if (r > 0) {
        moving m{ through[0], fd, static_cast<okl_uptr>(r) };
        r = okl::without_sigpipe(&move, &m, m.len);
    }
    okl::sys(okl::nr_close, through[0]);
    okl::sys(okl::nr_close, through[1]);
    return r;
}

okl_long take_in_turn(int fd, void* buf, okl_uptr len) {
    if (!okl::claim(fd)) return -okl::e_again;
    const okl_long r = now_of(fd, okl::poll_in) != 0 ? read_of(fd, buf, len) : -okl::e_again;
    okl::unclaim(fd);
    return r;
}
okl_long give_in_turn(int fd, const void* bytes, okl_uptr len, okl_uptr piece) {
    if (!okl::claim(fd)) return -okl::e_again;
    const okl_long r = now_of(fd, okl::poll_out) != 0 ? okl::put(fd, bytes, len < piece ? len : piece) : -okl::e_again;
    okl::unclaim(fd);
    return r;
}

struct vectored { int fd; const kiovec* v; };
okl_long write_now(void* of) {
    const vectored& w = *static_cast<const vectored*>(of);
    return okl::sys(okl::nr_pwritev2, w.fd, reinterpret_cast<okl_long>(w.v), 1, -1, -1, rwf_nowait);
}

}  // namespace

namespace okl {

okl_u64 deadline(okl_u64 ns) {
    if (ns == 0) return 0;
    const okl_u64 now = kal_time_monotonic();
    return now + ns < now ? ~okl_u64{0} : now + ns;
}

bool over(okl_u64 until) { return until != 0 && kal_time_monotonic() >= until; }

int await(int fd, short events, okl_u64 until) {
    kpollfd p{ fd, events, 0 };
    for (;;) {
        ktimespec left{};
        if (until != 0) {
            const okl_u64 now = kal_time_monotonic();
            const okl_u64 ns = now < until ? until - now : 0;
            left.sec  = static_cast<okl_i64>(ns / 1000000000ull);
            left.nsec = static_cast<okl_i64>(ns % 1000000000ull);
        }
        const okl_long r = sys(nr_ppoll, reinterpret_cast<okl_long>(&p), 1,
                               until != 0 ? reinterpret_cast<okl_long>(&left) : 0, 0, 0);
        // What an interrupted wait is left with is read from the clock, so no signal begins the bound again.
        if (interrupted(r)) continue;
        if (failed(r)) return translate(r);
        if (r > 0) return kal_ok;
        if (over(until)) return kal_err_again;
    }
}

void step_back(unsigned missed, okl_u64 until) {
    if (missed < 4) return;
    okl_u64 ns = 1000000;
    if (until != 0) {
        const okl_u64 now = kal_time_monotonic();
        const okl_u64 left = now < until ? until - now : 0;
        if (left < ns) ns = left;
    }
    const ktimespec moment{ 0, static_cast<okl_i64>(ns) };
    nanosleep(&moment, nullptr);
}

namespace {
okl_u32 g_claimed[kMaxDescriptor / 32];
okl_u32 bit(int fd) { return okl_u32{1} << (static_cast<unsigned>(fd) % 32); }
okl_u32& word_of(int fd) { return g_claimed[static_cast<unsigned>(fd) % kMaxDescriptor / 32]; }
}

bool claim(int fd) { return (__atomic_fetch_or(&word_of(fd), bit(fd), __ATOMIC_ACQUIRE) & bit(fd)) == 0; }
void unclaim(int fd) { __atomic_fetch_and(&word_of(fd), ~bit(fd), __ATOMIC_RELEASE); }
void unclaim_all() { for (auto& word : g_claimed) if (word != 0) word = 0; }

okl_long take_now(int fd, void* buf, okl_uptr len) {
    okl_long r = sys(nr_recvfrom, fd, reinterpret_cast<okl_long>(buf), static_cast<okl_long>(len), msg_dontwait, 0, 0);
    if (r != -e_notsock) return r;
    const kiovec v{ buf, len };
    r = sys(nr_preadv2, fd, reinterpret_cast<okl_long>(&v), 1, -1, -1, rwf_nowait);
    if (!failed(r) || (r != -e_again && !refused(r))) return r;
    const okl_u32 kind = kind_of(fd);
    // A file whose bytes are not in memory answers -e_again, and no report would follow.
    if (of_a_volume(kind)) return read_of(fd, buf, len);
    if (r == -e_again) return r;
    if (does_not_wait(fd)) return read_of(fd, buf, len);
    if (kind == kFifo) {
        r = taken_through_a_pipe(fd, buf, len);
        return r != kUntried ? r : take_in_turn(fd, buf, len);
    }
    ktermios t{};
    if (kind != kCharacter || !terminal(fd, t)) return take_in_turn(fd, buf, len);
    const okl_long again = opened_again(fd, o_rdonly);
    if (again < 0) return take_in_turn(fd, buf, len);
    r = read_of(static_cast<int>(again), buf, len);
    sys(nr_close, again);
    // A terminal that was left to give what there is (VMIN 0) answers nothing with 0, which is its
    // end only where it was hung up.
    if (r == 0 && (t.lflag & t_icanon) == 0 && t.cc[v_min] == 0 && (now_of(fd, poll_in) & 0x10 /* POLLHUP */) == 0)
        return -e_again;
    return r;
}

okl_long give_now(int fd, const void* bytes, okl_uptr len) {
    okl_long r = sys(nr_sendto, fd, reinterpret_cast<okl_long>(bytes), static_cast<okl_long>(len),
                     msg_dontwait | msg_nosignal, 0, 0);
    if (r != -e_notsock) return r;
    const kiovec v{ bytes, len };
    vectored w{ fd, &v };
    r = without_sigpipe(&write_now, &w, len);
    if (!failed(r) || (r != -e_again && !refused(r))) return r;
    const okl_u32 kind = kind_of(fd);
    if (of_a_volume(kind)) return put(fd, bytes, len);
    if (r == -e_again) return r;
    if (does_not_wait(fd)) return put(fd, bytes, len);
    if (kind == kFifo) {
        r = given_through_a_pipe(fd, bytes, len);
        return r != kUntried ? r : give_in_turn(fd, bytes, len, kRoomOfAPipe);
    }
    ktermios t{};
    if (kind != kCharacter || !terminal(fd, t)) return give_in_turn(fd, bytes, len, kRoomOfAPipe);
    const okl_long again = opened_again(fd, o_wronly);
    if (again < 0) return give_in_turn(fd, bytes, len, kRoomOfATerminal);
    r = sys(nr_write, again, reinterpret_cast<okl_long>(bytes), static_cast<okl_long>(len));
    sys(nr_close, again);
    return r;
}

int accept_now(int fd, kal_conn* out) {
    okl_long r;
    do r = sys(nr_accept4, fd, 0, 0, sock_cloexec); while (interrupted(r));
    if (failed(r)) return translate(r);
    out->h = pack(static_cast<int>(r));
    if (out->h == 0) { sys(nr_close, r); return kal_err_no_memory; }
    return kal_ok;
}

}  // namespace okl
