// What the system does not tell a program (untold.h).
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "direct.h"
#include "numbers.h"
#include "untold.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

// --- files ---------------------------------------------------------------------------------

struct system_said { okl_long up; okl_ulong load[3], memory[6]; unsigned short programs; char rest[64]; };    // sysinfo(2)
struct system_named { char system[65], node[65], release[65], version[65], machine[65], domain[65]; };         // uname(2)

// Hundredths, which is what a tick of `/proc' is.
okl_u64 hundredths(okl_long clock) {
    ktimespec t{ 0, 0 };
    ask(nr_clock_gettime, clock, as(&t));
    return static_cast<okl_u64>(t.sec) * 100 + static_cast<okl_u64>(t.nsec) / 10000000;
}
void in_seconds(text& t, okl_u64 v) { t << v / 100 << (v % 100 < 10 ? ".0" : ".") << v % 100; }

// Every processor is said to have done nothing: what it did is not to be known.
void processors(text& t) {
    unsigned char may[128];
    const okl_long n = ask(nr_sched_getaffinity, 0, sizeof may, as(may));
    okl_u64 count = 0;
    for (okl_long i = 0; i < n; ++i) for (int b = 0; b < 8; ++b) count += may[i] >> b & 1;
    if (count == 0) count = 1;
    const okl_u64 up = hundredths(7 /* CLOCK_BOOTTIME */);
    t << "cpu  0 0 0 " << up * count << " 0 0 0 0 0 0\n";
    for (okl_u64 k = 0; k < count; ++k) t << "cpu" << k << " 0 0 0 " << up << " 0 0 0 0 0 0\n";
    t << "intr 0\nctxt 0\nbtime " << (hundredths(0 /* CLOCK_REALTIME */) - up) / 100 << "\nprocesses 0\nprocs_running 1\nprocs_blocked 0\n";
}

}  // namespace

okl_long untold_file(const char* outside, okl_long flags) {
    char room[8192];
    text t(room, sizeof room);
    system_said now{};
    system_named own{};
    ask(nr_sysinfo, as(&now));
    ask(c_uname, as(&own));
    if (equal(outside, "/proc/stat")) processors(t);
    else if (equal(outside, "/proc/uptime")) in_seconds(t, hundredths(7)), t << " ", in_seconds(t, hundredths(7)), t << "\n";
    else if (equal(outside, "/proc/loadavg")) {
        for (const okl_ulong l : now.load) in_seconds(t, static_cast<okl_u64>(l) * 100 >> 16), t << " ";
        t << "1/" << static_cast<okl_u64>(now.programs) << " " << static_cast<okl_u64>(ask(nr_getpid)) << "\n";
    } else if (equal(outside, "/proc/version")) t << own.system << " version " << own.release << " " << own.version << "\n";
    else if (equal(outside, "/proc/sys/kernel/osrelease")) t << own.release << "\n";
    else if (equal(outside, "/proc/sys/kernel/ostype")) t << own.system << "\n";
    else return -e_acces;
    const okl_long f = ask(nr_memfd_create, as(outside), (flags & o_cloexec) != 0 ? 1 /* MFD_CLOEXEC */ : 0);
    if (failed(f)) return -e_acces;
    ask(nr_write, f, as(room), static_cast<okl_long>(t.n));
    ask(nr_lseek, f, 0, 0);
    return f;
}

// --- terminals -----------------------------------------------------------------------------

okl_long terminal(okl_long descriptor, okl_long request, terminal_set& now) {
    if (const okl_long r = ask(c_ioctl, descriptor, request, as(&now)); r != -e_acces) return r;
    // The first form has all but the speeds' numbers, which it tells by a code (CBAUD).
    static constexpr okl_u32 known[] = { 0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400 };
    static constexpr okl_u32 more[] = { 0, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000, 3000000, 3500000, 4000000 };
    constexpr okl_u32 codes = 0x100f, any = 0x1000;
    constexpr okl_long kFirst = 36;    // termios, which the later form begins with
    struct { alignas(terminal_set) char at[kFirst]; } first;
    const auto speed = [](okl_u32 code) { return (code & any) != 0 ? more[code & 15] : known[code & 15]; };
    if (static_cast<unsigned>(request) == 0x802c542a) {
        const okl_long r = ask(c_ioctl, descriptor, 0x5401 /* TCGETS */, as(&first));
        if (failed(r)) return r;
        copy(&now, first.at, kFirst);
        now.out_speed = speed(now.control & codes);
        const okl_u32 in = now.control >> 16 & codes;
        now.in_speed = in == 0 ? now.out_speed : speed(in);
        return r;
    }
    // A speed that has no code is that of a line, and no line is here.
    terminal_set to = now;
    if ((to.control & codes) == any) {
        okl_u32 code = 15;    // B38400, a new terminal's
        for (okl_u32 i = 0; i < 16; ++i) {
            if (known[i] == to.out_speed) code = i;
            if (i != 0 && more[i] == to.out_speed) code = any | i;
        }
        to.control = (to.control & ~codes) | code;
    }
    if ((to.control >> 16 & codes) == any) to.control &= ~(codes << 16);    // as the other one
    copy(first.at, reinterpret_cast<const char*>(&to), kFirst);
    return ask(c_ioctl, descriptor, 0x5402 /* TCSETS */ + (request & 0xffff) - 0x542b, as(&first));
}

// --- the network's links -------------------------------------------------------------------
//
// THE PROGRAM'S SOCKET IS REPLACED BY ONE OF THIS SYSTEM'S OWN KIND once the kernel has refused it the list: nobody but the kernel puts a
// message into a socket of the network's. It has a name of no file, whose bytes are those a socket of the network's has at the same
// places: the port, and who a message is from (0: the kernel). What the program asks of it later the kernel is asked here, and the
// answer handed on.

namespace {

// sockaddr_nl, as far as `mark'; and the whole a sockaddr_un, whose path begins at `none' with a zero.
struct name { unsigned short family, none; okl_u32 port, groups, mark; };
constexpr okl_u32 kOfTheNetwork = 12;
constexpr unsigned short kUnix = 1;
constexpr okl_u32 kOurs = 0x6b6c6e6b;    // `groups' has a number then, for a port may be had again while one is held

struct message { okl_u32 size; unsigned short kind, flags; okl_u32 number, port; };
struct about { unsigned char family, bits, more, scope; okl_u32 link; };    // ifaddrmsg
struct link { unsigned char family, none; unsigned short type; okl_u32 number, flags, changed; };    // ifinfomsg
constexpr unsigned short kEnd = 3, kNewLink = 16, kLinks = 18, kAddresses = 22, kOfMany = 2, kAll = 0x301;    // NLM_F_REQUEST | NLM_F_DUMP
constexpr okl_uptr kPage = 4096;    // a program has room for an answer of one page

struct descriptor {
    okl_long at;
    explicit descriptor(okl_long f) : at(f) {}
    descriptor(const descriptor&) = delete;
    ~descriptor() { if (at >= 0) ask(nr_close, at); }
};

bool is_ours(okl_long fd, name& it) {
    okl_u32 n = sizeof it;
    return !failed(ask(nr_getsockname, fd, as(&it), as(&n))) && n == sizeof it && it.family == kUnix && it.none == 0 && it.mark == kOurs;
}

// A message of the network's asked of the kernel, and each part of the answer given to `part' (its bytes, how many).
template <class Part> okl_long asked_of_the_kernel(const void* what, okl_long size, Part&& part) {
    const descriptor own(ask(nr_socket, kNetlink, 3 /* SOCK_RAW */ | o_cloexec, 0));
    if (failed(own.at)) return own.at;
    const name kernel{ kNetlink, 0, 0, 0, 0 };
    if (const okl_long r = ask(nr_sendto, own.at, as(what), size, 0x4000 /* MSG_NOSIGNAL: by it tests/linux/starter.cpp knows this one */, as(&kernel), kOfTheNetwork); failed(r)) return r;
    alignas(message) char b[2 * kPage];
    for (;;) {
        const okl_long n = ask(nr_recvfrom, own.at, as(b), page_size() > kPage ? sizeof b : kPage, 0, 0, 0);
        if (n == -e_intr) continue;
        if (n <= 0) return n;
        if (const okl_long r = part(b, n); failed(r)) return r;
        for (okl_long at = 0; at + static_cast<okl_long>(sizeof(message)) <= n;) {
            const auto& m = *reinterpret_cast<const message*>(b + at);
            if (m.kind == kEnd || m.kind == 2 /* NLMSG_ERROR */ || (m.flags & kOfMany) == 0) return 0;
            if (m.size < sizeof m) return -e_inval;
            at += (m.size + 3) & ~3u;
        }
    }
}

// What is said to the program, a part at a time.
struct answer_to {
    okl_long from;
    name     to;
    message  asked;
    okl_uptr n = 0;
    alignas(message) char b[kPage];
    okl_long give(const void* what, okl_long size) { return ask(nr_sendto, from, as(what), size, 0x40 /* MSG_DONTWAIT */, as(&to), sizeof to); }
    void put(const void* p, okl_uptr k) {
        copy(b + n, static_cast<const char*>(p), k);
        for (n += k; n % 4 != 0;) b[n++] = 0;
    }
    void attribute(unsigned short kind, const void* p, okl_uptr k) {
        const unsigned short h[2] = { static_cast<unsigned short>(4 + k), kind };
        put(h, 4), put(p, k);
    }
    message begun(unsigned short kind) const { return { 0, kind, kOfMany, asked.number, to.port }; }
};

// The links that have an address, by which alone they are known, and what is told of each by its name.
okl_long give_links(answer_to& out) {
    okl_u32 seen[128];
    okl_uptr count = 0;
    struct { message m; about a; } all{ { sizeof all, kAddresses, kAll, 1, 0 }, {} };
    const okl_long r = asked_of_the_kernel(&all, sizeof all, [&](const char* b, okl_long n) -> okl_long {
        for (okl_long at = 0; at + static_cast<okl_long>(sizeof(message) + sizeof(about)) <= n;) {
            const auto& m = *reinterpret_cast<const message*>(b + at);
            if (m.size < sizeof m) break;
            const okl_u32 number = reinterpret_cast<const about*>(&m + 1)->link;
            okl_uptr k = 0;
            while (k < count && seen[k] < number) ++k;
            if (m.kind == 20 /* RTM_NEWADDR */ && count < 128 && (k == count || seen[k] != number)) {
                for (okl_uptr j = count++; j > k; --j) seen[j] = seen[j - 1];
                seen[k] = number;
            }
            at += (m.size + 3) & ~3u;
        }
        return 0;
    });
    if (failed(r)) return r;
    const descriptor any(ask(nr_socket, 2 /* AF_INET */, 2 /* SOCK_DGRAM */ | o_cloexec, 0));
    for (okl_uptr k = 0; k < count; ++k) {
        struct { char name[16]; union { int number; short flags; char room[24]; }; } it{};    // ifreq
        it.number = static_cast<int>(seen[k]);
        if (failed(ask(nr_ioctl, any.at, 0x8910 /* SIOCGIFNAME */, as(&it)))) continue;
        link l{ 0, 0, static_cast<unsigned short>(equal(it.name, "lo") ? 772 : 1), seen[k], 0, 0 };    // ARPHRD_LOOPBACK, ARPHRD_ETHER
        if (!failed(ask(nr_ioctl, any.at, 0x8913 /* SIOCGIFFLAGS */, as(&it)))) l.flags = static_cast<unsigned short>(it.flags);
        if (out.n + 128 > kPage) {
            if (const okl_long e = out.give(out.b, static_cast<okl_long>(out.n)); failed(e)) return e;
            out.n = 0;
        }
        const okl_uptr from = out.n;
        const message m = out.begun(kNewLink);
        out.put(&m, sizeof m), out.put(&l, sizeof l), out.attribute(3 /* IFLA_IFNAME */, it.name, length(it.name) + 1);
        if (!failed(ask(nr_ioctl, any.at, 0x8921 /* SIOCGIFMTU */, as(&it)))) out.attribute(4 /* IFLA_MTU */, &it.number, 4);
        reinterpret_cast<message*>(out.b + from)->size = static_cast<okl_u32>(out.n - from);
    }
    struct { message m; okl_u32 error; } end{ out.begun(kEnd), 0 };
    end.m.size = sizeof end;
    out.put(&end, sizeof end);
    return out.give(out.b, static_cast<okl_long>(out.n));
}

// The kernel's own answer, handed on in the name of the program's port.
okl_long give_what_the_kernel_says(answer_to& out, const void* what, okl_long size) {
    return asked_of_the_kernel(what, size, [&](char* b, okl_long n) {
        for (okl_long at = 0; at + static_cast<okl_long>(sizeof(message)) <= n;) {
            auto& m = *reinterpret_cast<message*>(b + at);
            m.port = out.to.port;
            if (m.size < sizeof m) break;
            at += (m.size + 3) & ~3u;
        }
        return out.give(b, n);
    });
}

okl_long replaced_and_asked(okl_long fd, const message& asked, const void* what, okl_long size) {
    static okl_u32 number = 0;
    const okl_u32 one = __atomic_add_fetch(&number, 1, __ATOMIC_RELAXED);
    answer_to out{ .from = ask(nr_socket, kUnix, 2 /* SOCK_DGRAM */ | o_cloexec, 0), .to = {}, .asked = asked, .b = {} };
    const descriptor from(out.from);
    if (failed(out.from)) return out.from;
    const name kernel{ kUnix, 0, 0, one, static_cast<okl_u32>(ask(nr_getpid)) };
    if (const okl_long r = ask(nr_bind, out.from, as(&kernel), sizeof kernel); failed(r)) return r;
    const bool ours = is_ours(fd, out.to);
    const descriptor its(ours ? -1 : ask(nr_socket, kUnix, 2 | o_cloexec, 0));
    if (!ours) {
        okl_u32 n = sizeof out.to;
        if (const okl_long r = ask(nr_getsockname, fd, as(&out.to), as(&n)); failed(r)) return r;
        out.to = { kUnix, 0, out.to.port, one, kOurs };
        if (const okl_long r = ask(nr_bind, its.at, as(&out.to), sizeof out.to); failed(r)) return r;
    }
    if (const okl_long r = asked.kind == kLinks ? give_links(out) : give_what_the_kernel_says(out, what, size); failed(r) || ours) return r;
    if (const okl_long f = ask(nr_fcntl, fd, 3 /* F_GETFL */); !failed(f)) ask(nr_fcntl, its.at, 4 /* F_SETFL */, f);
    return ask(nr_dup3, its.at, fd, (ask(nr_fcntl, fd, 1 /* F_GETFD */) & fd_cloexec) != 0 ? o_cloexec : 0);
}

}  // namespace

// A port of the kernel's choice is had by a connection to the kernel as well.
okl_long netlink_bind(const okl_long* x) {
    const okl_long r = ask(nr_bind, x[0], x[1], x[2]);
    const auto& wanted = *reinterpret_cast<const name*>(x[1]);
    if (r != -e_acces || wanted.groups != 0) return r;    // whose news it is to hear
    const name kernel{ kNetlink, 0, 0, 0, 0 };
    return failed(ask(nr_connect, x[0], as(&kernel), kOfTheNetwork)) ? r : 0;
}

okl_long netlink_send(const okl_long* x) {
    const okl_long r = ask(nr_sendto, x[0], x[1], x[2], x[3], x[4], x[5]);
    if ((r != -e_acces && r != -e_inval) || x[2] < static_cast<okl_long>(sizeof(message))) return r;
    message m;
    copy(&m, reinterpret_cast<const void*>(x[1]), sizeof m);
    name it{};
    const bool ours = is_ours(x[0], it);
    if (!ours && (r != -e_acces || (m.flags & kAll) != kAll)) return r;
    const okl_long done = replaced_and_asked(x[0], m, reinterpret_cast<const void*>(x[1]), x[2]);
    return failed(done) ? (ours ? done : r) : x[2];
}

okl_long socket_name(const okl_long* x) {
    const okl_u32 room = static_cast<okl_ulong>(x[2]) < 4096 ? 0 : *reinterpret_cast<const okl_u32*>(x[2]);
    const okl_long r = ask(nr_getsockname, x[0], x[1], x[2]);
    name it;
    if (failed(r) || !is_ours(x[0], it)) return r;
    it.family = kNetlink, it.groups = 0;
    copy(reinterpret_cast<char*>(x[1]), &it, room < kOfTheNetwork ? room : kOfTheNetwork);
    *reinterpret_cast<okl_u32*>(x[2]) = kOfTheNetwork;
    return r;
}

}  // namespace okl::lnx
#endif
