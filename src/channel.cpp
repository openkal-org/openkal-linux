// openkal.channel (openkal 0.26.3, clause 7.22), as this kernel does it.
//
// A PAIR OF LOCAL SOCKETS THAT KEEPS MESSAGE BOUNDARIES (`SOCK_SEQPACKET'), and
// the kernel's own transfer of descriptors (`SCM_RIGHTS'): a message is one
// packet, received whole or not at all, in order, and a descriptor sent is
// installed afresh in the receiver while the sender keeps its own. Nothing is
// kept in a table here (clause 7.1).
//
// EACH PACKET BEGINS WITH WHAT ITS HANDLES ARE. The kernel carries descriptors
// and not what kind of handle a descriptor was, and a receiver must hand back a
// stream as a stream and a directory as a directory. So a packet is
//
//     <count: u32> <kind: u32> x count <the caller's bytes>
//
// and the descriptors travel beside it in that order.
//
// Two things more travel with a directory (openkal 0.27.4), as bits above its kind:
// the rights it was attenuated to, which the receiver's handle has as well, and that
// two descriptors of its own follow it, the namespaces of one kept apart (apart.cpp).
// A receiver of an earlier version finds a kind it does not know, and refuses the
// packet rather than hold the directory with more than its sender had.
//
// A MESSAGE THAT DOES NOT FIT STAYS. Its size is learnt without taking it: a
// peek of its first words with MSG_TRUNC answers the packet's whole length and
// its handle count, and asks for no descriptors --- a peek that asked for them
// would install copies in this program each time.
#include "sys.h"
#include "handle.h"
#include "lent.h"
#include "rights.h"
#include "apart.h"
#include "unit.h"
#include "internal.h"
#include "local.h"
#include "without_waiting.h"
#include <openkal/conn.h>
#include <openkal/types.h>

namespace okl {
}

namespace {

constexpr okl_long af_unix = 1, sock_seqpacket = 5, sock_cloexec = 0x80000;
constexpr okl_long sol_socket = 1, scm_rights = 1, so_type = 3, so_domain = 39;
constexpr okl_long msg_peek = 0x2, msg_trunc = 0x20, msg_ctrunc = 0x8, msg_nosignal = 0x4000,
                   msg_cmsg_cloexec = 0x40000000;

constexpr kal_uintptr kMaxBytes = 65536;   // the caller's bytes in one message
constexpr kal_uintptr kMaxHandles = 64;    // the kernel's limit is 253 a message
constexpr kal_uintptr kMaxCarried = 3 * kMaxHandles;   // a directory kept apart is three descriptors

// Above a handle's kind, in the packet's word for it.
constexpr kal_u32 kKindMask = 0xffu, kApart = 0x100u, kRightsAt = 16;

struct kiovec { void* base; okl_uptr len; };
struct kmsghdr {
    void* name; unsigned namelen;
    kiovec* iov; okl_uptr iovlen;
    void* control; okl_uptr controllen;
    int flags;
};
struct kcmsghdr { okl_uptr len; int level; int type; };

constexpr okl_uptr align(okl_uptr n) { return (n + sizeof(okl_uptr) - 1) & ~(sizeof(okl_uptr) - 1); }
constexpr okl_uptr cmsg_space(okl_uptr data) { return align(sizeof(kcmsghdr)) + align(data); }
constexpr okl_uptr cmsg_len(okl_uptr data) { return align(sizeof(kcmsghdr)) + data; }

// Whether `fd' is one end of a channel: a local socket that keeps boundaries.
bool is_channel(int fd) {
    int type = 0, domain = 0;
    unsigned len = sizeof type;
    if (okl::failed(okl::sys(okl::nr_getsockopt, fd, sol_socket, so_type,
                             reinterpret_cast<okl_long>(&type), reinterpret_cast<okl_long>(&len))))
        return false;
    len = sizeof domain;
    if (okl::failed(okl::sys(okl::nr_getsockopt, fd, sol_socket, so_domain,
                             reinterpret_cast<okl_long>(&domain), reinterpret_cast<okl_long>(&len))))
        return false;
    return type == sock_seqpacket && domain == af_unix;
}

bool is_directory(int fd) {
    okl::kstat st{};
    return !okl::failed(okl::fstat(fd, &st)) && (st.mode & okl::s_ifmt) == okl::s_ifdir;
}

// The descriptor a carried handle names, or -1 when it does not name one of its
// kind. A directory's is `dir', which the caller keeps until the message is sent.
int descriptor_of(const kal_handle& c, okl::directory& dir) {
    switch (c.kind) {
        case KAL_KIND_STREAM:
        case KAL_KIND_STREAM_OWNED: {
            const okl_long fd = static_cast<okl_long>(c.h);   // a stream is a bare descriptor
            return fd >= 0 && fd < okl::kMaxDescriptor ? static_cast<int>(fd) : -1;
        }
        case KAL_KIND_DIR: {
            const int fd = dir.open(c.h);
            return fd >= 0 && is_directory(fd) ? fd : -1;
        }
        case KAL_KIND_FILE: {
            const int fd = okl::unpack(c.h);
            return fd >= 0 && !is_directory(fd) ? fd : -1;
        }
        case KAL_KIND_CONN: {
            const int fd = okl::unpack(c.h);
            return fd >= 0 && is_channel(fd) ? fd : -1;
        }
        // A kept unit's group (openkal 0.27.4, clause 7.26); any other unit is not carried.
        case KAL_KIND_JOB: return okl::unit::names(c.h) ? okl::unit::directory(c.h) : -1;
        default: return -1;
    }
}

// The kind a received descriptor is, given the kind it was sent as: a stream received is the
// receiver's own (openkal 0.27, clause 7.22).
kal_uintptr kind_received(kal_uintptr kind) {
    return kind == KAL_KIND_STREAM || kind == KAL_KIND_STREAM_OWNED ? KAL_KIND_STREAM_OWNED : kind;
}

// The handle a received descriptor becomes, of the kind it was sent as.
kal_uintptr handle_of(kal_uintptr kind, int fd) {
    return kind_received(kind) == KAL_KIND_STREAM_OWNED ? static_cast<kal_uintptr>(fd) : okl::pack(fd);
}

// The handle that descriptors received with the word `word' become; 0 where there is no
// room for it, and they are then still the caller's; a stream finds room always.
kal_uintptr take(kal_u32 word, const int* fd) {
    const kal_uintptr kind = word & kKindMask;
    if (kind == KAL_KIND_JOB) return okl::unit::received(fd[0]);
    // A handle with less is a second descriptor, as an attenuated one is anywhere.
    int own = fd[0];
    if (kind == KAL_KIND_DIR && (word >> kRightsAt) != 0 && okl::rights::attenuate(fd[0], word >> kRightsAt, -1, &own) != kal_ok) return 0;
    if ((word & kApart) != 0 && !okl::apart::adopt(own, fd[1], fd[2])) {
        if (own != fd[0]) { okl::rights::forget(own); okl::sys(okl::nr_close, own); }
        return 0;
    }
    if (own != fd[0]) okl::sys(okl::nr_close, fd[0]);
    return handle_of(kind, own);
}

}  // namespace

extern "C" {

int okl_channel_pair(kal_conn* a, kal_conn* b) {
    if (a == nullptr || b == nullptr) return kal_err_invalid;
    int fds[2] = { -1, -1 };
    const okl_long r = okl::sys(okl::nr_socketpair, af_unix, sock_seqpacket | sock_cloexec, 0,
                                reinterpret_cast<okl_long>(fds));
    if (okl::failed(r)) return okl::translate(r);
    *a = kal_conn{ okl::pack(fds[0]) };
    *b = kal_conn{ okl::pack(fds[1]) };
    return kal_ok;
}

int okl_channel_send(kal_conn c, const void* bytes, kal_uintptr len,
                     const kal_handle* handles, kal_uintptr count, bool wait) {
    const int fd = okl::unpack(c.h);
    if (fd < 0 || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr)) return kal_err_invalid;
    if (len > kMaxBytes || count > kMaxHandles) return kal_err_invalid;
    kal_u32 head[1 + kMaxHandles];
    int carried[kMaxCarried];
    okl::directory dirs[kMaxHandles];
    kal_uintptr n = 0;
    head[0] = static_cast<kal_u32>(count);
    for (kal_uintptr i = 0; i < count; ++i) {
        const int own = descriptor_of(handles[i], dirs[i]);
        if (own < 0) return handles[i].kind == KAL_KIND_JOB && handles[i].h != 0 && !okl::unit::names(handles[i].h) ? kal_err_not_supported : kal_err_invalid;
        carried[n++] = own;
        head[1 + i] = static_cast<kal_u32>(handles[i].kind);
        if (handles[i].kind != KAL_KIND_DIR) continue;
        const okl_u32 rights = okl::rights::of(own);
        // What is reached is recorded in a file of the sender's, which nothing carries.
        if ((rights & okl::rights::recorded) != 0) return kal_err_not_supported;
        head[1 + i] |= rights << kRightsAt;
        if (okl::apart::of(own, &carried[n], &carried[n + 1])) { n += 2; head[1 + i] |= kApart; }
    }
    kiovec iov[2] = { { head, (1 + count) * sizeof(kal_u32) },
                      { const_cast<void*>(bytes), len } };
    alignas(okl_uptr) unsigned char control[cmsg_space(kMaxCarried * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = len > 0 ? 2 : 1;
    if (n > 0) {
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        h->len = cmsg_len(n * sizeof(int));
        h->level = static_cast<int>(sol_socket);
        h->type = static_cast<int>(scm_rights);
        okl::copy(reinterpret_cast<char*>(control) + align(sizeof(kcmsghdr)),
                  reinterpret_cast<const char*>(carried), n * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(n * sizeof(int));
    }
    okl_long r;
    do {
        r = okl::sys(okl::nr_sendmsg, fd, reinterpret_cast<okl_long>(&m), msg_nosignal | (wait ? 0 : okl::msg_dontwait));
    } while (okl::interrupted(r));
    return okl::failed(r) ? okl::translate(r) : kal_ok;
}

int okl_channel_receive(kal_conn c, void* bytes, kal_uintptr room, kal_uintptr* len,
                        kal_handle* handles, kal_uintptr slots, kal_uintptr* count, bool wait) {
    const int fd = okl::unpack(c.h);
    if (fd < 0 || len == nullptr || count == nullptr || (room > 0 && bytes == nullptr)
        || (slots > 0 && handles == nullptr))
        return kal_err_invalid;
    // What the next message needs, without taking it (and without its descriptors).
    //
    // THE WAIT, THE LOOK AND THE TAKING ARE THREE CALLS, AND SEVERAL CONTEXTS MAY WAIT (openkal 0.27.9). Another may have had
    // the message the wait was over, and the next one has its own size and handles. So what is looked at and what is taken is
    // looked at and taken without waiting, by one context of the program at a time (claim); another program that holds the same
    // end of the connection is not held off.
    kal_u32 head[1 + kMaxHandles];
    kiovec peek_iov[1] = { { head, sizeof head } };
    kmsghdr peek{};
    peek.iov = peek_iov;
    peek.iovlen = 1;
    const auto look = [&](okl_long how) {
        okl_long r;
        do r = okl::sys(okl::nr_recvmsg, fd, reinterpret_cast<okl_long>(&peek), msg_peek | msg_trunc | how);
        while (okl::interrupted(r));
        return r;
    };
    struct turn {
        int fd;
        bool mine = true;
        explicit turn(int f) : fd(f) { while (!okl::claim(fd)) okl::sys(okl::nr_sched_yield); }
        void end() { if (mine) okl::unclaim(fd); mine = false; }
        ~turn() { end(); }
    };
    kal_uintptr n = 0, expected = 0;
    alignas(okl_uptr) unsigned char control[cmsg_space(kMaxCarried * sizeof(int))];
    kmsghdr m{};
    for (;;) {
        if (wait) {
            const okl_long r = look(0);
            if (okl::failed(r)) return okl::translate(r);
        }
        turn taking(fd);
        okl_long r = look(okl::msg_dontwait);
        if (r == -okl::e_again && wait) continue;          // another context had it
        if (okl::failed(r)) return okl::translate(r);
        if (r == 0) return kal_err_closed;                 // every packet has its count: zero is the end
        if (static_cast<okl_uptr>(r) < sizeof(kal_u32) || head[0] > kMaxHandles) return kal_err_io;
        n = head[0];
        const okl_uptr head_len = (1 + n) * sizeof(kal_u32);
        if (static_cast<okl_uptr>(r) < head_len) return kal_err_io;
        const kal_uintptr body = static_cast<kal_uintptr>(r) - head_len;
        *len = body;
        *count = n;
        if (body > room || n > slots) return kal_err_no_space;

        expected = n;
        for (kal_uintptr i = 0; i < n; ++i) if ((head[1 + i] & kApart) != 0) expected += 2;

        // Taken: the packet, and its descriptors installed close-on-exec.
        kiovec iov[2] = { { head, head_len }, { bytes, body } };
        m = kmsghdr{};
        m.iov = iov;
        m.iovlen = body > 0 ? 2 : 1;
        m.control = n > 0 ? control : nullptr;
        m.controllen = n > 0 ? cmsg_space(expected * sizeof(int)) : 0;
        do {
            r = okl::sys(okl::nr_recvmsg, fd, reinterpret_cast<okl_long>(&m), msg_cmsg_cloexec | okl::msg_dontwait);
        } while (okl::interrupted(r));
        if (r == -okl::e_again && wait) continue;          // another program had it
        if (okl::failed(r)) return okl::translate(r);
        break;
    }
    int received[kMaxCarried];
    kal_uintptr got = 0;
    if (n > 0 && m.controllen >= cmsg_len(0)) {
        const auto* h = reinterpret_cast<const kcmsghdr*>(control);
        if (h->level == sol_socket && h->type == scm_rights) {
            got = (h->len - cmsg_len(0)) / sizeof(int);
            okl::copy(reinterpret_cast<char*>(received), reinterpret_cast<const char*>(control) + align(sizeof(kcmsghdr)),
                      got * sizeof(int));
        }
    }
    const bool whole = got == expected && (m.flags & msg_ctrunc) == 0;   // as the packet said
    kal_uintptr at = 0, made = 0;
    for (; whole && made < n; ++made) {
        const kal_uintptr h = take(head[1 + made], received + at);
        const kal_uintptr kind = kind_received(head[1 + made] & kKindMask);
        // A stream's word is its descriptor, which is 0 where this program closed its input.
        if (h == 0 && kind != KAL_KIND_STREAM_OWNED) break;
        handles[made] = kal_handle{ kind, h };
        at += (head[1 + made] & kApart) != 0 ? 3 : 1;
    }
    if (whole && made == n) return kal_ok;
    for (; at < got; ++at) okl::sys(okl::nr_close, received[at]);
    for (kal_uintptr i = 0; i < made; ++i) okl_release(handles[i]);
    return whole ? kal_err_no_memory : kal_err_io;
}

void okl_channel_close(kal_conn c) {
    const int fd = okl::unpack(c.h);
    if (fd >= 0) okl::sys(okl::nr_close, fd);
}

int okl_channel_limits(kal_uintptr* bytes, kal_uintptr* handles) {
    if (bytes == nullptr || handles == nullptr) return kal_err_invalid;
    *bytes = kMaxBytes;
    *handles = kMaxHandles;
    return kal_ok;
}

kal_stream okl_channel_stream(kal_conn c) {
    const int fd = okl::unpack(c.h);
    return kal_stream{ fd < 0 ? 0u : static_cast<kal_uintptr>(fd) };
}

int okl_channel_adopt(kal_stream s, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const okl_long fd = static_cast<okl_long>(s.h);
    if (fd < 0 || fd >= okl::kMaxDescriptor || !is_channel(static_cast<int>(fd))) return kal_err_invalid;
    *out = kal_conn{ okl::pack(static_cast<int>(fd)) };
    return kal_ok;
}

// A CHANNEL REACHED BY A NAME: a listening socket of the same kind, bound where
// `kal_conn_listen' of a stream binds its own (conn.cpp), so a connector's packets wait in
// its queue until it is accepted.
int okl_channel_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out) {
    if (out == nullptr) return kal_err_invalid;
    unsigned char addr[110] = {};
    okl_long alen = 0;
    const okl::directory dir(base.h);
    if (const int rc = okl::local_address(dir, name, len, addr, alen); rc != kal_ok) return rc;
    const okl_long fd = okl::sys(okl::nr_socket, af_unix, sock_seqpacket | sock_cloexec | okl::sock_nonblock, 0);
    if (okl::failed(fd)) return okl::translate(fd);
    if (const okl_long r = okl::sys(okl::nr_bind, fd, reinterpret_cast<okl_long>(addr), alen); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);
    }
    if (const okl_long r = okl::sys(okl::nr_listen, fd, 128); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);
    }
    out->h = okl::pack(static_cast<int>(fd));
    return kal_ok;
}

int okl_channel_connect_at(kal_dir base, const char* name, kal_uintptr len, okl_u64 ns, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    unsigned char addr[110] = {};
    okl_long alen = 0;
    const okl::directory dir(base.h);
    const okl::listener_at there(dir, name, len, addr, alen);
    if (there.e != kal_ok) return there.e;
    const okl_long fd = okl::sys(okl::nr_socket, af_unix, sock_seqpacket | sock_cloexec, 0);
    if (okl::failed(fd)) return okl::translate(fd);
    if (const okl_long r = okl::connected(fd, addr, alen, ns); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);   // nothing listening: no name, or one a listener left behind
    }
    out->h = okl::pack(static_cast<int>(fd));
    return kal_ok;
}

void okl_channel_listener_close(kal_listener l) {
    const int fd = okl::unpack(l.h);
    if (fd >= 0) okl::sys(okl::nr_close, fd);
}

// A STREAM WITH HANDLES BESIDE ITS BYTES (openkal 0.27, KAL_CONN_HANDLES): the stream socket's bytes as
// written, the descriptors beside the first byte, no header --- the convention another program's
// protocol on a local socket uses. A stream, a directory, a file or an owned stream may be conveyed; a
// connection is openkal's own (a message shape carries it).
int okl_stream_send(int fd, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                    kal_uintptr* sent, bool wait) {
    if (fd < 0 || sent == nullptr || (len > 0 && bytes == nullptr) || (count > 0 && handles == nullptr))
        return kal_err_invalid;
    if (count > kMaxHandles || (count > 0 && len == 0)) return kal_err_invalid;
    int carried[kMaxHandles];
    okl::directory dirs[kMaxHandles];
    for (kal_uintptr i = 0; i < count; ++i) {
        if (handles[i].kind == KAL_KIND_CONN) return kal_err_invalid;
        if (handles[i].kind == KAL_KIND_JOB) return kal_err_not_supported;
        carried[i] = descriptor_of(handles[i], dirs[i]);
        if (carried[i] < 0) return kal_err_invalid;
        // The convention has no place for what a directory may not do.
        if (handles[i].kind == KAL_KIND_DIR && okl::rights::of(carried[i]) != 0) return kal_err_not_supported;
    }
    kiovec iov[1] = { { const_cast<void*>(bytes), len } };
    alignas(okl_uptr) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = 1;
    if (count > 0) {
        auto* h = reinterpret_cast<kcmsghdr*>(control);
        h->len = cmsg_len(count * sizeof(int));
        h->level = static_cast<int>(sol_socket);
        h->type = static_cast<int>(scm_rights);
        okl::copy(reinterpret_cast<char*>(control) + align(sizeof(kcmsghdr)),
                  reinterpret_cast<const char*>(carried), count * sizeof(int));
        m.control = control;
        m.controllen = cmsg_space(count * sizeof(int));
    }
    okl_long r;
    do {
        r = okl::sys(okl::nr_sendmsg, fd, reinterpret_cast<okl_long>(&m), msg_nosignal | (wait ? 0 : okl::msg_dontwait));
    } while (okl::interrupted(r));
    if (okl::failed(r)) return okl::translate(r);
    *sent = static_cast<kal_uintptr>(r);
    return kal_ok;
}

// Bytes, and the descriptors that arrived with them, each received as a file (the peer conveys no
// kind). With no room for handles, what arrives beside the bytes is released by the kernel.
int okl_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count, bool wait) {
    if (fd < 0 || got == nullptr || count == nullptr || (room > 0 && bytes == nullptr)
        || (slots > 0 && handles == nullptr))
        return kal_err_invalid;
    if (slots > 0 && slots < kMaxHandles) return kal_err_invalid;
    kiovec iov[1] = { { bytes, room } };
    alignas(okl_uptr) unsigned char control[cmsg_space(kMaxHandles * sizeof(int))];
    kmsghdr m{};
    m.iov = iov;
    m.iovlen = 1;
    m.control = slots > 0 ? control : nullptr;
    m.controllen = slots > 0 ? sizeof control : 0;
    okl_long r;
    do {
        r = okl::sys(okl::nr_recvmsg, fd, reinterpret_cast<okl_long>(&m), msg_cmsg_cloexec | (wait ? 0 : okl::msg_dontwait));
    } while (okl::interrupted(r));
    if (okl::failed(r)) return okl::translate(r);
    *got = static_cast<kal_uintptr>(r);
    *count = 0;
    if (slots > 0 && m.controllen >= cmsg_len(0)) {
        const auto* h = reinterpret_cast<const kcmsghdr*>(control);
        if (h->level == sol_socket && h->type == scm_rights) {
            const kal_uintptr n = (h->len - cmsg_len(0)) / sizeof(int);
            int received[kMaxHandles];
            okl::copy(reinterpret_cast<char*>(received), reinterpret_cast<const char*>(control) + align(sizeof(kcmsghdr)),
                      n * sizeof(int));
            for (kal_uintptr i = 0; i < n; ++i) handles[i] = kal_handle{ KAL_KIND_FILE, okl::pack(received[i]) };
            *count = n;
        }
    }
    return kal_ok;
}

bool okl_is_message_conn(int fd) { return is_channel(fd); }

kal_uintptr okl_conn_max_handles(void) { return kMaxHandles; }

}  // extern "C"
