#include "sys.h"
#include "handle.h"
#include "lent.h"
#include "endpoint.h"
#include "local.h"
#include "names.h"
#include "rights.h"
#include <openkal/conn.h>
#include <openkal/time.h>

// openkal.net upon the kernel's socket calls.
//
// A CONNECTION IS AN OWNED HANDLE AND THE STREAM IS BORROWED FROM IT, exactly as
// kal_file and okl_fs_stream are here. The owned handle carries a generation so
// that a released one stops being valid, which clause 7.2 requires; the stream
// it yields is the bare descriptor, because that is what openkal.stream's
// transfer operations take. The interface was changed to this shape after the
// first form --- an owned kal_stream --- turned out not to be implementable
// under clause 7.2 at all.

namespace {

// Both handle kinds are descriptors, and both use the packing in handle.h. The
// generation makes a released handle stop being valid, which clause 7.2
// requires and which a bare descriptor could not provide: the kernel reuses the
// lowest free number, so a stale word would name whatever was opened next.
int fd_of(kal_conn c)     { return okl::unpack(c.h); }
int fd_of(kal_listener l) { return okl::unpack(l.h); }

int report_address(okl_long call, int fd, kal_endpoint* out) {
    if (out == nullptr) return kal_err_invalid;
    if (fd < 0) return kal_err_invalid;
    okl::ksockaddr_storage ss{};
    okl_long len = static_cast<okl_long>(sizeof ss);
    const okl_long r = okl::sys(call, fd, reinterpret_cast<okl_long>(&ss),
                                reinterpret_cast<okl_long>(&len));
    if (okl::failed(r)) return okl::translate(r);
    return okl::from_kernel(ss, *out);
}

}  // namespace

extern "C" {

int okl_net_connect(const kal_endpoint* to, okl_u64 ns, kal_conn* out) {
    if (to == nullptr || out == nullptr) return kal_err_invalid;
    const okl_long family = okl::family_of(*to);
    if (family < 0) return kal_err_invalid;

    okl::ksockaddr_storage ss{};
    okl_long len = 0;
    if (const int rc = okl::to_kernel(*to, ss, len); rc != kal_ok) return rc;

    const okl_long fd = okl::sys(okl::nr_socket, family,
                                 okl::sock_stream | okl::sock_cloexec,
                                 okl::ipproto_tcp);
    if (okl::failed(fd)) return okl::translate(fd);

    if (const okl_long r = okl::connected(fd, &ss, len, ns); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);
    }

    out->h = okl::pack(static_cast<int>(fd));
    if (out->h == 0) { okl::sys(okl::nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

int okl_net_listen(const kal_endpoint* local, kal_listener* out) {
    if (local == nullptr || out == nullptr) return kal_err_invalid;
    const okl_long family = okl::family_of(*local);
    if (family < 0) return kal_err_invalid;

    okl::ksockaddr_storage ss{};
    okl_long len = 0;
    if (const int rc = okl::to_kernel(*local, ss, len); rc != kal_ok) return rc;

    const okl_long fd = okl::sys(okl::nr_socket, family,
                                 okl::sock_stream | okl::sock_cloexec,
                                 okl::ipproto_tcp);
    if (okl::failed(fd)) return okl::translate(fd);

    // SO_REUSEADDR, because a listener whose predecessor is in the kernel's
    // lingering state would otherwise be refused for a reason that has nothing
    // to do with the caller. A program restarted within the linger interval is
    // the ordinary case, not an unusual one.
    {
        const int on = 1;
        okl::sys(okl::nr_setsockopt, fd, okl::sol_socket, okl::so_reuseaddr,
                 reinterpret_cast<okl_long>(&on),
                 static_cast<okl_long>(sizeof on));
    }

    if (const okl_long r = okl::sys(okl::nr_bind, fd,
                                    reinterpret_cast<okl_long>(&ss), len);
        okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::bind_error(r);
    }

    // The backlog the kernel is asked for. A number rather than a name, because
    // this interface does not expose one and a caller has no way to state it.
    if (const okl_long r = okl::sys(okl::nr_listen, fd, 128); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);
    }

    out->h = okl::pack(static_cast<int>(fd));
    if (out->h == 0) { okl::sys(okl::nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

int okl_net_accept(kal_listener l, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const int fd = fd_of(l);
    if (fd < 0) return kal_err_invalid;

    for (;;) {
        const okl_long r = okl::sys(okl::nr_accept4, fd, 0, 0,
                                    okl::sock_cloexec);
        if (okl::interrupted(r)) continue;
        if (okl::failed(r)) return okl::translate(r);
        out->h = okl::pack(static_cast<int>(r));
        if (out->h == 0) { okl::sys(okl::nr_close, r); return kal_err_no_memory; }
        return kal_ok;
    }
}

}  // extern "C"

// A RENDEZVOUS AT A NAME (0.17): a socket of the local family bound to a name
// in the directory. The kernel binds to a path and not beneath a descriptor,
// so the directory is named through the descriptor itself,
// `/proc/self/fd/<dir>/<name>', which the kernel resolves through the
// descriptor --- the directory the caller holds, wherever it has since been
// moved. The address holds 108 bytes, and a name that does not fit beside
// that prefix is one this environment cannot place (kal_err_invalid). A
// channel's rendezvous names its socket the same way (channel.cpp). The caller
// holds the descriptor until the kernel has read the address.
int okl::local_address(int dir, const char* name, kal_uintptr len,
                       unsigned char (&addr)[110], okl_long& alen) {
    if (dir < 0 || !okl::acceptable(name, len) || len == 0) return kal_err_invalid;
    for (kal_uintptr i = 0; i < len; ++i) if (name[i] == '/') return kal_err_invalid;
    if ((okl::volume_props_of(dir) & KAL_FS_PROP_LOCAL_ENDPOINT) == 0) return kal_err_not_supported;
    char path[108];
    const char prefix[] = "/proc/self/fd/";
    okl_uptr at = 0;
    for (okl_uptr i = 0; i + 1 < sizeof prefix; ++i) path[at++] = prefix[i];
    char d[12]; int n = 0;
    for (unsigned v = static_cast<unsigned>(dir); ; v /= 10) { d[n++] = static_cast<char>('0' + v % 10); if (v < 10) break; }
    while (n) path[at++] = d[--n];
    path[at++] = '/';
    if (at + len + 1 > sizeof path) return kal_err_invalid;
    for (kal_uintptr i = 0; i < len; ++i) path[at++] = name[i];
    path[at] = '\0';
    addr[0] = 1; addr[1] = 0;                        // sa_family = AF_UNIX
    for (okl_uptr i = 0; i <= at; ++i) addr[2 + i] = static_cast<unsigned char>(path[i]);
    alen = static_cast<okl_long>(2 + at + 1);
    return kal_ok;
}

// WHOEVER CONNECTS TO A NAME FOLLOWS A LINK THAT HAS IT. Beneath a handle whose names lead nowhere (KAL_DIR_NO_RESOLVE,
// 0.28.12) the node is opened for its name alone, and the kernel is given the name of that descriptor.
okl::listener_at::listener_at(int dir, const char* name, kal_uintptr len, unsigned char (&addr)[110], okl_long& alen)
    : e(okl::local_address(dir, name, len, addr, alen)), node_(-1) {
    const okl_u32 rights = okl::rights::of(dir);
    if (e != kal_ok || !(rights & okl::rights::unled)) return;
    const okl::terminated t(name, len);
    node_ = okl::openat_unled(dir, t.buf, okl::o_path | okl::o_cloexec);
    if (okl::failed(node_)) { e = okl::rights::refused(node_, rights); return; }
    const okl::descriptor_name by(node_);
    const okl_uptr n = okl::length(by.buf);
    okl::copy(reinterpret_cast<char*>(addr) + 2, by.buf, n + 1);
    alen = static_cast<okl_long>(2 + n + 1);
}
okl::listener_at::~listener_at() { if (node_ >= 0) okl::sys(okl::nr_close, node_); }

// THE KERNEL BOUNDS A CONNECT BY WHAT IT BOUNDS A SEND BY (SO_SNDTIMEO), at a name and at an address alike. What it says at
// the end is that the peer's queue is full (EAGAIN) or that it is still trying (EINPROGRESS, and EALREADY where the call was
// interrupted before); the socket is closed by the caller, and with it whatever goes on.
okl_long okl::connected(okl_long fd, const void* addr, okl_long len, okl_u64 ns) {
    const okl_u64 began = ns == 0 ? 0 : kal_time_monotonic();
    const auto bound = [&](okl_u64 left) {
        const okl_u64 us = (left + 999) / 1000;
        struct { okl_long sec, usec; } t{ static_cast<okl_long>(us / 1000000), static_cast<okl_long>(us % 1000000) };
        return okl::sys(okl::nr_setsockopt, fd, 1 /* SOL_SOCKET */, 21 /* SO_SNDTIMEO */, reinterpret_cast<okl_long>(&t), sizeof t);
    };
    for (;;) {
        if (ns != 0) {
            const okl_u64 spent = kal_time_monotonic() - began;
            if (spent >= ns) return -e_again;
            if (const okl_long r = bound(ns - spent); failed(r)) return r;
        }
        const okl_long r = okl::sys(okl::nr_connect, fd, reinterpret_cast<okl_long>(addr), len);
        if (interrupted(r)) continue;
        if (ns == 0) return r;
        if (r == -e_again || r == -e_inprogress || r == -e_already) return -e_again;
        // What is sent upon it later waits as it would have.
        return failed(r) ? r : bound(0);
    }
}

extern "C" {

int okl_net_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out) {
    if (out == nullptr) return kal_err_invalid;
    unsigned char addr[110] = {};
    okl_long alen = 0;
    const okl::directory dir(base.h);
    if (const int rc = okl::local_address(dir, name, len, addr, alen); rc != kal_ok) return rc;
    const okl_long fd = okl::sys(okl::nr_socket, 1 /* AF_UNIX */, okl::sock_stream | okl::sock_cloexec, 0);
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
    if (out->h == 0) { okl::sys(okl::nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

int okl_net_connect_at(kal_dir base, const char* name, kal_uintptr len, okl_u64 ns, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    unsigned char addr[110] = {};
    okl_long alen = 0;
    const okl::directory dir(base.h);
    const okl::listener_at there(dir, name, len, addr, alen);
    if (there.e != kal_ok) return there.e;
    const okl_long fd = okl::sys(okl::nr_socket, 1 /* AF_UNIX */, okl::sock_stream | okl::sock_cloexec, 0);
    if (okl::failed(fd)) return okl::translate(fd);
    if (const okl_long r = okl::connected(fd, addr, alen, ns); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);   // nothing listening: no name, or one a listener left behind
    }
    out->h = okl::pack(static_cast<int>(fd));
    if (out->h == 0) { okl::sys(okl::nr_close, fd); return kal_err_no_memory; }
    return kal_ok;
}

kal_stream okl_net_stream(kal_conn c) {
    // The bare descriptor, for the reason okl_fs_stream gives: openkal.stream's
    // operations take whatever the environment's transfer calls take, and a
    // packed word is not that. It carries its type, so a handle crossing
    // between two interfaces is not a word either of them has to interpret.
    return kal_stream{ okl::stream_word(c.h) };
}

int okl_net_peer(kal_conn c, kal_endpoint* out) {
    return report_address(okl::nr_getpeername, fd_of(c), out);
}

int okl_net_local(kal_conn c, kal_endpoint* out) {
    return report_address(okl::nr_getsockname, fd_of(c), out);
}

int okl_net_listener_local(kal_listener l, kal_endpoint* out) {
    return report_address(okl::nr_getsockname, fd_of(l), out);
}

int okl_net_shutdown(kal_conn c, int direction) {
    const int fd = fd_of(c);
    if (fd < 0) return kal_err_invalid;

    // The kernel numbers the directions from zero and this interface from one,
    // so the mapping is written out rather than arithmetic upon the argument. A
    // direction this interface does not define is refused rather than passed
    // through, because the kernel would read an unknown number as SHUT_RD.
    okl_long how;
    switch (direction) {
        case KAL_SHUT_READ:  how = 0; break;
        case KAL_SHUT_WRITE: how = 1; break;
        case KAL_SHUT_BOTH:  how = 2; break;
        default: return kal_err_invalid;
    }

    const okl_long r = okl::sys(okl::nr_shutdown, fd, how);
    if (okl::failed(r)) return okl::translate(r);
    return kal_ok;
}

void okl_net_close(kal_conn c) { okl::release(c.h); }

void okl_net_close_listener(kal_listener l) { okl::release(l.h); }

// Both positions hold on this kernel. IPv6 is configurable out of a build, but
// the socket call then reports it at the point of the attempt, and a word that
// claimed less than the kernel offers would withhold a facility a caller could
// have used.
kal_uintptr okl_net_props(void) { return KAL_CONN_PROP_IPV6 | KAL_CONN_PROP_HALFCLOSE; }

}  // extern "C"
