// A client of D-Bus, as much of one as this implementation needs: a socket, the
// authentication line, and calls marshalled by hand. A C library's client is not
// reachable from an implementation beneath the C library (sys.h says why).
//
// Two units speak it: the user's secrets are kept by a service on the session bus
// (secret.cpp), and a unit that keeps its programs is asked of the user's service
// manager (unit.cpp).
#pragma once
#include "sys.h"
#include <openkal/env.h>
#include <openkal/time.h>

namespace okl::bus {

// What held a secret is overwritten through a volatile pointer, so that the
// writes are not discarded as stores to memory about to be released.
inline void wipe(void* p, okl_uptr n) {
    auto* b = static_cast<volatile unsigned char*>(p);
    for (okl_uptr i = 0; i < n; ++i) b[i] = 0;
}

inline bool same(const char* a, okl_uptr an, const char* b) {
    okl_uptr i = 0;
    for (; i < an; ++i) if (b[i] != a[i]) return false;
    return b[i] == '\0';
}

// --- the wire --------------------------------------------------------------------
//
// One mapping per operation: what is sent, then what is received. A message
// these clients send is a few hundred bytes, or a secret (KAL_SECRET_MIN_CAPACITY
// is 1024); a reply is a secret or a list of paths. Both are overwritten and the
// mapping released when the operation returns, which is where a secret's bytes
// pass (secret.h: an implementation keeps no copy).
inline constexpr okl_uptr kOut = 16384;
inline constexpr okl_uptr kIn  = 65536;
inline constexpr okl_u64  kBoundNs = 5000000000ull;   // five seconds for one reply

struct wire {
    unsigned char* out = nullptr;
    unsigned char* in  = nullptr;
    okl_uptr held = 0;       // bytes of `in' received
    okl_uptr taken = 0;      // bytes of `in' consumed by messages already read
    okl_uptr high = 0;       // the most of `in' ever written, which is what is overwritten
    bool map() {
        const okl_long r = okl::mmap(0, static_cast<okl_long>(kOut + kIn), okl::prot_read | okl::prot_write,
                                     okl::map_private | okl::map_anonymous, -1, 0);
        if (okl::failed(r)) return false;
        out = reinterpret_cast<unsigned char*>(r);
        in = out + kOut;
        return true;
    }
    ~wire() {
        if (!out) return;
        wipe(out, kOut);
        wipe(in, high);
        okl::sys(okl::nr_munmap, reinterpret_cast<okl_long>(out), static_cast<okl_long>(kOut + kIn));
    }
};

// A message written from its first byte, so that alignment is the offset's.
struct writer {
    unsigned char* p;
    okl_uptr cap, n = 0;
    bool ok = true;
    void byte(unsigned v) { if (n < cap) p[n++] = static_cast<unsigned char>(v); else ok = false; }
    void pad(okl_uptr a) { while (n % a) byte(0); }
    void u32(okl_u32 v) { pad(4); for (int i = 0; i < 4; ++i) byte((v >> (8 * i)) & 0xff); }
    void at(okl_uptr where, okl_u32 v) { if (where + 4 <= cap) for (int i = 0; i < 4; ++i) p[where + i] = static_cast<unsigned char>((v >> (8 * i)) & 0xff); }
    void str(const char* s, okl_uptr len) { u32(static_cast<okl_u32>(len)); for (okl_uptr i = 0; i < len; ++i) byte(static_cast<unsigned char>(s[i])); byte(0); }
    void str(const char* s) { str(s, okl::length(s)); }
    void sig(const char* s) { const okl_uptr len = okl::length(s); byte(static_cast<unsigned>(len)); for (okl_uptr i = 0; i < len; ++i) byte(static_cast<unsigned char>(s[i])); byte(0); }
    void bytes(const void* d, okl_uptr len) { u32(static_cast<okl_u32>(len)); for (okl_uptr i = 0; i < len; ++i) byte(static_cast<const unsigned char*>(d)[i]); }
    // An array: its length is the bytes from the first element (after the
    // padding to the element's alignment) to the end of the last.
    struct array { okl_uptr length_at, first; };
    array open_array(okl_uptr element_alignment) { pad(4); const okl_uptr at = n; u32(0); pad(element_alignment); return { at, n }; }
    void close_array(array a) { at(a.length_at, static_cast<okl_u32>(n - a.first)); }
};

// A message received, read from its first byte.
struct reader {
    const unsigned char* p;
    okl_uptr n, i = 0;
    bool ok = true;
    bool need(okl_uptr k) { if (!ok || i > n || n - i < k) ok = false; return ok; }
    void align(okl_uptr a) { while (ok && i % a) { if (!need(1)) return; ++i; } }
    unsigned byte() { if (!need(1)) return 0; return p[i++]; }
    okl_u32 u32() { align(4); if (!need(4)) return 0; okl_u32 v = 0; for (int k = 0; k < 4; ++k) v |= static_cast<okl_u32>(p[i + k]) << (8 * k); i += 4; return v; }
    // A string or an object path, as a pointer into the message and a length.
    const char* str(okl_uptr& len) { len = u32(); if (!need(len + 1) || p[i + len] != 0) { ok = false; return nullptr; } const char* s = reinterpret_cast<const char*>(p + i); i += len + 1; return s; }
    const char* sig(okl_uptr& len) { len = byte(); if (!need(len + 1) || p[i + len] != 0) { ok = false; return nullptr; } const char* s = reinterpret_cast<const char*>(p + i); i += len + 1; return s; }
    const unsigned char* bytes(okl_uptr& len) { len = u32(); if (!need(len)) return nullptr; const unsigned char* b = p + i; i += len; return b; }
};

inline okl_uptr alignment_of(char c) {
    switch (c) {
        case 'y': case 'g': case 'v': return 1;
        case 'n': case 'q': return 2;
        case 'x': case 't': case 'd': case '(': case '{': return 8;
        default: return 4;
    }
}

// The end of the one complete type that begins at `s', or null.
inline const char* type_end(const char* s, int depth = 0) {
    if (depth > 64 || *s == '\0') return nullptr;
    switch (*s) {
        case 'a': return type_end(s + 1, depth + 1);
        case '(': {
            ++s;
            while (*s && *s != ')') { s = type_end(s, depth + 1); if (!s) return nullptr; }
            return *s == ')' ? s + 1 : nullptr;
        }
        case '{': {
            const char* k = type_end(s + 1, depth + 1);
            const char* v = k ? type_end(k, depth + 1) : nullptr;
            return v && *v == '}' ? v + 1 : nullptr;
        }
        default: return s + 1;
    }
}

// Passes over one value of the complete type at `s'.
inline void skip(reader& r, const char* s, int depth = 0) {
    if (depth > 64) { r.ok = false; return; }
    okl_uptr len = 0;
    switch (*s) {
        case 'y': r.byte(); return;
        case 'n': case 'q': r.align(2); if (r.need(2)) r.i += 2; return;
        case 'b': case 'i': case 'u': case 'h': r.u32(); return;
        case 'x': case 't': case 'd': r.align(8); if (r.need(8)) r.i += 8; return;
        case 's': case 'o': r.str(len); return;
        case 'g': r.sig(len); return;
        case 'v': {
            // The signature is the message's own, terminated (reader::sig).
            const char* inner = r.sig(len);
            if (!r.ok || len == 0 || type_end(inner) != inner + len) { r.ok = false; return; }
            skip(r, inner, depth + 1);
            return;
        }
        case 'a': {
            const okl_u32 bytes = r.u32();
            r.align(alignment_of(s[1]));
            if (r.need(bytes)) r.i += bytes;
            return;
        }
        case '(': {
            r.align(8);
            const char* e = s + 1;
            while (r.ok && *e && *e != ')') { skip(r, e, depth + 1); e = type_end(e, depth + 1); if (!e) { r.ok = false; return; } }
            return;
        }
        case '{': {
            r.align(8);
            skip(r, s + 1, depth + 1);
            const char* v = type_end(s + 1, depth + 1);
            if (!v) { r.ok = false; return; }
            skip(r, v, depth + 1);
            return;
        }
        default: r.ok = false; return;
    }
}

// --- the connection ----------------------------------------------------------------

inline okl_u64 now() { return static_cast<okl_u64>(kal_time_monotonic()); }

// Bytes in, waiting no later than `deadline': kal_err_again when it passes.
inline int receive(int fd, wire& w, okl_u64 deadline) {
    if (w.taken > 0 && w.taken == w.held) { w.taken = 0; w.held = 0; }
    if (w.held == kIn) return kal_err_no_memory;   // a message larger than any this asks for
    for (;;) {
        const okl_u64 t = now();
        if (t >= deadline) return kal_err_again;
        const okl_u64 left = deadline - t;
        struct { int fd; short events, revents; } pfd{ fd, okl::poll_in, 0 };
        okl::ktimespec ts{ static_cast<okl_i64>(left / 1000000000u), static_cast<okl_i64>(left % 1000000000u) };
        const okl_long r = okl::sys(okl::nr_ppoll, reinterpret_cast<okl_long>(&pfd), 1, reinterpret_cast<okl_long>(&ts), 0, 0);
        if (okl::interrupted(r) || r == 0) continue;
        if (okl::failed(r)) return okl::translate(r);
        const okl_long got = okl::sys(okl::nr_read, fd, reinterpret_cast<okl_long>(w.in + w.held), static_cast<okl_long>(kIn - w.held));
        if (okl::interrupted(got)) continue;
        if (okl::failed(got)) return okl::translate(got);
        if (got == 0) return kal_err_closed;
        w.held += static_cast<okl_uptr>(got);
        if (w.held > w.high) w.high = w.held;
        return kal_ok;
    }
}

// Sent whole, without the signal a closed socket raises.
inline int transmit(int fd, const unsigned char* p, okl_uptr n) {
    okl_uptr done = 0;
    while (done < n) {
        const okl_long r = okl::sys(okl::nr_sendto, fd, reinterpret_cast<okl_long>(p + done),
                                    static_cast<okl_long>(n - done), 0x4000 /* MSG_NOSIGNAL */, 0, 0);
        if (okl::interrupted(r)) continue;
        if (okl::failed(r)) return r == -32 /* EPIPE */ ? kal_err_closed : okl::translate(r);
        done += static_cast<okl_uptr>(r);
    }
    return kal_ok;
}

// The bus's address: DBUS_SESSION_BUS_ADDRESS, whose first `unix:' entry with a
// path or an abstract name is used, else the user bus at
// $XDG_RUNTIME_DIR/bus, which is where a session started by the system's
// manager puts it. A value is unescaped (%XX). Null when neither names a socket.
struct address { unsigned char sun[110]; okl_long len; };

inline bool unescape_into(const char* v, okl_uptr n, char* out, okl_uptr cap, okl_uptr& len) {
    len = 0;
    for (okl_uptr i = 0; i < n; ++i) {
        unsigned c = static_cast<unsigned char>(v[i]);
        if (c == '%') {
            if (i + 2 >= n) return false;
            auto hex = [](char h) -> int { return h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1; };
            const int a = hex(v[i + 1]), b = hex(v[i + 2]);
            if (a < 0 || b < 0) return false;
            c = static_cast<unsigned>(a * 16 + b);
            i += 2;
        }
        if (len + 1 >= cap) return false;
        out[len++] = static_cast<char>(c);
    }
    out[len] = '\0';
    return true;
}

inline bool resolve(address& a) {
    char value[1024];
    const kal_intptr n = kal_env_var("DBUS_SESSION_BUS_ADDRESS", 24, value, sizeof value);
    if (n > 0 && static_cast<okl_uptr>(n) < sizeof value) {
        okl_uptr i = 0;
        const okl_uptr len = static_cast<okl_uptr>(n);
        while (i < len) {
            okl_uptr end = i;
            while (end < len && value[end] != ';') ++end;
            // one entry: transport ':' key=value(,key=value)*
            const char unix_[] = "unix:";
            bool is_unix = end - i > 5;
            for (okl_uptr k = 0; is_unix && k < 5; ++k) if (value[i + k] != unix_[k]) is_unix = false;
            if (is_unix) {
                okl_uptr k = i + 5;
                while (k < end) {
                    okl_uptr e = k;
                    while (e < end && value[e] != ',') ++e;
                    okl_uptr eq = k;
                    while (eq < e && value[eq] != '=') ++eq;
                    const bool is_path = eq - k == 4 && same(value + k, 4, "path");
                    const bool is_abstract = eq - k == 8 && same(value + k, 8, "abstract");
                    if ((is_path || is_abstract) && eq < e) {
                        char name[108];
                        okl_uptr nlen = 0;
                        if (unescape_into(value + eq + 1, e - eq - 1, name, sizeof name - (is_abstract ? 1 : 0), nlen) && nlen > 0) {
                            okl::fill(a.sun, 0, sizeof a.sun);
                            a.sun[0] = 1; a.sun[1] = 0;   // AF_UNIX
                            if (is_path) {
                                okl::copy(a.sun + 2, name, nlen + 1);
                                a.len = static_cast<okl_long>(2 + nlen + 1);
                            } else {
                                a.sun[2] = 0;             // the abstract namespace
                                okl::copy(a.sun + 3, name, nlen);
                                a.len = static_cast<okl_long>(3 + nlen);
                            }
                            return true;
                        }
                    }
                    k = e + 1;
                }
            }
            i = end + 1;
        }
        return false;
    }
    char dir[1024];
    const kal_intptr d = kal_env_var("XDG_RUNTIME_DIR", 15, dir, sizeof dir);
    if (d <= 0 || static_cast<okl_uptr>(d) + 5 > 107) return false;
    okl::fill(a.sun, 0, sizeof a.sun);
    a.sun[0] = 1; a.sun[1] = 0;
    okl::copy(a.sun + 2, dir, static_cast<okl_uptr>(d));
    okl::copy(a.sun + 2 + d, "/bus", 5);
    a.len = static_cast<okl_long>(2 + d + 5);
    return true;
}

// The authentication the bus asks of a local client: the user's number, in
// hexadecimal digits of its decimal spelling (EXTERNAL; the kernel vouches for
// it through the socket).
inline int authenticate(int fd, wire& w, okl_u64 deadline) {
    okl_u32 uid = static_cast<okl_u32>(okl::sys(okl::nr_getuid));
    char decimal[12]; int dn = 0;
    do { decimal[dn++] = static_cast<char>('0' + uid % 10); uid /= 10; } while (uid);
    unsigned char line[64];
    okl_uptr n = 0;
    const char head[] = "AUTH EXTERNAL ";
    line[n++] = 0;
    for (okl_uptr k = 0; k + 1 < sizeof head; ++k) line[n++] = static_cast<unsigned char>(head[k]);
    static const char hex[] = "0123456789abcdef";
    while (dn) { const unsigned c = static_cast<unsigned char>(decimal[--dn]); line[n++] = hex[c >> 4]; line[n++] = hex[c & 15]; }
    line[n++] = '\r'; line[n++] = '\n';
    if (const int rc = transmit(fd, line, n); rc != kal_ok) return rc;
    for (;;) {
        for (okl_uptr k = w.taken; k + 1 < w.held; ++k) {
            if (w.in[k] == '\r' && w.in[k + 1] == '\n') {
                const bool accepted = k - w.taken >= 2 && w.in[w.taken] == 'O' && w.in[w.taken + 1] == 'K';
                w.taken = k + 2;
                if (!accepted) return kal_err_permission;
                const unsigned char begin[] = { 'B', 'E', 'G', 'I', 'N', '\r', '\n' };
                return transmit(fd, begin, sizeof begin);
            }
        }
        if (const int rc = receive(fd, w, deadline); rc != kal_ok) return rc;
    }
}

// --- one call ----------------------------------------------------------------------

struct call {
    const char* destination;
    const char* path; okl_uptr path_len;
    const char* interface;
    const char* member;
    const char* signature;   // of the body; "" for none
};

struct reply {
    bool    error = false;
    char    error_name[96] = {};
    const char* signature = "";
    okl_uptr signature_len = 0;
    reader  body{ nullptr, 0 };
};

// The header of a method call; the body follows from the returned offset.
inline okl_uptr begin_call(writer& m, okl_u32 serial, const call& c, unsigned flags) {
    m.byte('l'); m.byte(1); m.byte(flags); m.byte(1);
    m.u32(0);            // the body's length, written when it is known
    m.u32(serial);
    auto fields = m.open_array(8);
    auto field = [&](unsigned code, const char* type, const char* v, okl_uptr len) {
        m.pad(8); m.byte(code); m.sig(type);
        if (type[0] == 'g') m.sig(v); else m.str(v, len);
    };
    field(1, "o", c.path, c.path_len);
    field(2, "s", c.interface, okl::length(c.interface));
    field(3, "s", c.member, okl::length(c.member));
    field(6, "s", c.destination, okl::length(c.destination));
    if (c.signature[0]) field(8, "g", c.signature, 0);
    m.close_array(fields);
    m.pad(8);
    return m.n;
}

inline void end_call(writer& m, okl_uptr body) { m.at(4, static_cast<okl_u32>(m.n - body)); }

// Sends the call, then reads messages until its reply: a signal, or a call to
// this client, is passed over. kal_err_again when no reply comes within the
// bound.
inline int exchange(int fd, wire& w, writer& m, okl_u32 serial, reply& out) {
    if (!m.ok) return kal_err_no_space;
    if (const int rc = transmit(fd, m.p, m.n); rc != kal_ok) return rc;
    const okl_u64 deadline = now() + kBoundNs;
    for (;;) {
        // Whole messages held, in order.
        while (w.held - w.taken >= 16) {
            const unsigned char* h = w.in + w.taken;
            if (h[0] != 'l' || h[3] != 1) return kal_err_io;   // this machine's order, version 1
            reader fixed{ h, 16 };
            fixed.i = 4;
            const okl_u32 body_len = fixed.u32();
            fixed.u32();
            const okl_u32 fields_len = fixed.u32();
            const okl_uptr header = (16u + fields_len + 7u) & ~static_cast<okl_uptr>(7u);
            const okl_uptr total = header + body_len;
            if (fields_len > kIn || body_len > kIn || total > kIn) return kal_err_no_memory;
            if (w.held - w.taken < total) break;
            const unsigned type = h[1];
            reader r{ h, total };
            r.i = 16;
            okl_u32 reply_serial = 0;
            const char* sig = "";
            okl_uptr sig_len = 0;
            const char* ename = nullptr;
            okl_uptr ename_len = 0;
            const okl_uptr fields_end = 16 + fields_len;
            while (r.ok && r.i < fields_end) {
                r.align(8);
                if (r.i >= fields_end) break;
                const unsigned code = r.byte();
                okl_uptr tl = 0;
                const char* t = r.sig(tl);
                if (!r.ok || tl != 1) return kal_err_io;
                if (code == 5 && t[0] == 'u') reply_serial = r.u32();
                else if (code == 8 && t[0] == 'g') sig = r.sig(sig_len);
                else if (code == 4 && t[0] == 's') ename = r.str(ename_len);
                else { char one[2] = { t[0], 0 }; skip(r, one); }
            }
            if (!r.ok) return kal_err_io;
            w.taken += total;
            if ((type == 2 || type == 3) && reply_serial == serial) {
                out.error = type == 3;
                if (ename) {
                    const okl_uptr k = ename_len < sizeof out.error_name - 1 ? ename_len : sizeof out.error_name - 1;
                    okl::copy(out.error_name, ename, k);
                    out.error_name[k] = 0;
                }
                out.signature = sig;
                out.signature_len = sig_len;
                out.body = reader{ h, total };
                out.body.i = header;
                return kal_ok;
            }
        }
        if (w.taken > 0 && w.held > w.taken && w.held == kIn) {
            // Make room: what is unread moves to the front.
            const okl_uptr rest = w.held - w.taken;
            for (okl_uptr k = 0; k < rest; ++k) w.in[k] = w.in[w.taken + k];
            w.held = rest; w.taken = 0;
        }
        if (const int rc = receive(fd, w, deadline); rc != kal_ok) return rc;
    }
}

inline bool signature_is(const reply& r, const char* want) { return same(r.signature, r.signature_len, want); }

}  // namespace okl::bus
