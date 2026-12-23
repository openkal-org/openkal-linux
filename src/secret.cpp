// openkal.secret on Linux --- the Secret Service, over the session bus.
//
// THE FACILITY IS A SERVICE ON A BUS, AND THIS FILE SPEAKS TO IT DIRECTLY.
// Linux keeps a user's secrets in whatever answers to `org.freedesktop.secrets'
// on the session bus: gnome-keyring, KWallet's service, KeePassXC. Their one
// interface is the Secret Service API over D-Bus. A C library's client
// (libdbus, sd-bus, libsecret) is not reachable from an implementation that sits
// beneath the C library (sys.h says why), and a loader that is one static
// program has none to load. So this is a client of its own: a socket, the
// authentication line, and the eleven calls below, marshalled by hand. It is
// what the system offers, spoken in the system's protocol; nothing of another
// system is reconstructed (clause 7.1).
//
// THE SESSION IS `plain'. The service offers to encrypt a secret on its way
// across the bus with a key agreed for the session. The bus is a socket of this
// user's, and a party able to read its messages is this user, who can open the
// unlocked collection itself; the agreement would protect the secret from
// nobody it is not already exposed to. Every client this ecosystem's programs
// are compared with (gh's among them) opens the session the same way.
//
// THE STORE IS THE DEFAULT COLLECTION. A secret a program keeps for its user
// belongs where that user's other secrets are, which is the collection the
// alias `default' names (`login', made and unlocked when the user logs in). A
// session with no default collection has nowhere yet to keep one: making it
// asks the user for a password, so it is kal_err_again. The service's `session'
// collection keeps secrets in memory until the service exits and is never the
// store this interface opens (secret.h: a store keeps a secret for a later
// session).
//
// NOTHING WAITS FOR A PERSON. A locked collection, a deletion or creation the
// service wants confirmed, and a collection still to be made all answer with a
// prompt object --- a question the client may choose to put to the user. This
// client never puts it: it dismisses the prompt and reports kal_err_again. A
// service that asks on its own (KeePassXC can confirm each access in its window)
// is not answered for: every exchange is bounded, and a reply that has not come
// within the bound is kal_err_again.
//
// A NAME IS TWO ATTRIBUTES. `service' and `username', the attributes gh's and
// Python's keyring libraries use for the same pair, so a secret this stores is
// the secret those tools look up under the same names. A secret is found by
// those two alone, whatever other attributes it carries; one is written with
// the generic schema's attribute beside them, as libsecret writes it.
#include "sys.h"
#include "bus.h"
#include <openkal/secret.h>

namespace {

using namespace okl::bus;

// --- names ---------------------------------------------------------------------

// UTF-8 text of 1 to 255 bytes with no control character (secret.h): the
// encoding checked whole --- no overlong form, no surrogate, nothing beyond
// U+10FFFF --- because the bus refuses a string that is not UTF-8, and a refusal
// there would be reported as the service's failure rather than the caller's.
bool admissible(const char* p, kal_uintptr n) {
    if (p == nullptr || n == 0 || n > KAL_SECRET_NAME_MAX) return false;
    kal_uintptr i = 0;
    while (i < n) {
        const unsigned c = static_cast<unsigned char>(p[i]);
        if (c < 0x20 || c == 0x7f) return false;
        if (c < 0x80) { ++i; continue; }
        unsigned need; okl_u32 cp, least;
        if (c >= 0xc2 && c <= 0xdf)      { need = 1; cp = c & 0x1f; least = 0x80; }
        else if (c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; least = 0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; least = 0x10000; }
        else return false;
        if (n - i - 1 < need) return false;
        for (unsigned k = 1; k <= need; ++k) {
            const unsigned d = static_cast<unsigned char>(p[i + k]);
            if ((d & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3f);
        }
        if (cp < least || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        i += need + 1;
    }
    return true;
}

// Text the service is told is text: UTF-8 with no zero byte. The bytes are kept
// as they are either way; the content type is what a viewer of the collection
// is told about them.
bool is_text(const unsigned char* p, kal_uintptr n) {
    kal_uintptr i = 0;
    while (i < n) {
        const unsigned c = p[i];
        if (c == 0) return false;
        if (c < 0x80) { ++i; continue; }
        unsigned need = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc2 ? 1 : 9;
        if (need == 9 || c > 0xf4 || n - i - 1 < need) return false;
        for (unsigned k = 1; k <= need; ++k)
            if ((p[i + k] & 0xc0) != 0x80) return false;
        i += need + 1;
    }
    return true;
}

// --- the stores ------------------------------------------------------------------
//
// A store is a connection to the bus with a session open on it. Sixteen may be
// open at once in one process; a program keeps one open while it works, so the
// table is the size of what a program does rather than of what it could, and a
// seventeenth is kal_err_no_memory. The slots are static and never released, so
// a handle closed in one context while another uses it is found stale rather
// than read after it was freed (clause 6.6).
constexpr int       kSlots = 16;
constexpr okl_uptr  kPath  = 128;   // an object path the service gives; longer is kal_err_io
constexpr unsigned  kIndexBits = 5;
constexpr okl_uptr  kGenerationMask = sizeof(okl_uptr) == 8 ? 0xffffffffu : 0x7ffffffu;

struct slot {
    okl_u32 lock;          // 0 free, 1 held, 2 held and waited for
    okl_u32 generation;    // advanced at every close
    okl_u32 open;          // 1 a store is open in it, 2 one is being opened
    int     fd;
    okl_u32 serial;
    okl_u32 session_len, collection_len;
    char    session[kPath];
    char    collection[kPath];
};

slot g_slots[kSlots];

// A lock of the futex's three states. The wait is the process's own word
// (FUTEX_PRIVATE_FLAG), and an interrupted wait is simply waited again.
void acquire(okl_u32* w) {
    okl_u32 c = 0;
    if (__atomic_compare_exchange_n(w, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    if (c != 2) c = __atomic_exchange_n(w, 2u, __ATOMIC_ACQUIRE);
    while (c != 0) {
        okl::sys(okl::nr_futex, reinterpret_cast<okl_long>(w), 128 /* FUTEX_WAIT_PRIVATE */, 2, 0, 0, 0);
        c = __atomic_exchange_n(w, 2u, __ATOMIC_ACQUIRE);
    }
}

void release(okl_u32* w) {
    if (__atomic_exchange_n(w, 0u, __ATOMIC_RELEASE) == 2)
        okl::sys(okl::nr_futex, reinterpret_cast<okl_long>(w), 129 /* FUTEX_WAKE_PRIVATE */, 1, 0, 0, 0);
}

kal_uintptr handle_of(int index, okl_u32 generation) {
    return (static_cast<kal_uintptr>(generation & kGenerationMask) << kIndexBits) |
           static_cast<kal_uintptr>(index + 1);
}

// The slot a handle names, held, or null for a handle that names no open store.
slot* held(kal_secret_store s) {
    const okl_uptr index = s.h & ((okl_uptr{1} << kIndexBits) - 1u);
    if (index == 0 || index > kSlots) return nullptr;
    slot* sl = &g_slots[index - 1];
    acquire(&sl->lock);
    if (sl->open != 1 || (sl->generation & kGenerationMask) != (s.h >> kIndexBits)) {
        release(&sl->lock);
        return nullptr;
    }
    return sl;
}

// The service's errors, in the closed set (clause 5.2).
int error_of(const reply& r) {
    const char* e = r.error_name;
    auto is = [&](const char* name) { return same(e, okl::length(e), name); };
    if (is("org.freedesktop.Secret.Error.IsLocked"))                 return kal_err_again;
    if (is("org.freedesktop.Secret.Error.NoSuchObject"))             return kal_err_not_found;
    if (is("org.freedesktop.DBus.Error.ServiceUnknown") ||
        is("org.freedesktop.DBus.Error.NameHasNoOwner") ||
        is("org.freedesktop.DBus.Error.Spawn.ChildExited") ||
        is("org.freedesktop.DBus.Error.Spawn.ExecFailed") ||
        is("org.freedesktop.DBus.Error.Spawn.ServiceNotFound"))       return kal_err_not_found;
    if (is("org.freedesktop.DBus.Error.AccessDenied") ||
        is("org.freedesktop.DBus.Error.AuthFailed"))                 return kal_err_permission;
    if (is("org.freedesktop.DBus.Error.NoReply") ||
        is("org.freedesktop.DBus.Error.Timeout") ||
        is("org.freedesktop.DBus.Error.TimedOut") ||
        is("org.freedesktop.DBus.Error.LimitsExceeded"))             return kal_err_again;
    if (is("org.freedesktop.DBus.Error.NoMemory"))                   return kal_err_no_memory;
    return kal_err_io;
}

constexpr const char kSecrets[]  = "org.freedesktop.secrets";
constexpr const char kService[]  = "/org/freedesktop/secrets";

struct conversation {
    int fd;
    okl_u32* serial;
    wire& w;
    okl_u32 next() { *serial += 1; if (*serial == 0) *serial = 1; return *serial; }

    // A call whose body is written by `body', and whose reply's signature must be
    // `expect'. An error reply is mapped; a reply of another shape is kal_err_io.
    template <class Body>
    int run(const call& c, Body&& body, const char* expect, reply& out) {
        writer m{ w.out, kOut };
        const okl_u32 serial = next();
        const okl_uptr at = begin_call(m, serial, c, 0);
        body(m);
        end_call(m, at);
        const int rc = exchange(fd, w, m, serial, out);
        wipe(w.out, m.n);   // the call may have carried a secret
        if (rc != kal_ok) return rc;
        if (out.error) return error_of(out);
        if (!signature_is(out, expect)) return kal_err_io;
        return kal_ok;
    }
};

auto none = [](writer&) {};

bool keep_path(reader& r, char* to, okl_u32& to_len) {
    okl_uptr len = 0;
    const char* p = r.str(len);
    if (!r.ok || len >= kPath) return false;
    okl::copy(to, p, len);
    to[len] = 0;
    to_len = static_cast<okl_u32>(len);
    return true;
}

bool is_root(const char* p, okl_uptr len) { return len == 1 && p[0] == '/'; }

// A prompt the service handed back is withdrawn, never shown.
void dismiss(conversation& talk, const char* prompt, okl_uptr len) {
    reply r;
    talk.run(call{ kSecrets, prompt, len, "org.freedesktop.Secret.Prompt", "Dismiss", "" }, none, "", r);
}

// The items of the collection with the pair's two attributes, as paths kept in
// `paths' (up to eight; a ninth is not reached).
struct found { char path[8][kPath]; okl_u32 len[8]; int count = 0; };

void attributes(writer& m, const char* service, okl_uptr sn, const char* account, okl_uptr an, bool schema) {
    auto a = m.open_array(8);
    m.pad(8); m.str("service"); m.str(service, sn);
    m.pad(8); m.str("username"); m.str(account, an);
    if (schema) { m.pad(8); m.str("xdg:schema"); m.str("org.freedesktop.Secret.Generic"); }
    m.close_array(a);
}

int search(conversation& talk, const slot& sl, const char* service, okl_uptr sn, const char* account, okl_uptr an, found& f) {
    reply r;
    const int rc = talk.run(call{ kSecrets, sl.collection, sl.collection_len, "org.freedesktop.Secret.Collection", "SearchItems", "a{ss}" },
                            [&](writer& m) { attributes(m, service, sn, account, an, false); }, "ao", r);
    if (rc != kal_ok) return rc;
    const okl_u32 bytes = r.body.u32();
    const okl_uptr end = r.body.i + bytes;
    while (r.body.ok && r.body.i < end && f.count < 8) {
        if (!keep_path(r.body, f.path[f.count], f.len[f.count])) return kal_err_io;
        ++f.count;
    }
    return r.body.ok ? kal_ok : kal_err_io;
}

void secret_struct(writer& m, const slot& sl, const void* secret, okl_uptr len) {
    m.pad(8);
    m.str(sl.session, sl.session_len);
    m.bytes("", 0);                                         // parameters: none for `plain'
    m.bytes(secret, len);
    m.str(is_text(static_cast<const unsigned char*>(secret), len) ? "text/plain" : "application/octet-stream");
}

// --- opening -------------------------------------------------------------------------

int connect_to(const address& a, int& fd_out) {
    const okl_long fd = okl::sys(okl::nr_socket, 1 /* AF_UNIX */, okl::sock_stream | okl::sock_cloexec, 0);
    if (okl::failed(fd)) return okl::translate(fd);
    for (;;) {
        const okl_long r = okl::sys(okl::nr_connect, fd, reinterpret_cast<okl_long>(a.sun), a.len);
        if (okl::interrupted(r)) continue;
        if (okl::failed(r)) {
            okl::sys(okl::nr_close, fd);
            // Nothing listening is a session without a bus: no store.
            return (r == -okl::e_noent || r == -111 /* ECONNREFUSED */ || r == -okl::e_acces) ? kal_err_not_found
                                                                                             : okl::translate(r);
        }
        break;
    }
    fd_out = static_cast<int>(fd);
    return kal_ok;
}

// The bus, the session and the default collection, unlocked.
int establish(slot& sl, wire& w) {
    address a{};
    if (!resolve(a)) return kal_err_not_found;
    int fd = -1;
    if (const int rc = connect_to(a, fd); rc != kal_ok) return rc;
    sl.fd = fd;
    sl.serial = 0;
    const okl_u64 deadline = now() + kBoundNs;
    int rc = authenticate(fd, w, deadline);
    if (rc == kal_err_closed) rc = kal_err_not_found;
    if (rc != kal_ok) return rc;
    conversation talk{ fd, &sl.serial, w };
    reply r;
    rc = talk.run(call{ "org.freedesktop.DBus", "/org/freedesktop/DBus", 21, "org.freedesktop.DBus", "Hello", "" }, none, "s", r);
    if (rc != kal_ok) return rc == kal_err_closed ? kal_err_not_found : rc;

    rc = talk.run(call{ kSecrets, kService, sizeof kService - 1, "org.freedesktop.Secret.Service", "OpenSession", "sv" },
                  [](writer& m) { m.str("plain"); m.sig("s"); m.str(""); }, "vo", r);
    if (rc != kal_ok) return rc;
    skip(r.body, "v");
    if (!keep_path(r.body, sl.session, sl.session_len)) return kal_err_io;

    rc = talk.run(call{ kSecrets, kService, sizeof kService - 1, "org.freedesktop.Secret.Service", "ReadAlias", "s" },
                  [](writer& m) { m.str("default"); }, "o", r);
    if (rc != kal_ok) return rc;
    if (!keep_path(r.body, sl.collection, sl.collection_len)) return kal_err_io;
    if (is_root(sl.collection, sl.collection_len)) return kal_err_again;   // nowhere yet to keep a secret

    rc = talk.run(call{ kSecrets, sl.collection, sl.collection_len, "org.freedesktop.DBus.Properties", "Get", "ss" },
                  [](writer& m) { m.str("org.freedesktop.Secret.Collection"); m.str("Locked"); }, "v", r);
    if (rc != kal_ok) return rc;
    okl_uptr tl = 0;
    const char* t = r.body.sig(tl);
    if (!r.body.ok || tl != 1 || t[0] != 'b') return kal_err_io;
    if (r.body.u32() != 0) return kal_err_again;                           // locked
    return r.body.ok ? kal_ok : kal_err_io;
}

void hang_up(slot& sl) {
    if (sl.fd >= 0) okl::sys(okl::nr_close, sl.fd);
    sl.fd = -1;
    wipe(sl.session, sizeof sl.session);
    wipe(sl.collection, sizeof sl.collection);
    sl.session_len = sl.collection_len = 0;
}

}  // namespace

extern "C" {

int kal_secret_open(kal_secret_store* out) {
    if (out == nullptr) return kal_err_invalid;
    for (int k = 0; k < kSlots; ++k) {
        slot& sl = g_slots[k];
        // The slot is taken under its lock and set up outside it: an exchange
        // may take the whole bound, and another context opening a store meanwhile
        // takes another slot rather than waiting for this one.
        acquire(&sl.lock);
        if (sl.open) { release(&sl.lock); continue; }
        sl.open = 2;
        sl.fd = -1;
        release(&sl.lock);
        wire w;
        int rc = w.map() ? kal_ok : kal_err_no_memory;
        if (rc == kal_ok) rc = establish(sl, w);
        acquire(&sl.lock);
        if (rc != kal_ok) {
            hang_up(sl);
            sl.open = 0;
            release(&sl.lock);
            return rc;
        }
        sl.open = 1;
        out->h = handle_of(k, sl.generation);
        release(&sl.lock);
        return kal_ok;
    }
    return kal_err_no_memory;
}

void okl_secret_close(kal_secret_store s) {
    slot* sl = held(s);
    if (sl == nullptr) return;
    // The session ends with the connection; the service closes it then.
    hang_up(*sl);
    sl->open = 0;
    sl->generation += 1;
    release(&sl->lock);
}

int kal_secret_put(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an,
                   const void* secret, kal_uintptr len) {
    if (!admissible(service, sn) || !admissible(account, an) || (secret == nullptr && len != 0)) return kal_err_invalid;
    if (len > kOut - 2048) return kal_err_no_space;   // the call must hold it beside its names
    slot* sl = held(s);
    if (sl == nullptr) return kal_err_invalid;
    wire w;
    int rc = w.map() ? kal_ok : kal_err_no_memory;
    if (rc == kal_ok) {
        conversation talk{ sl->fd, &sl->serial, w };
        found f;
        rc = search(talk, *sl, service, sn, account, an, f);
        if (rc == kal_ok && f.count > 0) {
            // The name has a secret: it is given the new bytes in place, so the
            // item keeps whatever else the tool that made it wrote on it. A
            // second item under the same pair (two tools made one each) is
            // removed, so the name has one secret again.
            reply r;
            rc = talk.run(call{ kSecrets, f.path[0], f.len[0], "org.freedesktop.Secret.Item", "SetSecret", "(oayays)" },
                          [&](writer& m) { secret_struct(m, *sl, secret, len); }, "", r);
            for (int k = 1; rc == kal_ok && k < f.count; ++k) {
                rc = talk.run(call{ kSecrets, f.path[k], f.len[k], "org.freedesktop.Secret.Item", "Delete", "" }, none, "o", r);
                okl_uptr pl = 0;
                const char* prompt = rc == kal_ok ? r.body.str(pl) : nullptr;
                if (prompt && !is_root(prompt, pl)) { dismiss(talk, prompt, pl); rc = kal_err_again; }
            }
        } else if (rc == kal_ok) {
            char label[KAL_SECRET_NAME_MAX * 2 + 3];
            okl_uptr ln = 0;
            for (kal_uintptr k = 0; k < sn; ++k) label[ln++] = service[k];
            label[ln++] = ':'; label[ln++] = ' ';
            for (kal_uintptr k = 0; k < an; ++k) label[ln++] = account[k];
            reply r;
            rc = talk.run(call{ kSecrets, sl->collection, sl->collection_len, "org.freedesktop.Secret.Collection", "CreateItem", "a{sv}(oayays)b" },
                          [&](writer& m) {
                              auto props = m.open_array(8);
                              m.pad(8); m.str("org.freedesktop.Secret.Item.Label"); m.sig("s"); m.str(label, ln);
                              m.pad(8); m.str("org.freedesktop.Secret.Item.Attributes"); m.sig("a{ss}");
                              attributes(m, service, sn, account, an, true);
                              m.close_array(props);
                              secret_struct(m, *sl, secret, len);
                              m.u32(1);   // replace an item with these attributes
                          }, "oo", r);
            if (rc == kal_ok) {
                okl_uptr il = 0, pl = 0;
                r.body.str(il);
                const char* prompt = r.body.str(pl);
                if (!r.body.ok) rc = kal_err_io;
                else if (!is_root(prompt, pl)) { dismiss(talk, prompt, pl); rc = kal_err_again; }
            }
        }
    }
    release(&sl->lock);
    return rc;
}

kal_intptr kal_secret_get(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an,
                          void* out, kal_uintptr cap) {
    if (!admissible(service, sn) || !admissible(account, an) || (out == nullptr && cap != 0)) return -kal_err_invalid;
    slot* sl = held(s);
    if (sl == nullptr) return -kal_err_invalid;
    wire w;
    kal_intptr result = w.map() ? 0 : -kal_err_no_memory;
    if (result == 0) {
        conversation talk{ sl->fd, &sl->serial, w };
        found f;
        int rc = search(talk, *sl, service, sn, account, an, f);
        if (rc == kal_ok && f.count == 0) rc = kal_err_not_found;
        reply r;
        if (rc == kal_ok)
            rc = talk.run(call{ kSecrets, f.path[0], f.len[0], "org.freedesktop.Secret.Item", "GetSecret", "o" },
                          [&](writer& m) { m.str(sl->session, sl->session_len); }, "(oayays)", r);
        if (rc == kal_ok) {
            reader& b = r.body;
            b.align(8);
            okl_uptr len = 0;
            b.str(len);                  // the session
            b.bytes(len);                // the parameters
            const unsigned char* value = b.bytes(len);
            if (!b.ok) rc = kal_err_io;
            else {
                const okl_uptr k = len < cap ? len : cap;
                okl::copy(out, value, k);
                result = static_cast<kal_intptr>(len);
            }
        }
        if (rc != kal_ok) result = -rc;
    }
    release(&sl->lock);
    return result;
}

int kal_secret_remove(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an) {
    if (!admissible(service, sn) || !admissible(account, an)) return kal_err_invalid;
    slot* sl = held(s);
    if (sl == nullptr) return kal_err_invalid;
    wire w;
    int rc = w.map() ? kal_ok : kal_err_no_memory;
    if (rc == kal_ok) {
        conversation talk{ sl->fd, &sl->serial, w };
        found f;
        rc = search(talk, *sl, service, sn, account, an, f);
        if (rc == kal_ok && f.count == 0) rc = kal_err_not_found;
        for (int k = 0; rc == kal_ok && k < f.count; ++k) {
            reply r;
            rc = talk.run(call{ kSecrets, f.path[k], f.len[k], "org.freedesktop.Secret.Item", "Delete", "" }, none, "o", r);
            okl_uptr pl = 0;
            const char* prompt = rc == kal_ok ? r.body.str(pl) : nullptr;
            if (rc == kal_ok && !r.body.ok) rc = kal_err_io;
            else if (prompt && !is_root(prompt, pl)) { dismiss(talk, prompt, pl); rc = kal_err_again; }
        }
    }
    release(&sl->lock);
    return rc;
}

}  // extern "C"
