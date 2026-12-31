// THE GUARD OF A HELD START (held.h): a process of its own, held to nothing, that does for a program of the start what the kernel
// refuses it, where the thing asked about is of the start.
//
// WHO ASKS IS WHAT THE KERNEL SAYS (SCM_CREDENTIALS), and what is asked for is looked at here: a name is opened, and where the kernel says
// that lies is what counts; a socket is the one that was handed over. Whatever the program wrote may be a lie, and may change while it is
// read, so nothing is read twice, and nothing of the memory the start shares is used: what the grants are is copied before the start is
// anybody's.
//
// Each question brings the socket its answer goes to. The guard ends when nobody is left who could ask.
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "held.h"
#include "names.h"
#include "numbers.h"
#include "../unit.h"

namespace okl { okl_long clone_on_stack(int (*fn)(void*), void* stack, int flags, void* arg); }   // task.cpp

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

enum class what : okl_u32 { connects, listens, binds, judges, opens_proc, opens_terminal, lists, changes, last_ };

struct question {
    what     of = what::last_;
    okl_u32  bytes = 0;       // of `text' that are used
    okl_long x[6]{};
    char     text[kName + 16];
};
struct answered { okl_long result; };

struct message { void* name; okl_u32 size, none; void* parts; okl_uptr count; void* control; okl_uptr controls; int flags, none_; };
struct piece { void* at; okl_uptr bytes; };
struct control { okl_uptr bytes; int level, kind; };          // cmsghdr, whose content follows
constexpr int kSocket = 1 /* SOL_SOCKET */, kRights = 1, kWho = 2;
constexpr okl_uptr after(okl_uptr n) { return (n + sizeof(okl_uptr) - 1) & ~(sizeof(okl_uptr) - 1); }
constexpr okl_uptr with_head(okl_uptr n) { return after(sizeof(control)) + n; }

okl_long again(auto&& call) {
    okl_long r;
    do r = call(); while (interrupted(r));
    return r;
}

// ── in the guard ───────────────────────────────────────────────────────────────────────

struct who { int pid; unsigned user, group; };
struct listener { okl_u64 node; unsigned short port; bool by_the_older; unsigned char at[4]; };    // `at': the last four of its address
struct member { int pid; okl_u64 begun; };
struct nameless { okl_u64 node; unsigned char bytes; char name[108]; };

constexpr int kListeners = 256, kMembers = 1024, kNameless = 64;
struct state {
    char*    stack;       // the end of the first; that of the second lies as far behind
    int      door, hears;       // `hears': what the kernel asks about signals comes there; -1: it does not
    bool     network;
    char     top[256];
    okl_u32  count;
    struct { okl_u32 at, n, read_only; } all[kGrants];
    okl_u32  all_m[kGrants];    // how long each place is, by the number the start has for it
    listener listeners[kListeners];
    int      next_listener;
    member   members[kMembers];
    int      next_member;
    nameless names[kNameless];
    covered  parts;
    int      next_name;
    question asked;
};
state* g;
char*  g_text;         // the grants' places

// A small file of the kernel's, asked of the kernel itself: what this image finds is another matter (asked.h).
okl_long whole(const char* name, char* b, okl_long room) {
    const okl_long fd = kopenat(at_fdcwd, as(name), o_rdonly | o_cloexec);
    if (failed(fd)) return fd;
    const okl_long n = again([&] { return ask(nr_read, fd, as(b), room - 1); });
    ask(nr_close, fd);
    b[n < 0 ? 0 : n] = 0;
    return n;
}
// When a process was begun, and by whom: from the kernel's record. 0: there is none.
okl_u64 begun(int pid, int* parent = nullptr, int* group = nullptr) {
    char name[48], b[1024];
    text(name, sizeof name) << "/proc/" << static_cast<okl_u64>(pid) << "/stat";
    const okl_long n = whole(name, b, sizeof b);
    if (n <= 0) return 0;
    const char* s = nullptr;
    for (okl_long i = 0; i < n; ++i) if (b[i] == ')') s = b + i + 1;    // the name before it may have anything
    if (s == nullptr) return 0;
    okl_u64 value = 0;
    for (int field = 3; field <= 22; ++field) {
        while (*s == ' ') ++s;
        value = 0;
        if (field == 3 && (*s == 'Z' || *s == 'X')) return 0;
        for (; *s != ' ' && *s != 0; ++s) if (*s >= '0' && *s <= '9') value = value * 10 + static_cast<okl_u64>(*s - '0');
        if (field == 4 && parent != nullptr) *parent = static_cast<int>(value);
        if (field == 5 && group != nullptr) *group = static_cast<int>(value);
    }
    return value + 1;
}
bool known(int pid, okl_u64 when) {
    for (const member& m : g->members) if (m.pid == pid && m.begun == when) return true;
    return false;
}
void is_a_member(int pid) {
    const okl_u64 when = begun(pid);
    if (when == 0 || known(pid, when)) return;
    g->members[g->next_member] = { pid, when };
    g->next_member = (g->next_member + 1) % kMembers;
}
// A PROGRAM OF THE START is one that asked, or was begun by one, at whatever distance. One that lost its starter and never asked is not
// found to be one: it is then not signalled, which is the lesser wrong.
bool of_the_start(int pid) {
    int at = pid;
    for (int steps = 0; at > 1 && steps < 256; ++steps) {
        int parent = 0;
        const okl_u64 when = begun(at, &parent);
        if (when == 0) return false;
        if (known(at, when)) { if (at != pid) is_a_member(pid); return true; }
        at = parent;
    }
    return false;
}

// Where the kernel says that a descriptor's file lies.
bool lies_at(okl_long fd, char* out) {
    char link[40];
    text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(fd);
    const okl_long n = ask(nr_readlinkat, at_fdcwd, as(link), as(out), kName - 1);
    if (failed(n)) return false;
    out[n] = 0;
    return out[0] == '/';
}
// Whether `place' is `at', of `n' bytes, or lies beneath it.
bool is_in(const char* place, const char* at, okl_uptr n) {
    for (okl_uptr i = 0; i < n; ++i) if (place[i] != at[i]) return false;
    return n == 0 || place[n] == '/' || place[n] == 0;
}
// The grant that holds a place: the longest; nullptr: none does, or what it has there is covered by another (held.h).
const auto* grant_of(const char* place) {
    decltype(&g->all[0]) best = nullptr;
    for (okl_u32 i = 0; i < g->count; ++i) {
        const okl_uptr n = g->all[i].n;
        if (is_in(place, g_text + g->all[i].at, n) && (best == nullptr || n >= best->n)) best = &g->all[i];
    }
    for (okl_u32 i = 0; best != nullptr && i < g->parts.count; ++i)
        if (const auto& part = g->parts.all[i]; best->n < part.n && is_in(place, g->parts.text + part.at, part.n)) best = nullptr;
    return best;
}

constexpr unsigned short kLocal = 1, kOlder = 2, kNewer = 10;
struct internet  { unsigned short family, port; unsigned char at[4]; char none[8]; };
struct internet6 { unsigned short family, port; okl_u32 flow; unsigned char at[16]; okl_u32 scope; };
constexpr unsigned short turned(unsigned short v) { return static_cast<unsigned short>(v << 8 | v >> 8); }

// Whether an address is the loopback's, or none in particular; its port, in this machine's order.
bool of_here(const char* a, okl_long size, unsigned short& port, bool& any, bool& older) {
    any = older = false;
    if (size >= 16 && *reinterpret_cast<const unsigned short*>(a) == kOlder) {
        const auto* v = reinterpret_cast<const internet*>(a);
        port = turned(v->port);
        older = true;
        any = (v->at[0] | v->at[1] | v->at[2] | v->at[3]) == 0;
        return any || v->at[0] == 127;
    }
    if (size >= 28 && *reinterpret_cast<const unsigned short*>(a) == kNewer) {
        const auto* v = reinterpret_cast<const internet6*>(a);
        port = turned(v->port);
        unsigned sum = 0;
        for (int i = 0; i < 10; ++i) sum |= v->at[i];
        if (sum == 0 && v->at[10] == 0xff && v->at[11] == 0xff) {
            older = true;
            any = (v->at[12] | v->at[13] | v->at[14] | v->at[15]) == 0;
            return any || v->at[12] == 127;
        }
        for (int i = 10; i < 15; ++i) sum |= v->at[i];
        any = sum == 0 && v->at[15] == 0;
        return sum == 0 && v->at[15] <= 1;
    }
    return false;
}

// The last four bytes of an address: all that tells those of the loopback apart, with whether it is one of the older family. None in
// particular is the first of the loopback's.
constexpr unsigned char kFirst[4] = { 127, 0, 0, 1 }, kFirstOfNewer[4] = { 0, 0, 0, 1 };
void end_of(const char* a, bool any, bool older, unsigned char (&at)[4]) {
    copy(at, any ? older ? kFirst : kFirstOfNewer : *reinterpret_cast<const unsigned short*>(a) == kOlder ? reinterpret_cast<const internet*>(a)->at : reinterpret_cast<const internet6*>(a)->at + 12, 4);
}
bool alike(const unsigned char (&a)[4], const unsigned char (&b)[4]) { return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]; }

okl_u64 node_of(okl_long fd) {
    kstat st{};
    return failed(kfstat(fd, &st)) ? 0 : st.ino;
}
// WHO LISTENS AT A PORT is in the kernel's list by the number of the socket. A port that a program of the start gave back may be somebody
// else's by now; and somebody else's may listen at the same one beside it, where both let that (SO_REUSEPORT), and the kernel says which
// of them is reached. Where the system does not show the list, as Android, what was written down is believed.
bool still_listens(const listener& l) {
    static constexpr const char* lists[] = { "/proc/net/tcp", "/proc/net/tcp6" };
    const auto ours = [](okl_u64 node) { for (const listener& one : g->listeners) if (one.node == node) return true; return false; };
    bool found = false;
    for (const char* list : lists) {
        const okl_long fd = kopenat(at_fdcwd, as(list), o_rdonly | o_cloexec);
        if (failed(fd)) return true;
        char b[4096];
        okl_long left = 0;
        for (;;) {
            const okl_long n = again([&] { return ask(nr_read, fd, as(b + left), static_cast<okl_long>(sizeof b) - left); });
            if (n <= 0) break;
            const okl_long all = left + n;
            okl_long line = 0;
            for (okl_long i = 0; i < all; ++i) {
                if (b[i] != '\n') continue;
                // sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
                const char* s = b + line;
                const char* const end = b + i;
                line = i + 1;
                int field = 0;
                okl_u64 port = 0, node = 0, how = 0, end_of_it = 0;
                bool    older = list == lists[0];
                while (s < end) {
                    while (s < end && *s == ' ') ++s;
                    const char* const from = s;
                    while (s < end && *s != ' ') ++s;
                    const auto hex = [&](const char* p) { okl_u64 v = 0; for (; p < s; ++p) v = v * 16 + static_cast<okl_u64>(*p <= '9' ? *p - '0' : (*p | 32) - 'a' + 10); return v; };
                    if (field == 1) {
                        const char* p = s;
                        while (p > from && p[-1] != ':') --p;
                        port = hex(p);
                        // Four bytes at a time, each time as a number of this machine's; before the last four, what marks an older one.
                        const auto four = [&](const char* q) { okl_u64 v = 0; for (int k = 0; k < 8; ++k) v = v * 16 + static_cast<okl_u64>(q[k] <= '9' ? q[k] - '0' : (q[k] | 32) - 'a' + 10); return v; };
                        if (p - 9 >= from) end_of_it = four(p - 9);
                        if (p - 17 >= from) older = four(p - 17) == 0xffff0000u;
                    }
                    else if (field == 3) how = hex(from);
                    else if (field == 9) for (const char* p = from; p < s; ++p) node = node * 10 + static_cast<okl_u64>(*p - '0');
                    ++field;
                }
                if (how != 0x0a || port != l.port) continue;
                const unsigned char at[4] = { static_cast<unsigned char>(end_of_it), static_cast<unsigned char>(end_of_it >> 8), static_cast<unsigned char>(end_of_it >> 16), static_cast<unsigned char>(end_of_it >> 24) };
                if (node == l.node) found = true;
                else if (older == l.by_the_older && alike(at, l.at) && !ours(node)) { ask(nr_close, fd); return false; }
            }
            left = all - line;
            if (left == static_cast<okl_long>(sizeof b)) left = 0;
            for (okl_long i = 0; i < left; ++i) b[i] = b[line + i];
        }
        ask(nr_close, fd);
    }
    return found;
}

okl_long binds(okl_long fd, question& q) {
    unsigned short port = 0;
    bool any = false, older = false;
    if (fd < 0) return -e_badf;
    if (g->network) {
        if (!of_here(q.text, q.bytes, port, any, older)) return -e_addrnotavail;
        // At every address is at the loopback here; a listener of the newer family has the older's programs come to it as well.
        if (any && !older) { auto* v = reinterpret_cast<internet6*>(q.text); v->at[10] = v->at[11] = 0xff; v->at[12] = 127; v->at[15] = 1; }
        if (any && older) {
            auto* const at = *reinterpret_cast<unsigned short*>(q.text) == kOlder ? reinterpret_cast<internet*>(q.text)->at : reinterpret_cast<internet6*>(q.text)->at + 12;
            at[0] = 127, at[1] = at[2] = 0, at[3] = 1;
        }
    }
    okl_long r = ask(nr_bind, fd, as(q.text), q.bytes);
    if (any && !older && r == -e_inval) {    // one that is of the newer family alone
        auto* v = reinterpret_cast<internet6*>(q.text);
        for (int i = 0; i < 15; ++i) v->at[i] = 0;
        r = ask(nr_bind, fd, as(q.text), q.bytes);
    }
    return r;
}
okl_long listens(okl_long fd, const question& q) {
    if (fd < 0) return -e_badf;
    char a[128] = {};
    okl_u32 n = sizeof a;
    if (const okl_long r = ask(nr_getsockname, fd, as(a), as(&n)); failed(r)) return r;
    const auto family = *reinterpret_cast<const unsigned short*>(a);
    if (family == kLocal && a[2] == 0 && n > 3) {
        nameless& one = g->names[g->next_name];
        one.node = node_of(fd);
        one.bytes = static_cast<unsigned char>(n - 2 < sizeof one.name ? n - 2 : sizeof one.name);
        copy(one.name, a + 2, one.bytes);
        g->next_name = (g->next_name + 1) % kNameless;
    }
    unsigned short port = 0;
    bool any = false, older = false;
    if (family == kOlder || family == kNewer) {
        of_here(a, n, port, any, older);
        if (port == 0) {
            question all;
            all.bytes = family == kOlder ? 16u : 28u;
            fill(all.text, 0, all.bytes);
            *reinterpret_cast<unsigned short*>(all.text) = family;
            if (const okl_long r = binds(fd, all); failed(r)) return r;
            n = sizeof a;
            ask(nr_getsockname, fd, as(a), as(&n));
            of_here(a, n, port, any, older);
        }
    }
    const okl_long r = ask(nr_listen, fd, q.x[0]);
    if (!failed(r) && port != 0) {
        listener& l = g->listeners[g->next_listener];
        l = { node_of(fd), port, older, {} };
        end_of(a, any, older, l.at);
        g->next_listener = (g->next_listener + 1) % kListeners;
    }
    return r;
}

// The socket of a name, where a grant holds it. A descriptor of it, by which it is reached whatever the name becomes.
okl_long socket_at(const char* name, char* place) {
    const okl_long fd = kopenat(at_fdcwd, as(name), o_path | o_cloexec);
    if (failed(fd)) return fd;
    if (lies_at(fd, place) && grant_of(place) != nullptr) return fd;
    ask(nr_close, fd);
    return -e_noent;
}
okl_long connects(okl_long fd, question& q) {
    if (fd < 0) return -e_badf;
    const auto family = q.bytes >= 2 ? *reinterpret_cast<const unsigned short*>(q.text) : 0;
    if (family == 0) return ask(nr_connect, fd, as(q.text), q.bytes);    // it is let go of whom it was joined to
    if (family == kLocal) {
        if (q.bytes <= 2) return -e_inval;
        if (q.text[2] == 0) {
            // A name of no file: one that a program of the start listens at.
            for (const nameless& one : g->names) {
                if (one.bytes == 0 || one.bytes != q.bytes - 2) continue;
                bool same = true;
                for (okl_u32 i = 0; same && i < one.bytes; ++i) same = one.name[i] == q.text[2 + i];
                if (same) return ask(nr_connect, fd, as(q.text), q.bytes);
            }
            return -e_connrefused;
        }
        q.text[q.bytes] = 0;
        char place[kName];
        const okl_long at = socket_at(q.text + 2, place);
        if (failed(at)) return at;
        struct { unsigned short family; char path[40]; } to{ kLocal, {} };
        text t(to.path, sizeof to.path);
        t << "/proc/self/fd/" << static_cast<okl_u64>(at);
        const okl_long r = ask(nr_connect, fd, as(&to), static_cast<okl_long>(2 + t.n + 1));
        ask(nr_close, at);
        return r;
    }
    if (family != kOlder && family != kNewer) return -e_afnosupport;
    if (!g->network) return ask(nr_connect, fd, as(q.text), q.bytes);
    unsigned short port = 0;
    bool any = false, older = false;
    if (!of_here(q.text, q.bytes, port, any, older)) return -e_netunreach;
    unsigned char to[4];
    end_of(q.text, any, older, to);
    for (int back = 1; back <= kListeners; ++back) {
        const listener& l = g->listeners[(g->next_listener - back + kListeners) % kListeners];
        if (l.port != port || l.node == 0) continue;
        // At the address that is asked for, and at no other of the loopback: somebody else may listen there at the same port. One of the
        // newer family that has the older's as well is at the older's first address here, by whichever it is asked for.
        const bool by_the_other = family == kNewer && !older && l.by_the_older;
        if (by_the_other ? !alike(l.at, kFirst) : older != l.by_the_older || !alike(l.at, to)) continue;
        if (!still_listens(l)) continue;
        // To the address that was looked at, written out: of one of all zeros the kernel makes what the socket itself is bound to, which
        // may be another one, where somebody else listens.
        if (family == kOlder) copy(reinterpret_cast<internet*>(q.text)->at, l.at, 4);
        else {
            auto* const v = reinterpret_cast<internet6*>(q.text)->at;
            for (int i = 0; i < 12; ++i) v[i] = l.by_the_older && i >= 10 ? 0xff : 0;
            copy(v + 12, l.at, 4);
        }
        return ask(nr_connect, fd, as(q.text), q.bytes);
    }
    return -e_connrefused;
}

// WHOM A PROGRAM MAY SIGNAL (held.h), and say of how it runs. The kernel asks about a call that waits meanwhile: its numbers cannot change, and where the one
// it is for is of the start the call goes on as it is.
struct notice { okl_u64 id; okl_u32 pid, flags; int call; okl_u32 kind; okl_u64 at, x[6]; };
struct verdict { okl_u64 id; okl_long value; int error; okl_u32 flags; };
constexpr okl_u32 kGoesOn = 1;    // SECCOMP_USER_NOTIF_FLAG_CONTINUE

// The process that a thread is of.
int whose(int thread) {
    char name[48], b[1024];
    text(name, sizeof name) << "/proc/" << static_cast<okl_u64>(thread) << "/status";
    if (whole(name, b, sizeof b) <= 0) return 0;
    for (const char* s = b; *s != 0; ++s) {
        if (s != b && s[-1] != '\n') continue;
        const char* with = "Tgid:\t";
        const char* p = s;
        while (*with != 0 && *p == *with) ++p, ++with;
        if (*with != 0) continue;
        int v = 0;
        for (; *p >= '0' && *p <= '9'; ++p) v = v * 10 + (*p - '0');
        return v;
    }
    return 0;
}
// Every process of a group, or every one; `does' answers whether it is to go on.
bool each_of(int group, auto&& does) {
    const okl_long all = kopenat(at_fdcwd, as("/proc"), o_rdonly | o_directory | o_cloexec);
    if (failed(all)) return false;
    alignas(8) char b[4096];
    bool on = true;
    for (okl_long n; on && (n = ask(nr_getdents64, all, as(b), sizeof b)) > 0;)
        for (okl_long at = 0; on && at < n;) {
            const auto* const e = b + at;
            at += *reinterpret_cast<const unsigned short*>(e + 16);
            int each = 0, its = 0;
            const char* s = e + 19;
            for (; *s >= '0' && *s <= '9'; ++s) each = each * 10 + (*s - '0');
            if (*s != 0 || each == 0 || begun(each, nullptr, &its) == 0 || (group != 0 && its != group)) continue;
            on = does(each);
        }
    ask(nr_close, all);
    return on;
}
void judge(verdict& v, const notice& n) {
    const int from = whose(static_cast<int>(n.pid)), to = static_cast<int>(n.x[0]);
    v = { n.id, 0, -e_srch, 0 };
    if (from != 0) is_a_member(from);
    const auto goes_on = [&] { v.error = 0, v.flags = kGoesOn; };
    if (n.call != c_kill) {
        // A thread, by its number; the two that say what kind it is of, of a process alone.
        const bool of_priority = n.call == c_setpriority || n.call == c_getpriority, with_kind = of_priority || n.call == c_ioprio_set || n.call == c_ioprio_get;
        const int its = whose(with_kind ? static_cast<int>(n.x[1]) : to);
        if (with_kind && n.x[0] != (of_priority ? 0u : 1u)) v.error = -e_perm;
        else if (its != 0 && (its == from || of_the_start(its))) goes_on();
        return;
    }
    if (to > 0) { if (to == from || of_the_start(to)) goes_on(); return; }
    // Many at once: where all of a group are of the start; otherwise those that are, one by one.
    int group = to < -1 ? -to : 0;
    if (to == 0) begun(from, nullptr, &group);
    if (to != -1 && group == 0) return;
    if (to != -1 && each_of(group, [&](int each) { return of_the_start(each); })) { goes_on(); return; }
    const int signal = static_cast<int>(n.x[1]);
    if (signal < 0 || signal > 64) { v.error = -e_inval; return; }
    each_of(group, [&](int each) {
        // Held by a descriptor while it is looked at: its number may be another's the next moment.
        if (to == -1 && each == from) return true;
        const okl_long held = ask(nr_pidfd_open, each, 0);
        if (failed(held)) return true;
        if (of_the_start(each) && !failed(ask(nr_pidfd_send_signal, held, signal, 0, 0))) v.error = 0;
        ask(nr_close, held);
        return true;
    });
}
void judges() {
    alignas(8) char is[256] = {}, says[256] = {};    // the kernel may know a larger one: it writes no more than it was asked for
    notice& n = *reinterpret_cast<notice*>(is);
    if (failed(ask(nr_ioctl, g->hears, 0xc0502100 /* NOTIF_RECV */, as(is)))) return;    // it was interrupted meanwhile
    static_assert(sizeof(notice) == 80 && sizeof(verdict) == 24);
    judge(*reinterpret_cast<verdict*>(says), n);
    ask(nr_ioctl, g->hears, 0xc0182101 /* NOTIF_SEND */, as(says));
}

// WHAT OF `/proc' A PROGRAM HAS: of the machine, what says nothing of programs; of a program of the start, all but the ways that lead out of
// `/proc' again. The list of processes is not given: it has everybody's.
okl_long opens_proc(const question& q) {
    const char* s = q.text;
    static constexpr char head[] = "/proc/";
    for (int i = 0; i < 6; ++i) if (*s++ != head[i]) return -e_acces;
    const auto starts = [](const char* a, const char* with) { while (*with && *a == *with) ++a, ++with; return *with == 0 && (*a == 0 || *a == '/'); };
    if (*s >= '0' && *s <= '9') {
        int pid = 0;
        const char* rest = s;
        for (; *rest >= '0' && *rest <= '9'; ++rest) pid = pid * 10 + (*rest - '0');
        if ((*rest != 0 && *rest != '/') || !of_the_start(pid)) return -e_noent;
        static constexpr const char* lead_out[] = { "fd", "root", "cwd", "exe", "ns", "map_files", "net", ".." };
        for (const char* p = rest; *p;) {
            while (*p == '/') ++p;
            for (const char* out : lead_out) if (starts(p, out) && !(out[0] == 'f' && p[2] == 0)) return -e_acces;
            while (*p && *p != '/') ++p;
        }
        return kopenat(at_fdcwd, as(q.text), (q.x[0] & ~okl_long{0100 | 0200 | 01000}) | o_cloexec | o_nofollow | 0400 /* O_NOCTTY */);
    }
    bool given = false;
    static constexpr const char* of_the_machine[] = { "cpuinfo", "meminfo", "stat", "uptime", "loadavg", "version", "filesystems", "devices", "cgroups", "swaps",
                                                      "vmstat", "zoneinfo", "sys", "pressure", "cmdline", "misc" };
    for (const char* one : of_the_machine)
        given = given || starts(s, one);
    for (const char* p = s; *p; ++p) if (p[0] == '.' && p[1] == '.') given = false;
    if (!given || (q.x[0] & 3) != 0) return -e_acces;
    return kopenat(at_fdcwd, as(q.text), o_rdonly | o_cloexec | o_nofollow | (q.x[0] & o_directory));
}

// A directory of which a part is covered (held.h): on the way from its grant to that part. By its descriptor its names are listed, and
// nothing in it is opened that the kernel does not let the program open by itself.
okl_long lists(const question& q) {
    const okl_long fd = kopenat(at_fdcwd, as(q.text), o_rdonly | o_directory | o_cloexec);
    if (failed(fd)) return fd;
    char place[kName];
    if (lies_at(fd, place)) {
        const okl_uptr n = length(place);
        for (okl_u32 i = 0; i < g->parts.count; ++i) {
            const auto& part = g->parts.all[i];
            const char* const at = g->parts.text + part.at;
            const okl_uptr m = g->all_m[part.of];
            bool is = n >= m && n < part.n && at[n] == '/';
            for (okl_uptr c = 0; is && c < n; ++c) is = at[c] == place[c];
            if (is) return fd;
        }
    }
    ask(nr_close, fd);
    return -e_acces;
}

// `given': a file the program has open; otherwise the one of the name. Of one that has no name any more, and of what never had one, a
// pipe or memory, nobody else has the attributes.
okl_long changes(question& q, okl_long given) {
    const okl_long call = q.x[0];
    const bool the_link = call == c_lsetxattr || call == c_lremovexattr || (q.x[5] & 0x100 /* AT_SYMLINK_NOFOLLOW */) != 0;
    const okl_long fd = given >= 0 ? given : kopenat(at_fdcwd, as(q.text), o_path | o_cloexec | (the_link ? static_cast<okl_long>(o_nofollow) : 0));
    if (failed(fd)) return fd;
    char place[kName], link[40];
    okl_long r = given >= 0 ? -e_perm : -e_noent;
    kstat is{};
    const bool lies = lies_at(fd, place), nobodys = given >= 0 && (!lies || (!failed(kfstat(fd, &is)) && is.nlink == 0));
    if (const auto* const by = lies ? grant_of(place) : nullptr; by != nullptr || nobodys) {
        text(link, sizeof link) << "/proc/self/fd/" << static_cast<okl_u64>(fd);
        const char* const more = q.text + length(q.text) + 1;
        if (!nobodys && by->read_only != 0) r = -e_rofs;
        else if (call == c_fchmodat || call == c_fchmodat2) r = the_link ? -e_opnotsupp : ask(c_fchmodat, at_fdcwd, as(link), q.x[1] & 07777);
        else if (call == c_fchownat) r = ask(c_fchownat, fd, as(""), q.x[1], q.x[2], at_empty_path);
        else if (call == c_utimensat) r = ask(c_utimensat, the_link ? fd : at_fdcwd, the_link ? as("") : as(link), q.x[1] != 0 ? as(more) : 0, the_link ? at_empty_path : 0);
        else if (the_link) r = -e_opnotsupp;    // an attribute of a link itself
        else if (call == c_setxattr) r = ask(c_setxattr, as(link), as(more), as(more + length(more) + 1), q.x[1], q.x[2]);
        else if (call == c_removexattr) r = ask(c_removexattr, as(link), as(more));
        else r = -e_nosys;
    }
    if (given < 0) ask(nr_close, fd);
    return r;
}

void says(okl_long to, okl_long result, okl_long fd) {
    answered a{ result };
    piece p{ &a, sizeof a };
    alignas(8) char room[with_head(sizeof(int))] = {};
    message m{ nullptr, 0, 0, &p, 1, nullptr, 0, 0, 0 };
    if (fd >= 0) {
        *reinterpret_cast<control*>(room) = { with_head(sizeof(int)), kSocket, kRights };
        const int one = static_cast<int>(fd);
        copy(room + after(sizeof(control)), &one, sizeof one);
        m.control = room, m.controls = sizeof room;
    }
    ask(nr_sendmsg, to, as(&m), 0x4000 /* MSG_NOSIGNAL */ | 0x40 /* MSG_DONTWAIT */);
}

[[noreturn]] void guards() {
    question& q = g->asked;
    for (;;) {
        struct { int fd; short wants, has; } both[2] = { { g->door, 1, 0 }, { g->hears, 1, 0 } };
        if (failed(ask(nr_ppoll, as(both), 2, 0, 0, 0))) continue;
        if ((both[1].has & 1) != 0) { judges(); continue; }
        if (both[0].has == 0) { if (both[1].has != 0) ask(nr_close, g->hears), g->hears = -1; continue; }
        piece p{ &q, sizeof q };
        alignas(8) char room[after(with_head(sizeof(who))) + after(with_head(2 * sizeof(int)))] = {};
        message m{ nullptr, 0, 0, &p, 1, room, sizeof room, 0, 0 };
        const okl_long n = again([&] { return ask(nr_recvmsg, g->door, as(&m), 0x40000000 /* MSG_CMSG_CLOEXEC */); });
        if (n <= 0) break;    // nobody is left
        who from{};
        int fds[2] = { -1, -1 };
        for (okl_uptr at = 0; at + sizeof(control) <= m.controls;) {
            const auto* const c = reinterpret_cast<const control*>(room + at);
            if (c->bytes < sizeof(control)) break;
            const char* const with = room + at + after(sizeof(control));
            if (c->level == kSocket && c->kind == kWho) copy(&from, with, sizeof from);
            if (c->level == kSocket && c->kind == kRights) copy(fds, with, c->bytes - after(sizeof(control)) < sizeof fds ? c->bytes - after(sizeof(control)) : sizeof fds);
            at += after(c->bytes);
        }
        constexpr okl_long head = static_cast<okl_long>(__builtin_offsetof(question, text));
        if (from.pid > 0 && fds[0] >= 0 && n >= head && q.bytes <= kName && head + static_cast<okl_long>(q.bytes) <= n) {
            is_a_member(from.pid);
            q.text[q.bytes] = 0;
            okl_long r = -e_nosys, made = -1;
            bool done = false;
            switch (q.of) {
                // One that may wait is done by a process of its own, so that others are answered meanwhile. It is nobody's child to wait for.
                case what::connects:
                    if (q.x[0] != 0 && ask(nr_clone, 0, 0, 0, 0, 0) == 0) {
                        says(fds[0], connects(fds[1], q), -1);
                        ask(nr_exit_group, 0);
                    }
                    if (q.x[0] != 0) done = true;
                    else r = connects(fds[1], q);
                    break;
                case what::listens:    r = listens(fds[1], q); break;
                case what::binds:      r = binds(fds[1], q); break;
                case what::judges:     r = g->hears < 0 && fds[1] >= 0 ? ask(nr_fcntl, fds[1], 1030 /* F_DUPFD_CLOEXEC */, 0) : -e_perm; if (!failed(r)) g->hears = static_cast<int>(r), r = 0; break;
                case what::opens_proc: made = opens_proc(q); r = failed(made) ? made : 0; break;
                // The other end of a terminal, by the end the program has.
                case what::opens_terminal: made = fds[1] < 0 ? -e_badf : ask(nr_ioctl, fds[1], 0x5441 /* TIOCGPTPEER */, q.x[0] | o_cloexec | 0400 /* O_NOCTTY */); r = failed(made) ? made : 0; break;
                case what::lists:      made = lists(q); r = failed(made) ? made : 0; break;
                case what::changes:    r = changes(q, fds[1]); break;
                default: break;
            }
            if (!done) says(fds[0], r, made);
            if (made >= 0) ask(nr_close, made);
        }
        for (const int fd : fds) if (fd >= 0) ask(nr_close, fd);
        while (ask(nr_wait4, -1, 0, 0x40000001 /* __WALL | WNOHANG */, 0) > 0) { }
    }
    if (g->top[0] != 0) take_away_top(g->top);
    ask(nr_exit_group, 0);
    for (;;) { }
}

// ── in a program of the start ──────────────────────────────────────────────────────────

okl_long asks(question& q, okl_long with, okl_long* got = nullptr) {
    int pair[2];
    if (const okl_long r = ask(nr_socketpair, 1, 5 /* SOCK_SEQPACKET */ | 02000000 /* CLOEXEC */, 0, as(pair)); failed(r)) return r;
    piece p{ &q, static_cast<okl_uptr>(__builtin_offsetof(question, text)) + q.bytes };
    const int fds[2] = { pair[1], static_cast<int>(with) };
    const okl_uptr count = with >= 0 ? 2 : 1;
    alignas(8) char room[after(with_head(2 * sizeof(int)))] = {};
    *reinterpret_cast<control*>(room) = { with_head(count * sizeof(int)), kSocket, kRights };
    copy(room + after(sizeof(control)), fds, count * sizeof(int));
    message m{ nullptr, 0, 0, &p, 1, room, after(with_head(count * sizeof(int))), 0, 0 };
    okl_long r = again([&] { return ask(nr_sendmsg, shared().kept + 2, as(&m), 0x4000); });
    ask(nr_close, pair[1]);
    answered a{ -e_perm };
    if (!failed(r)) {
        piece into{ &a, sizeof a };
        alignas(8) char back[after(with_head(sizeof(int)))] = {};
        message n{ nullptr, 0, 0, &into, 1, back, sizeof back, 0, 0 };
        r = ask(nr_recvmsg, pair[0], as(&n), 0x40000000);
        if (!failed(r)) {
            r = r == static_cast<okl_long>(sizeof a) ? a.result : -e_perm;    // a guard that is not there
            const auto* const c = reinterpret_cast<const control*>(back);
            if (got != nullptr && n.controls >= with_head(sizeof(int)) && c->kind == kRights) {
                int fd;
                copy(&fd, back + after(sizeof(control)), sizeof fd);
                *got = fd;
            }
        }
    }
    ask(nr_close, pair[0]);
    return r;
}

}  // namespace

// The directories in it were made empty, for the names of the grants (begin.cpp): only such are taken away.
void take_away_top(const char* top) {
    const auto take_away = [](auto&& self, okl_long in, const char* name, int depth) -> void {
        const okl_long d = depth < 64 ? kopenat(in, as(name), o_rdonly | o_directory | o_nofollow | o_cloexec) : -1;
        if (failed(d)) return;
        alignas(8) char b[2048];
        for (okl_long n; (n = ask(nr_getdents64, d, as(b), sizeof b)) > 0;)
            for (okl_long at = 0; at < n; at += *reinterpret_cast<const unsigned short*>(b + at + 16)) {
                const char* const each = b + at + 19;
                if (!equal(each, ".") && !equal(each, "..")) self(self, d, each, depth + 1);
            }
        ask(nr_close, d);
        ask(nr_unlinkat, in, as(name), 0x200 /* AT_REMOVEDIR */);
    };
    take_away(take_away, at_fdcwd, top, 0);
}

okl_long begin_guard(const book& b, const covered& parts, const char* top) {
    // Memory and stacks of its own: what this process is on is shared with whoever starts it, and with every process it makes.
    constexpr okl_uptr stack = 128 * 1024, bytes = (sizeof(state) + 2 * kGrants * kName + 65535) & ~okl_uptr{65535};
    const okl_long room = kmmap(0, bytes + 2 * stack, prot_read | prot_write, map_private | map_anonymous, -1, 0);
    if (failed(room)) return room;
    g = reinterpret_cast<state*>(room);
    g_text = reinterpret_cast<char*>(room) + sizeof(state);
    okl_u32 n = 0;
    g->parts = parts;
    for (okl_u32 i = 0; i < b.count; ++i) {
        g->all_m[i] = b.all[i].m;
        if (is_the_guards(b.text(b.all[i].name))) continue;
        copy(g_text + n, b.text(b.all[i].source), b.all[i].m);
        g->all[g->count++] = { n, b.all[i].m, b.all[i].read_only };
        n += b.all[i].m + 1;
    }
    g->network = b.network != 0;
    if (top != nullptr) copy(g->top, top, length(top) + 1);
    g->stack = reinterpret_cast<char*>(room) + bytes + stack;
    int door[2];
    okl_long r = ask(nr_socketpair, 1, 5 | 02000000, 0, as(door));
    if (failed(r)) return r;
    g->door = door[0];
    g->hears = -1;
    const int on = 1;
    ask(nr_setsockopt, door[0], kSocket, 16 /* SO_PASSCRED */, as(&on), sizeof on);
    // Begun by a process that ends at once: the program is to find no child it did not begin.
    const auto guard = [](void*) -> int {
        // Not of the program's group or terminal, nor to be ended by what ends those.
        ask(nr_setsid);
        ask(nr_prctl, 15 /* PR_SET_NAME */, as(unit::kReaper), 0, 0, 0);
        ask(nr_prctl, 4 /* PR_SET_DUMPABLE */, 0, 0, 0, 0);
        // Nothing of the starter's is held by it: whoever waits for the end of a stream would wait for this.
        ask(nr_dup3, g->door, 0, 0);
        ask(nr_close_range, 1, static_cast<okl_long>(~0u), 0);
        g->door = 0;
        ask(nr_chdir, as("/"));
        ksigset every = ~ksigset{0};
        ask(nr_rt_sigprocmask, 2, as(&every), 0, sizeof every);
        guards();
    };
    const auto between = [](void* begins) -> int {
        const okl_long one = clone_on_stack(reinterpret_cast<int (*)(void*)>(begins), g->stack + stack, 17 /* SIGCHLD */, nullptr);
        ask(nr_exit_group, failed(one) ? 1 : 0);
        return 0;
    };
    const okl_long first = clone_on_stack(+between, g->stack, 17, reinterpret_cast<void*>(+guard));
    int status = 1;
    if (!failed(first)) again([&] { return ask(nr_wait4, first, as(&status), 0x40000000 /* __WALL */, 0); });
    ask(nr_close, door[0]);
    ask(nr_munmap, room, static_cast<okl_long>(bytes + 2 * stack));
    r = failed(first) ? first : status == 0 ? ask(nr_dup3, door[1], b.kept + 2, 0) : -e_again;
    ask(nr_close, door[1]);
    // It knows the programs of the start by who asked it, and by whom those were begun: this is the first.
    if (!failed(r)) {
        question q;
        r = asks(q, -1);
        if (r == -e_nosys) r = 0;
    }
    return r;
}

okl_long guarded_connect(okl_long socket, const void* address, okl_long size, bool may_wait) {
    question q;
    q.of = what::connects;
    if (size < 0 || size > 128) return -e_inval;
    q.bytes = static_cast<okl_u32>(size);
    q.x[0] = may_wait;
    copy(q.text, address, static_cast<okl_uptr>(size));
    return asks(q, socket);
}
okl_long guarded_bind(okl_long socket, const void* address, okl_long size) {
    question q;
    q.of = what::binds;
    if (size < 0 || size > 128) return -e_inval;
    q.bytes = static_cast<okl_u32>(size);
    copy(q.text, address, static_cast<okl_uptr>(size));
    return asks(q, socket);
}
okl_long guarded_listen(okl_long socket, okl_long backlog) {
    question q;
    q.of = what::listens;
    q.bytes = 0;
    q.x[0] = backlog;
    return asks(q, socket);
}
okl_long begin_judging(okl_long listener) {
    question q;
    q.of = what::judges;
    return asks(q, listener);
}
// `/dev/pts/<n>', as the kernel numbers a device: its kind, 136 and those behind it, each with 256.
constexpr okl_u64 number_of_terminal(int n) { return static_cast<okl_u64>(136 + n / 256) << 8 | static_cast<okl_u64>(n % 256); }
okl_long guarded_proc(const char* name, okl_long flags) {
    question q;
    q.of = what::opens_proc;
    q.bytes = static_cast<okl_u32>(length(name));
    if (q.bytes > kName) return -e_nametoolong;
    q.x[0] = flags;
    copy(q.text, name, q.bytes);
    okl_long fd = -1;
    const okl_long r = asks(q, -1, &fd);
    if (failed(r)) return r;
    if (fd >= 0 && (flags & o_cloexec) == 0) ask(nr_fcntl, fd, f_setfd, 0);
    return fd >= 0 ? fd : -e_acces;
}
okl_long guarded_listing(const char* name, okl_long flags) {
    question q;
    q.of = what::lists;
    q.bytes = static_cast<okl_u32>(length(name));
    if (q.bytes > kName) return -e_nametoolong;
    copy(q.text, name, q.bytes);
    okl_long fd = -1;
    const okl_long r = asks(q, -1, &fd);
    if (failed(r)) return r;
    if (fd >= 0 && (flags & o_cloexec) == 0) ask(nr_fcntl, fd, f_setfd, 0);
    return fd >= 0 ? fd : -e_acces;
}
okl_long guarded_change(okl_long call, const char* name, const okl_long* x, okl_long descriptor) {
    question q;
    q.of = what::changes;
    okl_uptr n = length(name) + 1;
    if (n >= kName) return -e_nametoolong;
    copy(q.text, name, n);
    q.x[0] = call;
    q.x[5] = 0;
    const auto put = [&](okl_long from, okl_uptr bytes) { if (n + bytes > kName) return false; copy(q.text + n, reinterpret_cast<const void*>(from), bytes); n += bytes; return true; };
    bool fits = true;
    switch (call) {
        case c_fchmodat: case c_fchmodat2: q.x[1] = x[2]; q.x[5] = call == c_fchmodat2 ? x[3] : 0; break;
        case c_fchownat: q.x[1] = x[2], q.x[2] = x[3], q.x[5] = x[4]; break;
        case c_utimensat: q.x[1] = x[2] != 0, q.x[5] = x[3]; if (x[2] != 0) fits = put(x[2], 32); break;
        case c_setxattr: case c_lsetxattr:
            q.x[1] = x[3], q.x[2] = x[4];
            fits = put(x[1], length(reinterpret_cast<const char*>(x[1])) + 1) && (x[3] == 0 || put(x[2], static_cast<okl_uptr>(x[3])));
            break;
        case c_removexattr: case c_lremovexattr: fits = put(x[1], length(reinterpret_cast<const char*>(x[1])) + 1); break;
        default: return -e_nosys;
    }
    if (!fits) return -e_nospc;
    q.bytes = static_cast<okl_u32>(n);
    return asks(q, descriptor);
}

// A TERMINAL THIS PROGRAM MADE: the names of the others are the person's, so none is opened by its name. The end this program holds is asked
// for the other one.
okl_long own_terminal(const char* name, okl_long flags) {
    static constexpr char head[] = "/dev/pts/";
    for (int i = 0; i < 9; ++i) if (*name++ != head[i]) return -e_acces;
    if (*name < '0' || *name > '9') return -e_acces;
    kstat any{};
    int wanted = 0;
    for (; *name >= '0' && *name <= '9'; ++name) wanted = wanted * 10 + (*name - '0');
    int same = -1;
    for (int fd = 0; fd < 1024; ++fd) {
        int is = -1;
        if (failed(ask(nr_ioctl, fd, 0x80045430 /* TIOCGPTN */, as(&is)))) {
            // The terminal itself, which the program was begun with: the same once more.
            const okl_long how = same < 0 && !failed(kfstat(fd, &any)) && (any.mode & 0170000) == 0020000 ? ask(nr_fcntl, fd, 3 /* F_GETFL */) : -1;
            if (how >= 0 && any.rdev == number_of_terminal(wanted) && ((how & 3) == 2 || (how & 3) == (flags & 3))) same = fd;
            continue;
        }
        if (is != wanted) continue;
        question q;
        q.of = what::opens_terminal;
        q.x[0] = flags;
        okl_long made = -1;
        const okl_long r = asks(q, fd, &made);
        if (failed(r)) return r;
        if (made >= 0 && (flags & o_cloexec) == 0) ask(nr_fcntl, made, f_setfd, 0);
        return made >= 0 ? made : -e_acces;
    }
    return same < 0 ? -e_acces : ask(nr_fcntl, same, (flags & o_cloexec) != 0 ? 1030 /* F_DUPFD_CLOEXEC */ : 0, 3);
}

}  // namespace okl::lnx
#endif
