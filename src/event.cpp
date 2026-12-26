// openkal.event upon epoll(7), eventfd(2), pidfd_open(2) and inotify(7) (openkal 0.27.1, clause 7.24).
//
// A COMPLETION QUEUE OVER A READINESS ONE, WITH NOTHING WATCHING BETWEEN TWO WAITS. epoll reports
// that a descriptor would transfer without blocking; the operation the caller submitted --- the
// read into its buffer, the receive, the accept, the wait for a program --- is performed inside
// the caller's own kal_event_wait once its descriptor is reported, which is the call the caller
// would have made then (clause 6.3). The queue keeps the submitted operations and their interest
// in the epoll set, and no context of its own.
//
// io_uring would complete the operations in the kernel. It is refused by the default seccomp
// profile of the common container runtimes, and an implementation is used where it is placed;
// epoll is everywhere this implementation runs, and the interface does not change if io_uring
// is added beneath it.
//
// WHAT IS PERFORMED NEVER BLOCKS. A read after readiness returns what is there. A write moves
// what the descriptor has room for at each report --- `sendto' with MSG_DONTWAIT on a socket until
// it would wait, at most PIPE_BUF bytes on a pipe, the room a pipe reported writable is guaranteed
// to have --- and keeps its place, so it completes once with the whole buffer or with the
// condition that stopped it, as kal_stream_write does (clauses 7.4, 7.24). A send is one packet or
// one call, tried at submission and then at each report until the peer has room. A regular file is never
// reported by epoll (EPERM at registration): its operation is performed at submission, which a
// disk transfer is in every environment.
//
// RELEASING A SOURCE CANCELS WHAT IS SUBMITTED UPON IT (clause 7.24, item 1): kal_close calls
// `okl::event_forget' with the descriptor before closing it, which removes it from every queue
// and completes its operations with kal_err_closed.
#include "sys.h"
#include "handle.h"
#include "lent.h"
#include "internal.h"
#include "names.h"
#include <openkal/event.h>
#include <openkal/fs.h>
#include <openkal/conn.h>
#include <openkal/process.h>
#include <openkal/memory.h>

namespace okl { int process_pidfd(kal_process h); }

namespace {

constexpr unsigned kMagic = 0x6b65766eu;   // "kevn"
constexpr kal_uintptr kPipeBuf = 4096;     // PIPE_BUF: what a writable pipe has room for

enum class op_kind : unsigned { read, write, recv, send, accept, exit, watch };

struct op {
    bool          used = false;
    op_kind       kind = op_kind::read;
    kal_u64       tag = 0;
    int           fd = -1;        // the descriptor reported: the stream's, the socket's, the pidfd
    bool          own = false;    // the pidfd, opened for this operation
    bool          file = false;   // a regular file: performed whole at submission
    kal_uintptr   word = 0;       // the handle as the caller gave it
    void*         buf = nullptr;
    kal_uintptr   len = 0;
    kal_uintptr   moved = 0;      // a write's progress: what earlier reports moved
    kal_message*  msg = nullptr;
    int           watched = 0;    // a directory's number in the queue's watch
    int           above = -1;     // and that of the directory it is in, which tells that it was removed
};

struct done { kal_u64 tag; kal_intptr result; kal_uintptr word, count; };

struct queue {
    unsigned     magic = kMagic;
    int          ep = -1, wake = -1;
    int          watch = -1;      // inotify(7), from the first directory on
    int          lock = 0;
    int          waiting = 0;
    op*          ops = nullptr;
    kal_uintptr  ops_cap = 0;
    done*        ready = nullptr;
    kal_uintptr  ready_n = 0, ready_cap = 0;
    queue*       next = nullptr;
};

// THE LOCKS ARE HELD FOR A FEW WORDS' WORK, NEVER ACROSS A WAIT: a spin is what they need.
void spin_lock(int& l) { while (__atomic_exchange_n(&l, 1, __ATOMIC_ACQUIRE)) {} }
void spin_unlock(int& l) { __atomic_store_n(&l, 0, __ATOMIC_RELEASE); }

// Every live queue, for a release of a source to find its operations.
int    g_lock = 0;
queue* g_queues = nullptr;

queue* of(kal_event q) {
    auto* p = reinterpret_cast<queue*>(q.h);
    return p && p->magic == kMagic ? p : nullptr;
}

template <class T>
bool grow(T*& a, kal_uintptr& cap, kal_uintptr want) {
    if (want <= cap) return true;
    kal_uintptr n = cap ? cap * 2 : 16;
    while (n < want) n *= 2;
    auto* b = static_cast<T*>(kal_alloc(n * sizeof(T), alignof(T)));
    if (!b) return false;
    for (kal_uintptr i = 0; i < n; ++i) b[i] = T{};
    for (kal_uintptr i = 0; i < cap; ++i) b[i] = a[i];
    if (a) kal_free(a, cap * sizeof(T), alignof(T));
    a = b;
    cap = n;
    return true;
}

void ring(queue* q) {
    const okl_u64 one = 1;
    okl::sys(okl::nr_write, q->wake, reinterpret_cast<okl_long>(&one), sizeof one);
}

// A completion handed back at the next wait; the caller holds the lock. False without room.
bool finish(queue* q, kal_u64 tag, kal_intptr result, kal_uintptr word = 0, kal_uintptr count = 0) {
    if (!grow(q->ready, q->ready_cap, q->ready_n + 1)) return false;
    q->ready[q->ready_n++] = done{ tag, result, word, count };
    return true;
}

bool reads(op_kind k) { return k != op_kind::write && k != op_kind::send; }

// What the epoll set asks of `fd': the union of what its operations wait for. A directory's names are told by
// the queue's watch and not by the directory.
unsigned interest(queue* q, int fd) {
    unsigned e = 0;
    for (kal_uintptr i = 0; i < q->ops_cap; ++i)
        if (q->ops[i].used && q->ops[i].fd == fd && q->ops[i].kind != op_kind::watch) e |= reads(q->ops[i].kind) ? okl::epoll_in : okl::epoll_out;
    return e;
}

// Brings the set's interest in `fd' to what its operations ask; `was' is what it was before.
void update(queue* q, int fd, unsigned was) {
    const unsigned now = interest(q, fd);
    if (now == was) return;
    okl::kepoll_event ev{ now, static_cast<okl_u64>(fd) };
    const int how = was == 0 ? okl::epoll_ctl_add : now == 0 ? okl::epoll_ctl_del : okl::epoll_ctl_mod;
    okl::sys(okl::nr_epoll_ctl, q->ep, how, fd, reinterpret_cast<okl_long>(&ev));
}

// Whether another operation has the directory of this number: two handles of one directory have one.
bool watched(queue* q, int number) {
    for (kal_uintptr i = 0; i < q->ops_cap; ++i)
        if (q->ops[i].used && q->ops[i].kind == op_kind::watch && (q->ops[i].watched == number || q->ops[i].above == number)) return true;
    return false;
}

void drop(queue* q, op& o) {
    if (o.kind == op_kind::watch) {
        o.used = false;
        const int had[] = { o.watched, o.above };
        for (const int number : had)
            if (number >= 0 && !watched(q, number)) okl::sys(okl::nr_inotify_rm_watch, q->watch, number);
        return;
    }
    const int fd = o.fd;
    const unsigned was = interest(q, fd);
    const bool own = o.own;
    o.used = false;
    update(q, fd, was);
    if (own) okl::sys(okl::nr_close, fd);
}

// THE OPERATION, PERFORMED NOW THAT ITS DESCRIPTOR WAS REPORTED (or, for a regular file, at
// submission). Completes it and releases its slot; the caller holds the lock.
void perform(queue* q, op& o) {
    kal_intptr result = 0;
    kal_uintptr word = 0, count = 0;
    switch (o.kind) {
        case op_kind::read: {
            okl_long r;
            do r = okl::sys(okl::nr_read, o.fd, reinterpret_cast<okl_long>(o.buf), static_cast<okl_long>(o.len));
            while (okl::interrupted(r));
            result = okl::failed(r) ? -okl::translate(r) : static_cast<kal_intptr>(r);
            break;
        }
        case op_kind::write: {
            // What the descriptor has room for now; the rest at its next report (clause 7.4: the
            // whole buffer, or the condition that prevented it).
            okl_long r = 0;
            while (o.moved < o.len) {
                const auto* from = static_cast<const char*>(o.buf) + o.moved;
                const kal_uintptr want = o.len - o.moved;
                do r = okl::sys(okl::nr_sendto, o.fd, reinterpret_cast<okl_long>(from), static_cast<okl_long>(want),
                                okl::msg_dontwait | okl::msg_nosignal, 0, 0);
                while (okl::interrupted(r));
                if (r == -okl::e_notsock) {
                    // A pipe or a file: one write a report guarantees room for, then the next report.
                    const kal_uintptr n = want < kPipeBuf ? want : kPipeBuf;
                    do r = okl::put(o.fd, from, n);
                    while (okl::interrupted(r));
                    if (okl::failed(r)) break;
                    o.moved += static_cast<kal_uintptr>(r);
                    if (o.moved < o.len && !o.file) return;   // the rest at the next report
                    continue;
                }
                if (okl::failed(r)) break;
                o.moved += static_cast<kal_uintptr>(r);
            }
            if (r == -okl::e_again) return;   // full again: waits on with its place kept
            result = okl::failed(r) ? -okl::translate(r) : static_cast<kal_intptr>(o.len);
            break;
        }
        case op_kind::recv: {
            const int e = kal_conn_recv(kal_conn{ o.word }, o.msg);
            result = e == kal_ok ? static_cast<kal_intptr>(o.msg->len) : -e;
            count = e == kal_ok ? o.msg->count : 0;
            break;
        }
        case op_kind::send: {
            kal_uintptr sent = 0;
            const int e = okl_conn_send(kal_conn{ o.word }, o.msg, &sent, false);
            if (e == kal_err_again) return;   // the peer reads first: the next report
            result = e == kal_ok ? static_cast<kal_intptr>(sent) : -e;
            break;
        }
        case op_kind::accept: {
            kal_conn c{};
            const int e = kal_conn_accept(kal_listener{ o.word }, &c);
            result = e == kal_ok ? 0 : -e;
            word = e == kal_ok ? c.h : 0;
            break;
        }
        case op_kind::exit: {
            int status = 0, terminated = 0;
            const int e = kal_process_wait(kal_process{ o.word }, &status, &terminated);
            result = e == kal_ok ? 0 : -e;
            word = static_cast<kal_uintptr>(status);
            count = static_cast<kal_uintptr>(terminated);
            break;
        }
        case op_kind::watch: return;   // completed by what the watch tells (look)
    }
    const kal_u64 tag = o.tag;
    drop(q, o);
    finish(q, tag, result, word, count);
}

bool removed(int directory) {
    okl::kstat st{};
    return !okl::failed(okl::fstat(directory, &st)) && st.nlink == 0;
}

// WHAT THE WATCH TELLS: a directory's number and what happened in it, which completes the operations upon that
// directory and is not told on. Where the kernel had no room for more it says so with no number, and every one
// completes: each caller looks. One about a directory nobody waits for any more is nothing.
void look(queue* q) {
    alignas(8) char buf[4096];
    for (;;) {
        okl_long n;
        do n = okl::sys(okl::nr_read, q->watch, reinterpret_cast<okl_long>(buf), sizeof buf); while (okl::interrupted(n));
        if (okl::failed(n) || n == 0) return;
        for (okl_long at = 0; at < n;) {
            struct told { int number; okl_u32 what, pair, len; };
            const auto& t = *reinterpret_cast<const told*>(buf + at);
            at += static_cast<okl_long>(sizeof(told) + t.len);
            for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
                op& o = q->ops[i];
                if (!o.used || o.kind != op_kind::watch) continue;
                // A name gone where the directory is: its own, or another's.
                const bool its_own = t.number == -1 || t.number == o.watched || (t.number == o.above && removed(o.fd));
                if (!its_own) continue;
                const kal_u64 tag = o.tag;
                drop(q, o);
                finish(q, tag, 0);
            }
        }
    }
}

// The queue's watch, made with the first directory. The caller holds the lock.
int start_watch(queue* q) {
    if (q->watch >= 0) return kal_ok;
    const okl_long fd = okl::sys(okl::nr_inotify_init1, okl::o_nonblock | okl::o_cloexec);
    // Every program of a person's has so many together.
    if (fd == -okl::e_mfile || fd == -okl::e_nospc) return kal_err_no_space;
    if (okl::failed(fd)) return okl::translate(fd);
    okl::kepoll_event ev{ okl::epoll_in, static_cast<okl_u64>(fd) };
    if (const okl_long r = okl::sys(okl::nr_epoll_ctl, q->ep, okl::epoll_ctl_add, fd, reinterpret_cast<okl_long>(&ev)); okl::failed(r)) {
        okl::sys(okl::nr_close, fd);
        return okl::translate(r);
    }
    q->watch = static_cast<int>(fd);
    return kal_ok;
}

// One more operation upon `fd'. kal_err_again where one already waits in the same direction.
int submit(kal_event qh, op o) {
    queue* q = of(qh);
    if (!q || o.fd < 0) {
        if (o.own && o.fd >= 0) okl::sys(okl::nr_close, o.fd);
        return kal_err_invalid;
    }
    spin_lock(q->lock);
    for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
        const op& p = q->ops[i];
        if (p.used && p.kind != op_kind::watch && ((p.fd == o.fd && reads(p.kind) == reads(o.kind)) || (o.kind == op_kind::exit && p.kind == op_kind::exit && p.word == o.word))) {
            spin_unlock(q->lock);
            if (o.own) okl::sys(okl::nr_close, o.fd);
            return kal_err_again;
        }
    }
    kal_uintptr slot = q->ops_cap;
    for (kal_uintptr i = 0; i < q->ops_cap; ++i)
        if (!q->ops[i].used) { slot = i; break; }
    if (slot == q->ops_cap && !grow(q->ops, q->ops_cap, q->ops_cap + 1)) {
        spin_unlock(q->lock);
        if (o.own) okl::sys(okl::nr_close, o.fd);
        return kal_err_no_memory;
    }
    const unsigned was = interest(q, o.fd);
    o.used = true;
    q->ops[slot] = o;
    if (o.kind == op_kind::send) {
        // Most peers have room, and a set reports a socket writable only once most of its room is.
        perform(q, q->ops[slot]);
        if (!q->ops[slot].used) {
            spin_unlock(q->lock);
            ring(q);
            return kal_ok;
        }
    }
    const unsigned now = interest(q, o.fd);
    okl::kepoll_event ev{ now, static_cast<okl_u64>(o.fd) };
    const okl_long r = okl::sys(okl::nr_epoll_ctl, q->ep, was == 0 ? okl::epoll_ctl_add : okl::epoll_ctl_mod,
                                o.fd, reinterpret_cast<okl_long>(&ev));
    if (r == -okl::e_perm) {
        // A regular file: epoll never reports it, and its transfer does not wait for anything
        // another program does. Performed now; its completion waits for the next wait.
        q->ops[slot].file = true;
        perform(q, q->ops[slot]);
        spin_unlock(q->lock);
        ring(q);
        return kal_ok;
    }
    if (okl::failed(r)) {
        q->ops[slot].used = false;
        spin_unlock(q->lock);
        if (o.own) okl::sys(okl::nr_close, o.fd);
        return okl::translate(r);
    }
    spin_unlock(q->lock);
    return kal_ok;
}

}  // namespace

namespace okl {

// Before a source is released: its operations, in every queue, complete with kal_err_closed.
// `fd' is the descriptor; for a program, `word' is its handle and `fd' is -1.
void event_forget(int fd, kal_uintptr process_word) {
    if (!__atomic_load_n(&g_queues, __ATOMIC_ACQUIRE)) return;   // no queue: every release pays one load
    spin_lock(g_lock);
    for (queue* q = g_queues; q; q = q->next) {
        spin_lock(q->lock);
        bool any = false;
        for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
            op& o = q->ops[i];
            if (!o.used) continue;
            const bool match = process_word ? (o.kind == op_kind::exit && o.word == process_word) : o.fd == fd;
            if (!match) continue;
            const kal_u64 tag = o.tag;
            drop(q, o);
            finish(q, tag, -kal_err_closed);
            any = true;
        }
        spin_unlock(q->lock);
        if (any) ring(q);
    }
    spin_unlock(g_lock);
}

kal_uintptr event_props() {
    static int exits = -1;   // whether this kernel gives a program's descriptor (5.3)
    if (__atomic_load_n(&exits, __ATOMIC_ACQUIRE) < 0) {
        const okl_long fd = okl::sys(okl::nr_pidfd_open, okl::sys(okl::nr_getpid), 0);
        if (!okl::failed(fd)) okl::sys(okl::nr_close, fd);
        __atomic_store_n(&exits, okl::failed(fd) ? 0 : 1, __ATOMIC_RELEASE);
    }
    return KAL_EVENT_PROP_PIPE | KAL_EVENT_PROP_CONN | KAL_EVENT_PROP_MESSAGE | KAL_EVENT_PROP_SEND | KAL_EVENT_PROP_FILE
         | KAL_EVENT_PROP_TERMINAL | KAL_EVENT_PROP_WATCH | KAL_EVENT_PROP_WATCH_WRITES
         | (__atomic_load_n(&exits, __ATOMIC_ACQUIRE) ? KAL_EVENT_PROP_EXIT : 0);
}

void event_close(kal_event qh) {
    queue* q = of(qh);
    if (!q) return;
    spin_lock(g_lock);
    for (queue** p = &g_queues; *p; p = &(*p)->next)
        if (*p == q) { *p = q->next; break; }
    spin_unlock(g_lock);
    for (kal_uintptr i = 0; i < q->ops_cap; ++i)
        if (q->ops[i].used && q->ops[i].own) okl::sys(okl::nr_close, q->ops[i].fd);
    okl::sys(okl::nr_close, q->ep);
    okl::sys(okl::nr_close, q->wake);
    if (q->watch >= 0) okl::sys(okl::nr_close, q->watch);
    if (q->ops) kal_free(q->ops, q->ops_cap * sizeof(op), alignof(op));
    if (q->ready) kal_free(q->ready, q->ready_cap * sizeof(done), alignof(done));
    q->magic = 0;
    kal_free(q, sizeof(queue), alignof(queue));
}

}  // namespace okl

extern "C" {

int kal_event_open(kal_event* out) {
    if (!out) return kal_err_invalid;
    const okl_long ep = okl::sys(okl::nr_epoll_create1, okl::epoll_cloexec);
    if (okl::failed(ep)) return okl::translate(ep);
    const okl_long wake = okl::sys(okl::nr_eventfd2, 0, okl::efd_cloexec);
    if (okl::failed(wake)) { okl::sys(okl::nr_close, ep); return okl::translate(wake); }
    void* mem = kal_alloc(sizeof(queue), alignof(queue));
    if (!mem) { okl::sys(okl::nr_close, ep); okl::sys(okl::nr_close, wake); return kal_err_no_memory; }
    auto* q = static_cast<queue*>(mem);
    *q = queue{};
    q->ep = static_cast<int>(ep);
    q->wake = static_cast<int>(wake);
    okl::kepoll_event ev{ okl::epoll_in, static_cast<okl_u64>(q->wake) };
    okl::sys(okl::nr_epoll_ctl, q->ep, okl::epoll_ctl_add, q->wake, reinterpret_cast<okl_long>(&ev));
    spin_lock(g_lock);
    q->next = g_queues;
    g_queues = q;
    spin_unlock(g_lock);
    out->h = reinterpret_cast<kal_uintptr>(q);
    return kal_ok;
}

int kal_event_read(kal_event q, kal_stream s, void* buf, kal_uintptr len, kal_u64 tag) {
    if (!buf && len) return kal_err_invalid;
    op o;
    o.kind = op_kind::read; o.tag = tag; o.fd = static_cast<int>(s.h); o.word = s.h; o.buf = buf; o.len = len;
    return submit(q, o);
}

int kal_event_write(kal_event q, kal_stream s, const void* buf, kal_uintptr len, kal_u64 tag) {
    if (!buf && len) return kal_err_invalid;
    op o;
    o.kind = op_kind::write; o.tag = tag; o.fd = static_cast<int>(s.h); o.word = s.h;
    o.buf = const_cast<void*>(buf); o.len = len;
    return submit(q, o);
}

int kal_event_recv(kal_event q, kal_conn c, kal_message* m, kal_u64 tag) {
    if (!m || m->size < sizeof(kal_message)) return kal_err_invalid;
    op o;
    o.kind = op_kind::recv; o.tag = tag; o.fd = okl::unpack(c.h); o.word = c.h; o.msg = m;
    return submit(q, o);
}

int kal_event_send(kal_event q, kal_conn c, const kal_message* m, kal_u64 tag) {
    if (!m || m->size < sizeof(kal_message)) return kal_err_invalid;
    op o;
    o.kind = op_kind::send; o.tag = tag; o.fd = okl::unpack(c.h); o.word = c.h; o.msg = const_cast<kal_message*>(m);
    return submit(q, o);
}

int kal_event_accept(kal_event q, kal_listener l, kal_u64 tag) {
    op o;
    o.kind = op_kind::accept; o.tag = tag; o.fd = okl::unpack(l.h); o.word = l.h;
    return submit(q, o);
}

int kal_event_exit(kal_event q, kal_process p, kal_u64 tag) {
    const int fd = okl::process_pidfd(p);
    if (fd < 0) return -fd;
    op o;
    o.kind = op_kind::exit; o.tag = tag; o.fd = fd; o.own = true; o.word = p.h;
    return submit(q, o);
}

// inotify(7) upon the directory by the name of its descriptor: whichever name it has, or none.
//
// A VOLUME WHOSE NAMES THE KERNEL ITSELF KEEPS tells of every change; of one kept by another computer, or by a
// program, it tells what this computer did, and a caller that waited for the rest would wait for ever.
int kal_event_watch(kal_event qh, kal_dir d, kal_u64 tag) {
    queue* q = of(qh);
    const okl::directory dir(d.h);
    if (!q || dir < 0) return kal_err_invalid;
    if (!okl::descriptor_names() || !(okl::volume_props_of(dir) & KAL_FS_PROP_REMOVE_OPEN)) return kal_err_not_supported;
    op o;
    o.kind = op_kind::watch; o.tag = tag; o.fd = dir; o.word = d.h;
    const okl::descriptor_name name(o.fd);
    spin_lock(q->lock);
    kal_uintptr slot = q->ops_cap;
    int e = kal_ok;
    for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
        if (!q->ops[i].used) { if (slot == q->ops_cap) slot = i; continue; }
        if (q->ops[i].kind == op_kind::watch && q->ops[i].word == o.word) e = kal_err_again;
    }
    if (e == kal_ok && slot == q->ops_cap && !grow(q->ops, q->ops_cap, q->ops_cap + 1)) e = kal_err_no_memory;
    if (e == kal_ok) e = start_watch(q);
    bool told = false;
    if (e == kal_ok) {
        // What happened before this submission belongs to the ones before it.
        const kal_uintptr had = q->ready_n;
        look(q);
        told = q->ready_n != had;
        // Made, removed, renamed; written; and the directory itself gone or moved.
        constexpr okl_long what = 0x100 | 0x200 | 0x40 | 0x80 | 0x2 | 0x8 | 0x400 | 0x800, only_directory = 0x01000000;
        const okl_long r = okl::sys(okl::nr_inotify_add_watch, q->watch, reinterpret_cast<okl_long>(name.buf), what | only_directory);
        if (okl::failed(r)) e = r == -okl::e_nospc ? kal_err_no_space : okl::translate(r);
        else {
            o.watched = static_cast<int>(r);
            // THAT THE DIRECTORY ITSELF IS REMOVED the kernel tells once nobody has it open, and its handle has. The
            // directory it is in tells that a name there is gone, beside whatever else is asked of that one; where this
            // user may not read it, the removal is not told.
            if (okl::unpack(d.h) >= 0) {
                char up[40];
                okl_uptr n = 0;
                while (name.buf[n]) { up[n] = name.buf[n]; ++n; }
                up[n] = '/'; up[n + 1] = up[n + 2] = '.'; up[n + 3] = '\0';
                constexpr okl_long gone = 0x200 /* DELETE */, beside_what_is_asked = 0x20000000 /* MASK_ADD */;
                const okl_long a = okl::sys(okl::nr_inotify_add_watch, q->watch, reinterpret_cast<okl_long>(up), gone | beside_what_is_asked | only_directory);
                if (!okl::failed(a) && a != r) o.above = static_cast<int>(a);
            }
            o.used = true;
            q->ops[slot] = o;
            // Removed while it was submitted.
            if (removed(o.fd)) { drop(q, q->ops[slot]); finish(q, tag, 0); told = true; }
        }
    }
    spin_unlock(q->lock);
    if (told) ring(q);
    return e;
}

int kal_event_post(kal_event qh, kal_u64 tag) {
    queue* q = of(qh);
    if (!q) return kal_err_invalid;
    spin_lock(q->lock);
    const bool ok = finish(q, tag, 0);
    spin_unlock(q->lock);
    if (!ok) return kal_err_no_memory;
    ring(q);
    return kal_ok;
}

int kal_event_cancel(kal_event qh, kal_u64 tag) {
    queue* q = of(qh);
    if (!q) return kal_err_invalid;
    spin_lock(q->lock);
    for (kal_uintptr i = 0; i < q->ops_cap; ++i) {
        op& o = q->ops[i];
        if (!o.used || o.tag != tag) continue;
        drop(q, o);
        finish(q, tag, -kal_err_closed);
        spin_unlock(q->lock);
        ring(q);
        return kal_ok;
    }
    spin_unlock(q->lock);
    return kal_err_not_found;
}

kal_intptr kal_event_wait(kal_event qh, kal_completion* out, kal_uintptr count, kal_u64 timeout_ns) {
    queue* q = of(qh);
    if (!q || (count && !out)) return -kal_err_invalid;
    for (kal_uintptr i = 0; i < count; ++i)
        if (out[i].size < sizeof(kal_completion)) return -kal_err_invalid;
    if (__atomic_exchange_n(&q->waiting, 1, __ATOMIC_ACQUIRE)) return -kal_err_again;
    // The bound in milliseconds, rounded up: epoll_pwait's unit. KAL_EVENT_FOREVER is -1.
    okl::ktimespec start{};
    okl::sys(okl::nr_clock_gettime, 1 /* CLOCK_MONOTONIC */, reinterpret_cast<okl_long>(&start));
    const okl_u64 began = static_cast<okl_u64>(start.sec) * 1000000000ull + static_cast<okl_u64>(start.nsec);
    kal_intptr handed = 0;
    for (;;) {
        spin_lock(q->lock);
        if (q->ready_n) {
            const kal_uintptr n = q->ready_n < count ? q->ready_n : count;
            for (kal_uintptr i = 0; i < n; ++i) {
                out[i].tag = q->ready[i].tag;
                out[i].result = q->ready[i].result;
                out[i].word = q->ready[i].word;
                out[i].count = q->ready[i].count;
            }
            for (kal_uintptr i = n; i < q->ready_n; ++i) q->ready[i - n] = q->ready[i];
            q->ready_n -= n;
            handed = static_cast<kal_intptr>(n);
        }
        spin_unlock(q->lock);
        if (handed || count == 0) break;
        int ms = -1;
        if (timeout_ns != KAL_EVENT_FOREVER) {
            okl::ktimespec now{};
            okl::sys(okl::nr_clock_gettime, 1, reinterpret_cast<okl_long>(&now));
            const okl_u64 at = static_cast<okl_u64>(now.sec) * 1000000000ull + static_cast<okl_u64>(now.nsec);
            const okl_u64 spent = at - began;
            if (spent >= timeout_ns && timeout_ns != 0) break;
            const okl_u64 left = timeout_ns == 0 ? 0 : timeout_ns - spent;
            const okl_u64 left_ms = (left + 999999ull) / 1000000ull;
            ms = left_ms > 0x7fffffffull ? 0x7fffffff : static_cast<int>(left_ms);
        }
        okl::kepoll_event evs[16];
        okl_long r;
        do r = okl::sys(okl::nr_epoll_pwait, q->ep, reinterpret_cast<okl_long>(evs), 16, ms, 0, 8);
        while (okl::interrupted(r));
        if (okl::failed(r)) { __atomic_store_n(&q->waiting, 0, __ATOMIC_RELEASE); return -okl::translate(r); }
        for (okl_long i = 0; i < r; ++i) {
            const int fd = static_cast<int>(evs[i].data);
            const unsigned got = evs[i].events;
            if (fd == q->wake) {
                okl_u64 v;
                okl::sys(okl::nr_read, q->wake, reinterpret_cast<okl_long>(&v), sizeof v);
                continue;
            }
            if (fd == q->watch) {
                spin_lock(q->lock);
                look(q);
                spin_unlock(q->lock);
                continue;
            }
            const bool in = got & (okl::epoll_in | okl::epoll_hup | okl::epoll_err);
            const bool out_ = got & (okl::epoll_out | okl::epoll_hup | okl::epoll_err);
            spin_lock(q->lock);
            for (kal_uintptr j = 0; j < q->ops_cap; ++j) {
                op& o = q->ops[j];
                if (!o.used || o.fd != fd || o.kind == op_kind::watch) continue;
                if (reads(o.kind) ? in : out_) perform(q, o);
            }
            spin_unlock(q->lock);
        }
        if (r == 0 && timeout_ns == 0) break;
    }
    __atomic_store_n(&q->waiting, 0, __ATOMIC_RELEASE);
    return handed;
}

}  // extern "C"
