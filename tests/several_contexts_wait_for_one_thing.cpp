// Several contexts that wait for one thing (openkal 0.27.9, clause 6.6).
//
// The suite reads one pipe of pipe(2). Here are the other kinds of descriptor, each of which is read and
// written without waiting by another means (src/without_waiting.cpp); the queue, which performs what was
// submitted within a wait that has a bound of its own; a kernel that has no preadv2 and pwritev2; and
// bounds that hold though signals come.
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <openkal/conn.h>
#include <openkal/datagram.h>
#include <openkal/event.h>
#include <openkal/stream.h>
#include <openkal/task.h>
#include <openkal/timeout.h>
#include <openkal/version.h>
import mcpplibs.mtest;

using namespace mcpplibs::mtest;
using namespace std::chrono_literals;

namespace {

constexpr kal_u64 ms = 1000000;
constexpr kal_u64 kBound = 300 * ms;

// Two descriptors, what is written to one is read from the other.
struct ends { int read = -1, write = -1; };

ends a_pipe() { int p[2]; return ::pipe(p) == 0 ? ends{ p[0], p[1] } : ends{}; }

ends a_named_pipe() {
    char at[] = "/tmp/openkal-wait-XXXXXX";
    if (::mkdtemp(at) == nullptr) return {};
    const std::string name = std::string(at) + "/f";
    if (::mkfifo(name.c_str(), 0600) != 0) return {};
    ends e;
    e.read = ::open(name.c_str(), O_RDONLY | O_NONBLOCK);
    e.write = ::open(name.c_str(), O_WRONLY);
    ::fcntl(e.read, F_SETFL, 0);
    ::unlink(name.c_str());
    ::rmdir(at);
    return e;
}

ends a_socket() { int p[2]; return ::socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0 ? ends{ p[0], p[1] } : ends{}; }

// A terminal that gives each byte as it comes: `master' and the side a program has.
struct a_terminal {
    int master = -1, side = -1;
    a_terminal() {
        master = ::posix_openpt(O_RDWR | O_NOCTTY);
        if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) return;
        side = ::open(::ptsname(master), O_RDWR | O_NOCTTY);
        termios t{};
        ::tcgetattr(side, &t);
        ::cfmakeraw(&t);
        ::tcsetattr(side, TCSANOW, &t);
    }
};

bool done_within(std::atomic<int>& done, int of, std::chrono::milliseconds most) {
    const auto until = std::chrono::steady_clock::now() + most;
    while (done.load() < of) {
        if (std::chrono::steady_clock::now() >= until) return false;
        std::this_thread::sleep_for(1ms);
    }
    return true;
}

// Four contexts read one end within a bound, and one byte is written: one has it, three are told of their
// expiry, and all of them by their bound. What went otherwise; empty: nothing did.
std::string one_of_four_has_the_byte(ends e) {
    if (e.read < 0 || e.write < 0) return "no descriptors";
    std::atomic<int> done{ 0 };
    std::array<kal_intptr, 4> got{};
    std::vector<std::thread> readers;
    for (int i = 0; i < 4; ++i)
        readers.emplace_back([&, i] {
            char b = 0;
            got[i] = kal_timeout_read(kal_stream{ static_cast<kal_uintptr>(e.read) }, &b, 1, kBound);
            ++done;
        });
    std::this_thread::sleep_for(60ms);
    const bool wrote = ::write(e.write, "x", 1) == 1;
    const bool bounded = done_within(done, 4, 3000ms);
    while (done.load() < 4) { (void)!::write(e.write, "zzzz", 4); std::this_thread::sleep_for(10ms); }
    for (auto& r : readers) r.join();
    int had = 0, expired = 0;
    for (const auto n : got) had += n == 1, expired += n == -kal_err_again;
    if (!wrote) return "nothing was written";
    if (!bounded) return "a reader was asleep long after its bound";
    if (had != 1 || expired != 3) return std::to_string(had) + " had the byte, " + std::to_string(expired) + " expired";
    return {};
}

// Two contexts write more than there is room for, and nothing is read: both return by their bound.
std::string writers_return(int fd) {
    if (fd < 0) return "no descriptor";
    static const std::vector<char> much(4 << 20, 'w');
    std::atomic<int> done{ 0 };
    std::array<kal_intptr, 2> got{};
    std::vector<std::thread> writers;
    for (int i = 0; i < 2; ++i)
        writers.emplace_back([&, i] {
            got[i] = kal_timeout_write(kal_stream{ static_cast<kal_uintptr>(fd) }, much.data(), much.size(), kBound);
            ++done;
        });
    if (!done_within(done, 2, 3000ms)) {
        for (auto& w : writers) w.detach();
        return "a writer was asleep long after its bound";
    }
    for (auto& w : writers) w.join();
    for (const auto n : got)
        if (n != -kal_err_again && (n <= 0 || n >= static_cast<kal_intptr>(much.size())))
            return "a writer answered " + std::to_string(n);
    if (got[0] <= 0 && got[1] <= 0) return "nothing was written though there was room";
    return {};
}

// What is written arrives whole and in order, though the writer waits for the reader time and again.
std::string everything_arrives(ends e) {
    std::vector<char> sent(1 << 20);
    for (std::size_t i = 0; i < sent.size(); ++i) sent[i] = static_cast<char>(i * 31 + i / 251);
    std::vector<char> had;
    std::thread reader{ [&] {
        char b[3000];
        while (had.size() < sent.size()) {
            const kal_intptr n = kal_timeout_read(kal_stream{ static_cast<kal_uintptr>(e.read) }, b, sizeof b, 2000 * ms);
            if (n <= 0) break;
            had.insert(had.end(), b, b + n);
        }
    } };
    const kal_intptr n = kal_timeout_write(kal_stream{ static_cast<kal_uintptr>(e.write) }, sent.data(), sent.size(), 10000 * ms);
    reader.join();
    if (n != static_cast<kal_intptr>(sent.size())) return "the writer answered " + std::to_string(n);
    if (had != sent) return "what arrived is not what was sent: " + std::to_string(had.size()) + " bytes";
    return {};
}

std::string of_pipes() {
    std::string why;
    if (why = one_of_four_has_the_byte(a_pipe()); !why.empty()) return "a pipe: " + why;
    if (why = one_of_four_has_the_byte(a_named_pipe()); !why.empty()) return "a named pipe: " + why;
    if (why = writers_return(a_pipe().write); !why.empty()) return "writing a pipe: " + why;
    if (why = writers_return(a_named_pipe().write); !why.empty()) return "writing a named pipe: " + why;
    if (why = everything_arrives(a_pipe()); !why.empty()) return "a pipe: " + why;
    if (why = everything_arrives(a_named_pipe()); !why.empty()) return "a named pipe: " + why;
    return {};
}

// The kernel answers ENOSYS to preadv2 and pwritev2, as one before 4.6 does.
bool without_the_vectored_calls() {
    sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_preadv2, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pwritev2, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
    };
    sock_fprog program{ static_cast<unsigned short>(std::size(code)), code };
    return ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 && ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
}

// Signals sent to one context every 10 ms while it waits, with a handler that lets the wait be
// interrupted. What the wait took, in milliseconds.
long took_under_signals(const std::function<void()>& wait) {
    struct sigaction act{}, before{};
    act.sa_handler = [](int) {};
    ::sigaction(SIGUSR1, &act, &before);
    std::atomic<bool> over{ false };
    const pthread_t waiter = ::pthread_self();
    std::thread sender{ [&] {
        // Bounded, so that a wait that begins again at each signal ends once they stop.
        for (int i = 0; i < 300 && !over; ++i) { ::pthread_kill(waiter, SIGUSR1); std::this_thread::sleep_for(10ms); }
    } };
    const auto begun = std::chrono::steady_clock::now();
    wait();
    const auto took = std::chrono::steady_clock::now() - begun;
    over = true;
    sender.join();
    ::sigaction(SIGUSR1, &before, nullptr);
    return static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(took).count());
}

}  // namespace

UTest of_several_that_read_one_pipe_one_has_the_byte{"of_several_that_read_one_pipe_one_has_the_byte", [] {
    expect(eq(of_pipes(), std::string{}));
}};

UTest so_it_is_where_the_kernel_has_no_vectored_calls{"so_it_is_where_the_kernel_has_no_vectored_calls", [] {
    const pid_t child = ::fork();
    if (child == 0) {
        if (!without_the_vectored_calls()) ::_exit(2);
        const std::string why = of_pipes();
        if (!why.empty()) std::fprintf(stderr, "%s\n", why.c_str());
        ::_exit(why.empty() ? 0 : 1);
    }
    int status = -1;
    ::waitpid(child, &status, 0);
    expect(eq(WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0));
}};

UTest so_it_is_of_a_socket_and_of_an_eventfd{"so_it_is_of_a_socket_and_of_an_eventfd", [] {
    expect(eq(one_of_four_has_the_byte(a_socket()), std::string{}));
    expect(eq(writers_return(a_socket().write), std::string{}));
    expect(eq(everything_arrives(a_socket()), std::string{}));
    const int counter = ::eventfd(0, 0);
    std::atomic<int> done{ 0 };
    std::array<kal_intptr, 3> got{};
    std::vector<std::thread> readers;
    for (int i = 0; i < 3; ++i)
        readers.emplace_back([&, i] {
            std::uint64_t n = 0;
            got[i] = kal_timeout_read(kal_stream{ static_cast<kal_uintptr>(counter) }, &n, sizeof n, kBound);
            ++done;
        });
    std::this_thread::sleep_for(60ms);
    const std::uint64_t one = 1;
    expect(eq(::write(counter, &one, sizeof one), static_cast<ssize_t>(sizeof one)));
    const bool bounded = done_within(done, 3, 3000ms);
    expect(bounded);
    while (done.load() < 3) { (void)!::write(counter, &one, sizeof one); std::this_thread::sleep_for(10ms); }
    for (auto& r : readers) r.join();
    int had = 0;
    for (const auto n : got) had += n == sizeof one;
    expect(eq(had, 1));
}};

UTest so_it_is_of_a_terminal_and_of_its_master{"so_it_is_of_a_terminal_and_of_its_master", [] {
    const a_terminal t;
    if (t.side < 0) { skip("no terminal can be made here"); return; }
    expect(eq(one_of_four_has_the_byte({ t.side, t.master }), std::string{})) << "the side a program reads";
    expect(eq(one_of_four_has_the_byte({ t.master, t.side }), std::string{})) << "the master side";
    expect(eq(::fcntl(t.side, F_GETFL) & O_NONBLOCK, 0)) << "and nothing of the open file was changed";
    const a_terminal unread;
    expect(eq(writers_return(unread.side), std::string{})) << "writing a terminal that nobody reads";
}};

UTest of_several_that_accept_one_has_the_connection{"of_several_that_accept_one_has_the_connection", [] {
    kal_endpoint any{};
    any.addr[0] = 127, any.addr[3] = 1, any.addr_len = 4;
    const kal_place at{ .size = sizeof(kal_place), .endpoint = &any };
    kal_listener l{};
    expect(fatal(eq(kal_conn_listen(0, &at, &l), kal_ok)));
    kal_endpoint bound{};
    expect(eq(kal_conn_endpoint(kal_handle{ KAL_KIND_LISTENER, l.h }, KAL_CONN_LOCAL, &bound), kal_ok));
    const kal_place there{ .size = sizeof(kal_place), .endpoint = &bound };
    // One round seldom finds two that saw the connection before either took it; many do.
    bool bounded = true, once = true;
    for (int round = 0; round < 200 && bounded && once; ++round) {
        std::atomic<int> done{ 0 };
        std::array<int, 4> got{};
        std::array<kal_conn, 4> conns{};
        std::vector<std::thread> acceptors;
        for (int i = 0; i < 4; ++i)
            acceptors.emplace_back([&, i] { got[i] = kal_timeout_accept(l, 10 * ms, &conns[i]); ++done; });
        std::this_thread::sleep_for(1ms);
        kal_conn mine{};
        expect(eq(kal_conn_open(0, &there, &mine), kal_ok));
        bounded = done_within(done, 4, 2000ms);
        std::vector<kal_conn> more(4);
        for (int i = 0; !bounded && done.load() < 4 && i < 4; ++i) { kal_conn_open(0, &there, &more[i]); std::this_thread::sleep_for(20ms); }
        for (auto& a : acceptors) a.join();
        int had = 0, expired = 0;
        for (int i = 0; i < 4; ++i) {
            had += got[i] == kal_ok, expired += got[i] == kal_err_again;
            if (got[i] == kal_ok) kal_close(kal_handle{ KAL_KIND_CONN, conns[i].h });
        }
        // The bound may be over before the connection was made, on a busy machine: it is then had by nobody, and waits.
        if (had == 0 && expired == 4) {
            kal_conn late{};
            once = kal_timeout_accept(l, 1000 * ms, &late) == kal_ok;
            if (once) kal_close(kal_handle{ KAL_KIND_CONN, late.h });
        } else {
            once = had == 1 && expired == 3;
        }
        kal_close(kal_handle{ KAL_KIND_CONN, mine.h });
    }
    expect(bounded) << "an acceptor was asleep long after its bound";
    expect(once) << "one connection was not had once";
    // Without a bound it waits, as before.
    kal_conn second{}, other{};
    std::thread waits{ [&] { expect(eq(kal_conn_accept(l, &second), kal_ok)); } };
    std::this_thread::sleep_for(30ms);
    expect(eq(kal_conn_open(0, &there, &other), kal_ok));
    waits.join();
}};

UTest of_several_that_receive_a_datagram_one_has_it{"of_several_that_receive_a_datagram_one_has_it", [] {
    kal_endpoint any{};
    any.addr[0] = 127, any.addr[3] = 1, any.addr_len = 4;
    kal_datagram d{}, sender{};
    expect(fatal(eq(kal_datagram_open(&any, &d), kal_ok)));
    expect(eq(kal_datagram_open(nullptr, &sender), kal_ok));
    kal_endpoint bound{};
    expect(eq(kal_datagram_local(d, &bound), kal_ok));
    std::atomic<int> done{ 0 };
    std::array<kal_intptr, 4> got{};
    std::vector<std::thread> receivers;
    for (int i = 0; i < 4; ++i)
        receivers.emplace_back([&, i] {
            char b[8];
            got[i] = kal_timeout_recv_from(d, b, sizeof b, nullptr, kBound);
            ++done;
        });
    std::this_thread::sleep_for(60ms);
    expect(eq(kal_datagram_send_to(sender, "x", 1, &bound), kal_intptr{ 1 }));
    const bool bounded = done_within(done, 4, 3000ms);
    expect(bounded) << "a receiver was asleep long after its bound";
    while (done.load() < 4) { kal_datagram_send_to(sender, "z", 1, &bound); std::this_thread::sleep_for(10ms); }
    for (auto& r : receivers) r.join();
    int had = 0, expired = 0;
    for (const auto n : got) had += n == 1, expired += n == -kal_err_again;
    expect(eq(had, 1) && eq(expired, 3));
}};

// The queue is told of what another context has had by then: its wait keeps its own bound, and the
// operation stays submitted.
UTest a_queue_keeps_its_bound_though_another_had_what_was_reported{"a_queue_keeps_its_bound_though_another_had_what_was_reported", [] {
    kal_event q{};
    expect(fatal(eq(kal_event_open(&q), kal_ok)));
    const ends e = a_pipe();
    const kal_stream in{ static_cast<kal_uintptr>(e.read) };
    int queue_had = 0, reader_had = 0;
    bool bounded = true;
    for (int round = 0; round < 300 && bounded; ++round) {
        char mine = 0, other = 0;
        kal_completion c{};
        c.size = sizeof c;
        if (kal_event_read(q, in, &mine, 1, 7) != kal_ok) break;
        std::atomic<int> done{ 0 };
        kal_intptr n = 0, seen = 0;
        std::thread reader{ [&] { n = kal_timeout_read(in, &other, 1, 5 * ms); ++done; } };
        std::thread waiter{ [&] { seen = kal_event_wait(q, &c, 1, 5 * ms); ++done; } };
        std::this_thread::sleep_for(std::chrono::microseconds{ 200 });
        expect(eq(::write(e.write, "x", 1), ssize_t{ 1 }));
        bounded = done_within(done, 2, 2000ms);
        while (done.load() < 2) { (void)!::write(e.write, "zz", 2); std::this_thread::sleep_for(5ms); }
        reader.join();
        waiter.join();
        queue_had += seen == 1;
        reader_had += n == 1;
        if (seen != 1) {   // what is left is taken back
            kal_event_cancel(q, 7);
            expect(eq(kal_event_wait(q, &c, 1, 0), kal_intptr{ 1 }));
        }
    }
    expect(bounded) << "a wait was asleep long after its bound";
    expect(eq(queue_had + reader_had, 300)) << queue_had << " by the queue, " << reader_had << " by the reader";
    kal_close(kal_handle{ KAL_KIND_EVENT, q.h });
}};

// Messages of many sizes, received by several contexts of one connection: each is had whole, once.
UTest messages_are_whole_whoever_of_several_receives_them{"messages_are_whole_whoever_of_several_receives_them", [] {
    kal_conn a{}, b{};
    expect(fatal(eq(kal_conn_pair(KAL_CONN_MESSAGE, &a, &b), kal_ok)));
    std::atomic<int> had{ 0 }, wrong{ 0 };
    std::vector<std::thread> receivers;
    for (int i = 0; i < 4; ++i)
        receivers.emplace_back([&] {
            std::vector<unsigned char> room(4096);
            for (;;) {
                kal_message m{ .size = sizeof m, .bytes = room.data(), .len = room.size() };
                const int e = kal_conn_recv(b, &m);
                if (e == kal_err_closed) return;
                if (e != kal_ok) { ++wrong; return; }
                const std::size_t expected = 1 + room[0] * 15u;
                if (m.len != expected || room[m.len - 1] != room[0]) ++wrong;
                ++had;
            }
        });
    std::vector<unsigned char> bytes(4096);
    constexpr int kMessages = 20000;
    for (int i = 0; i < kMessages; ++i) {
        const auto which = static_cast<unsigned char>((i * 37) % 251);
        const std::size_t len = 1 + which * 15u;
        std::memset(bytes.data(), which, len);
        kal_message m{ .size = sizeof m, .bytes = bytes.data(), .len = len };
        kal_uintptr sent = 0;
        if (kal_conn_send(a, &m, &sent) != kal_ok) break;
    }
    kal_close(kal_handle{ KAL_KIND_CONN, a.h });
    for (auto& r : receivers) r.join();
    expect(eq(wrong.load(), 0));
    expect(eq(had.load(), kMessages));
    kal_close(kal_handle{ KAL_KIND_CONN, b.h });
}};

// One reads without a bound and one within a bound, at once: whoever has no bound does not take what the other saw
// and leave it asleep in a call without one.
UTest readers_with_and_without_a_bound_share_one_pipe{"readers_with_and_without_a_bound_share_one_pipe", [] {
    for (const ends e : { a_pipe(), a_named_pipe() }) {
        const kal_stream in{ static_cast<kal_uintptr>(e.read) };
        std::atomic<long> had{ 0 };
        std::atomic<bool> over{ false };
        std::atomic<long> calls{ 0 };
        std::thread waits{ [&] {
            char b = 0;
            while (kal_stream_read(in, &b, 1) == 1) ++had;
        } };
        std::thread bounded{ [&] {
            char b = 0;
            while (!over) {
                const kal_intptr n = kal_timeout_read(in, &b, 1, 2 * ms);
                if (n == 1) ++had;
                ++calls;
            }
        } };
        constexpr long kBytes = 5000;
        bool kept = true;
        for (long i = 0; i < kBytes && kept; ++i) {
            if (::write(e.write, "x", 1) != 1) break;
            const auto until = std::chrono::steady_clock::now() + 2000ms;
            const long before = calls.load();
            while (had.load() <= i && std::chrono::steady_clock::now() < until) std::this_thread::yield();
            // The one within a bound is still going round.
            if (i % 500 == 499) {
                while (calls.load() == before && std::chrono::steady_clock::now() < until) std::this_thread::sleep_for(1ms);
                kept = calls.load() != before;
            }
        }
        over = true;
        std::atomic<int> done{ 0 };
        std::thread join{ [&] { bounded.join(); ++done; } };
        const bool returned = done_within(done, 1, 2000ms);
        expect(returned) << "the reader within a bound was asleep long after it";
        while (done.load() < 1) { (void)!::write(e.write, "z", 1); std::this_thread::sleep_for(5ms); }
        join.join();
        ::close(e.write);
        waits.join();
        expect(kept) << "the reader within a bound stopped returning";
        expect(ge(had.load(), kBytes));
    }
}};

// A queue and contexts of their own receive messages of one connection, small ones and ones that come in parts.
UTest a_queue_and_others_receive_messages_of_one_connection{"a_queue_and_others_receive_messages_of_one_connection", [] {
    kal_conn a{}, b{};
    expect(fatal(eq(kal_conn_pair(KAL_CONN_MESSAGE, &a, &b), kal_ok)));
    std::atomic<int> had{ 0 }, wrong{ 0 };
    std::atomic<bool> over{ false };
    constexpr int kMessages = 3000;
    const auto size_of = [](unsigned char which) -> std::size_t { return which % 8 == 0 ? 60000u : 1u + which; };
    const auto look = [&](const std::vector<unsigned char>& room, std::size_t len) {
        if (len != size_of(room[0]) || room[len - 1] != room[0]) ++wrong;
        ++had;
    };
    std::thread queued{ [&] {
        kal_event q{};
        if (kal_event_open(&q) != kal_ok) return;
        std::vector<unsigned char> room(65536);
        kal_message m{};
        bool submitted = false;
        while (!over) {
            if (!submitted) {
                m = kal_message{ .size = sizeof m, .bytes = room.data(), .len = room.size() };
                if (kal_event_recv(q, b, &m, 1) != kal_ok) break;
                submitted = true;
            }
            kal_completion c{};
            c.size = sizeof c;
            const auto begun = std::chrono::steady_clock::now();
            const kal_intptr n = kal_event_wait(q, &c, 1, 5 * ms);
            if (std::chrono::steady_clock::now() - begun > 1000ms) ++wrong;
            if (n != 1) continue;
            submitted = false;
            if (c.result == -kal_err_closed) break;
            if (c.result < 0) { ++wrong; break; }
            look(room, static_cast<std::size_t>(c.result));
        }
        kal_close(kal_handle{ KAL_KIND_EVENT, q.h });
    } };
    std::thread other{ [&] {
        std::vector<unsigned char> room(65536);
        for (;;) {
            kal_message m{ .size = sizeof m, .bytes = room.data(), .len = room.size() };
            const int e = kal_conn_recv(b, &m);
            if (e != kal_ok) { if (e != kal_err_closed) ++wrong; return; }
            look(room, m.len);
        }
    } };
    std::vector<unsigned char> bytes(65536);
    for (int i = 0; i < kMessages; ++i) {
        const auto which = static_cast<unsigned char>((i * 37) % 251);
        const std::size_t len = size_of(which);
        std::memset(bytes.data(), which, len);
        kal_message m{ .size = sizeof m, .bytes = bytes.data(), .len = len };
        kal_uintptr sent = 0;
        if (kal_conn_send(a, &m, &sent) != kal_ok) break;
        // Now and then none is under way, so that the queue may be the one that is left waiting.
        if (i % 7 == 0) {
            const auto until = std::chrono::steady_clock::now() + 2000ms;
            while (had.load() <= i && std::chrono::steady_clock::now() < until) std::this_thread::yield();
            if (had.load() <= i) { ++wrong; break; }
        }
    }
    kal_close(kal_handle{ KAL_KIND_CONN, a.h });
    other.join();
    over = true;
    queued.join();
    expect(eq(wrong.load(), 0));
    expect(eq(had.load(), kMessages));
    kal_close(kal_handle{ KAL_KIND_CONN, b.h });
}};

UTest a_bound_holds_though_signals_come{"a_bound_holds_though_signals_come", [] {
    static const kal_u32 word = 0;
    expect(lt(took_under_signals([] { expect(eq(kal_task_wait(&word, 0, kBound), kal_err_again)); }), 1500L)) << "kal_task_wait";
    kal_event q{};
    expect(fatal(eq(kal_event_open(&q), kal_ok)));
    expect(lt(took_under_signals([&] {
        kal_completion c{};
        c.size = sizeof c;
        expect(eq(kal_event_wait(q, &c, 1, kBound), kal_intptr{ 0 }));
    }), 1500L)) << "kal_event_wait";
    kal_close(kal_handle{ KAL_KIND_EVENT, q.h });
    const ends e = a_pipe();
    const long took = took_under_signals([&] {
        char b = 0;
        expect(eq(kal_timeout_read(kal_stream{ static_cast<kal_uintptr>(e.read) }, &b, 1, kBound), kal_intptr{ -kal_err_again }));
    });
    expect(took >= 300 && took < 1500) << "kal_timeout_read, which is not over before its bound: " << took << " ms";
}};
