// A build of this implementation for an architecture runs, those the building machine does not run
// natively above all: built standalone by tools/arch-check.sh, run on the machine that built it (i386: clause 5.5
// of the specification, a thirty-two bit word with sixty-four bit positions and times) or under
// qemu's user-mode translator (riscv64). What differs between architectures is each a check: the
// gate and its numbers (a file past four gibibytes, a directory opened and listed, a rename), the
// kernel's records (a node's kind and size), the thread pointer (a task with its own thread-local
// storage), the clock, a handler's record and the frame chain (a sample of the program's own stack),
// the record of a signal's action as the kernel and the translator each write it, a started
// program and its peak, the end of the context that keeps a bound one (src/bound.cpp), and published instructions run.
// The program supplies the C library facilities the compiler calls.
#include <openkal/version.h>
#include <openkal/stream.h>
#include <openkal/fs.h>
#include <openkal/task.h>
#include <openkal/time.h>
#include <openkal/abort.h>
#include <openkal/process.h>
#include <openkal/exec.h>
#include <openkal/prof.h>
#include "../../src/sys.h"

#if defined(__i386__)
#define OKL_ARCH "i386"
constexpr kal_uintptr word = 4;
// mov $42, %eax; ret
constexpr unsigned char answer_code[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
#elif defined(__riscv) && __riscv_xlen == 64
#define OKL_ARCH "riscv64"
constexpr kal_uintptr word = 8;
// li a0, 42; ret
constexpr unsigned char answer_code[] = { 0x13, 0x05, 0xa0, 0x02, 0x67, 0x80, 0x00, 0x00 };
#elif defined(__x86_64__)
#define OKL_ARCH "x86_64"
constexpr kal_uintptr word = 8;
constexpr unsigned char answer_code[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
#elif defined(__aarch64__)
#define OKL_ARCH "aarch64"
constexpr kal_uintptr word = 8;
// mov w0, #42; ret
constexpr unsigned char answer_code[] = { 0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6 };
#else
#error "tests/arch/runs.cpp is built for i386, riscv64, x86_64 and aarch64 (tools/arch-check.sh)"
#endif

static int failures = 0;
static void say(const char* s) { kal_uintptr n = 0; while (s[n]) ++n; kal_stream_write(kal_stdout(), s, n); }
static void check(bool ok, const char* what) { say(ok ? "  ok   " : "  FAIL "); say(what); say("\n"); if (!ok) ++failures; }

thread_local int tlv = 7;
static volatile int shared = 0;
static void task_body(void*) { tlv = 99; shared = tlv + 1; }

// A program that works for a while, bound to this one's life, started by a task that has nothing else to do.
struct bound_start {
    const kal_spawn* how;
    kal_process      child;
    int              result;
};
static void start_bound(void* p) {
    auto& s = *static_cast<bound_start*>(p);
    const char* argv[] = { "sh", "-c", "i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; exit 5" };
    const kal_uintptr argv_lens[] = { 2, 2, static_cast<kal_uintptr>(okl::length(argv[2])) };
    kal_spawn how = *s.how;
    how.flags |= KAL_SPAWN_BOUND_LIFETIME;
    s.result = kal_process_spawn(&how, "bin/sh", 6, argv, argv_lens, 3, nullptr, nullptr, 0, nullptr, &s.child);
}
template<kal_uintptr N>
static kal_uintptr entries_of(kal_dir base, const char (&name)[N]) {
    kal_dir d{};
    kal_uintptr it = 0, len = 0, found = 0;
    char entry[64];
    int kind = 0;
    if (kal_fs_open_dir(base, name, N - 1, &d) != kal_ok) return 0;
    if (kal_fs_list_begin(d, &it) == kal_ok)
        while (kal_fs_list_next(d, &it, entry, sizeof entry, &len, &kind) == kal_ok && len != 0) ++found;
    kal_close(kal_handle{KAL_KIND_DIR, d.h});
    return found;
}

// Work the sampler finds on the stack, two frames deep.
[[gnu::noinline]] static kal_u64 sampled_inner(kal_duration until) {
    volatile kal_u64 sink = 0;
    while (kal_time_monotonic() < until) sink = sink + 1;
    return sink;
}
[[gnu::noinline]] static kal_u64 sampled(kal_duration ns) { return sampled_inner(kal_time_monotonic() + ns) + 1; }

// Where this program's own instructions lie, by its linker.
extern "C" const char __executable_start[], etext[];
static bool own(kal_uintptr pc) { return pc >= reinterpret_cast<kal_uintptr>(__executable_start) && pc < reinterpret_cast<kal_uintptr>(etext); }

extern "C" int main(int, char**, char**) {
    say("openkal-linux on " OKL_ARCH "\n");
    check(sizeof(void*) == word, "a pointer is the architecture's word");
    kal_dir work{};
    char name[256]; kal_uintptr name_len = 0;
    const kal_uintptr n = kal_fs_preopen_count();
    bool found = false;
    for (kal_uintptr i = 0; i < n && !found; ++i)
        if (kal_fs_preopen(i, &work, name, sizeof name, &name_len) == kal_ok) {
            found = true;  // the first is the working directory
        }
    check(found, "a directory was supplied");
    kal_file f{};
    const char fname[] = "okl-arch-big";
    int rc = kal_fs_open(work, fname, sizeof fname - 1, KAL_OPEN_READ | KAL_OPEN_WRITE | KAL_OPEN_CREATE | KAL_OPEN_TRUNCATE, &f);
    check(rc == kal_ok, "a file is created");
    const kal_u64 far = (kal_u64{5} << 30);
    check(kal_fs_write_at(f, "0123456789", 10, far) == 10, "ten bytes are written at 5 GiB");
    char back[10] = {};
    check(kal_fs_read_at(f, back, 10, far) == 10 && back[0] == '0' && back[9] == '9', "they are read back at 5 GiB");
    kal_node_info info{}; info.self_size = sizeof info;
    rc = kal_fs_file_info(f, KAL_INFO_SIZE, &info);
    check(rc == kal_ok && info.size == far + 10, "the file's size is past 4 GiB");
    kal_u64 at = 0;
    rc = kal_fs_seek(f, 0, KAL_SEEK_END, &at);
    check(rc == kal_ok && at == far + 10, "a seek to the end answers a position past 4 GiB");
    kal_close(kal_handle{KAL_KIND_FILE, f.h});
    info = kal_node_info{}; info.self_size = sizeof info;
    rc = kal_fs_info(work, fname, sizeof fname - 1, 0, KAL_INFO_KIND | KAL_INFO_SIZE, &info);
    check(rc == kal_ok && info.kind == kal_node_file && info.size == far + 10,
          "the kernel's record of the node: a file, of its size");
    const char dname[] = "okl-arch-dir", moved[] = "okl-arch-big2";
    check(kal_fs_mkdir(work, dname, sizeof dname - 1) == kal_ok, "a directory is made");
    kal_dir sub{};
    check(kal_fs_open_dir(work, dname, sizeof dname - 1, &sub) == kal_ok, "it is opened as a directory");
    check(kal_fs_rename(work, fname, sizeof fname - 1, sub, moved, sizeof moved - 1) == kal_ok,
          "the file is renamed into it");
    kal_uintptr iter = 0; char entry[64]; kal_uintptr entry_len = 0; int kind = 0; int listed = 0;
    if (kal_fs_list_begin(sub, &iter) == kal_ok)
        while (kal_fs_list_next(sub, &iter, entry, sizeof entry, &entry_len, &kind) == kal_ok)
            if (entry_len == sizeof moved - 1 && kind == kal_node_file) ++listed;
    check(listed == 1, "the directory lists it");
    check(kal_fs_remove(sub, moved, sizeof moved - 1) == kal_ok, "the file is removed");
    kal_close(kal_handle{KAL_KIND_DIR, sub.h});
    check(kal_fs_remove(work, dname, sizeof dname - 1) == kal_ok, "the directory is removed");
    kal_task t{};
    check(kal_task_start(task_body, nullptr, &t) == kal_ok, "a task starts");
    check(kal_task_join(t) == kal_ok, "it is joined");
    check(shared == 100, "the task saw its own thread-local value");
    check(tlv == 7, "this context's thread-local value is its own");
    const kal_duration before = kal_time_monotonic();
    kal_time_sleep(20u * 1000u * 1000u);
    check(kal_time_monotonic() - before >= 20u * 1000u * 1000u, "a sleep of 20 ms lasts at least that");
    // The processor time is read through the sixty-four bit clock as well: worked for about
    // 50 ms, it is more than 10 ms and less than the time since the program started.
    const kal_duration spin = kal_time_monotonic();
    volatile kal_u64 sink = 0;
    while (kal_time_monotonic() - spin < 50u * 1000u * 1000u) sink = sink + 1;
    kal_process me{};
    kal_program_info pi{}; pi.self_size = sizeof pi;
    check(kal_process_self(&me) == kal_ok && kal_process_info(me, KAL_PINFO_CPU, &pi) == kal_ok
              && (pi.present & KAL_PINFO_CPU) && pi.cpu_ns > 10u * 1000u * 1000u
              && pi.cpu_ns < kal_time_monotonic() - before + 1000u * 1000u * 1000u,
          "the processor time counts the work done");
    kal_close(kal_handle{KAL_KIND_PROCESS, me.h});
    // A handler's record and the frame chain: a sample of this program's stack names the work and
    // the frames above it.
    if (kal_props(KAL_IFACE_PROF) & KAL_PROF_PROP_SAMPLES) {
        check(kal_prof_sample_begin(1000) == kal_ok, "sampling begins");
        sampled(200u * 1000u * 1000u);
        static kal_prof_sample samples[64];
        const kal_intptr got = kal_prof_sample_take(samples, 64);
        kal_prof_sample_end();
        bool deep = false, known = true;
        for (kal_intptr i = 0; i < got; ++i) {
            deep = deep || (samples[i].depth >= 3 && samples[i].pc[0] != 0);
            for (kal_uintptr k = 1; k < samples[i].depth; ++k) known = known && own(samples[i].pc[k]);
        }
        check(got > 0 && deep, "a sample holds the work and the frames above it");
        check(known, "each frame above it is a place in this program, also where return addresses are signed");
    }
    // The record of a signal's action is as long as what is written into it: the kernel writes its
    // own record, and qemu's user-mode translator writes the riscv64 record with a restorer slot.
    struct { okl::k_sigaction act; volatile okl_u64 guard; } probe{};
    probe.guard = 0x5a5a5a5a5a5a5a5aull;
    const bool queried = !okl::failed(okl::sys(okl::nr_rt_sigaction, 1 /* SIGHUP */, 0,
                                               reinterpret_cast<okl_long>(&probe.act), sizeof probe.act.mask));
    check(queried && probe.guard == 0x5a5a5a5a5a5a5a5aull, "an action's record holds what is written into it");
    // A started program: the started image queries and resets every signal's action through the
    // kernel's record before it is replaced, and ends with the status it was given. The program
    // is the host's shell, which the translator hands to the host kernel.
    kal_dir root{};
    for (kal_uintptr i = 0; i < n; ++i)
        if (kal_fs_preopen(i, &root, name, sizeof name, &name_len) == kal_ok && name_len == 1 && name[0] == '/')
            break;
    const char* argv[] = { "sh", "-c", "exit 3" };
    const kal_uintptr argv_lens[] = { 2, 2, 6 };
    kal_spawn how{}; how.base = root; how.work = work;
    kal_process child{};
    int status = -1, terminated = 1;
    check(kal_process_spawn(&how, "bin/sh", 6, argv, argv_lens, 3, nullptr, nullptr, 0, nullptr, &child) == kal_ok
              && kal_process_wait(child, &status, &terminated) == kal_ok && status == 3 && terminated == 0,
          "a started program ends with its own status");
    kal_program_info ended{}; ended.self_size = sizeof ended;
    check(kal_process_info(child, KAL_PINFO_MEMORY, &ended) == kal_ok
              && ((ended.present & KAL_PINFO_MEMORY) == 0 || ended.memory_peak_bytes > 0),
          "an ended program's peak is stated only from a record the kernel wrote");
    kal_close(kal_handle{KAL_KIND_PROCESS, child.h});
    // One bound to this program's life, started by a task that ends at once: it goes on, and the context that keeps it
    // gives its stack back and ends when it has ended, as written for each architecture.
    const kal_uintptr contexts = entries_of(root, "proc/self/task");
    bound_start bound{ &how, {}, kal_err_io };
    kal_task starter{};
    check(kal_task_start(start_bound, &bound, &starter) == kal_ok && kal_task_join(starter) == kal_ok && bound.result == kal_ok
              && kal_process_wait(bound.child, &status, &terminated) == kal_ok && status == 5 && terminated == 0,
          "a program bound to this one's life outlives the task that started it");
    kal_close(kal_handle{KAL_KIND_PROCESS, bound.child.h});
    bool ended_too = false;
    for (int i = 0; i < 400 && !ended_too; ++i) {
        ended_too = entries_of(root, "proc/self/task") <= contexts;
        if (!ended_too) kal_time_sleep(5u * 1000u * 1000u);
    }
    check(ended_too, "and the context that kept it ends with it");
    // Published instructions run.
    void* code = kal_exec_alloc(sizeof answer_code);
    bool ran = false;
    if (code != nullptr) {
        auto* to = static_cast<unsigned char*>(code);
        for (kal_uintptr i = 0; i < sizeof answer_code; ++i) to[i] = answer_code[i];
        if (kal_exec_publish(code, sizeof answer_code) == kal_ok)
            ran = reinterpret_cast<int (*)()>(code)() == 42;
        kal_exec_free(code, sizeof answer_code);
    }
    check(ran, "published instructions run");

    // A CALL THE SYSTEM REFUSES BY A SIGNAL is answered as one it does not have (src/refused.cpp), where a filter
    // can be asked for: qemu's translator has none. The last thing here, since a filter stays.
    struct { okl_u32 a[2]; } const filter[] = {
        { { 0x20u, 0 } },                                                             // the number of the call
        { { 0x15u | 1u << 24, static_cast<okl_u32>(okl::nr_mseal) } },                // another: over the next
        { { 0x06u, 0x00030000u } },                                                   // SIGSYS
        { { 0x06u, 0x7fff0000u } },                                                   // it is let through
    };
    struct { unsigned short count; const void* first; } const program{ 4, filter };
    okl::sys(okl::nr_prctl, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0);
    if (okl::failed(okl::sys(okl::nr_seccomp, 1 /* SET_MODE_FILTER */, 0, reinterpret_cast<okl_long>(&program))))
        say("  skip a refused call: no filter is to be had here\n");
    else
        check(okl::sys(okl::nr_mseal, 0, 0, 0) == -okl::e_nosys, "a call that is refused by a signal is one it does not have");
    say(failures ? "FAILED\n" : "all held\n");
    return failures;
}
