// A program is started, and laid out in this image as the kernel would have laid it out (program.h).
#if defined(OKL_LINUX_PROGRAMS)
#include "numbers.h"
#include "program.h"
#include "../refused.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

struct header {
    unsigned char mark[16];
    unsigned short type, machine;
    unsigned version;
    okl_u64 entry, parts, sections;
    unsigned flags;
    unsigned short size, part_size, part_count, section_size, section_count, names;
};
struct part { unsigned type, flags; okl_u64 offset, at, physical, in_file, in_memory, align; };
constexpr unsigned kLoaded = 1, kInterpreter = 3;
constexpr unsigned short kFixed = 2, kAnywhere = 3;
#if defined(__x86_64__)
constexpr unsigned short kMachine = 62;
#else
constexpr unsigned short kMachine = 183;
#endif
constexpr int kParts = 64;

bool is_ours(const header& h, okl_long read) {
    return read >= static_cast<okl_long>(sizeof h) && h.mark[0] == 0x7f && h.mark[1] == 'E' && h.mark[2] == 'L' && h.mark[3] == 'F' && h.mark[4] == 2
        && h.machine == kMachine && (h.type == kFixed || h.type == kAnywhere) && h.part_size == sizeof(part) && h.part_count != 0 && h.part_count <= kParts;
}
constexpr okl_long kNoWait = 04000;    // O_NONBLOCK: a pipe with a name is no program, and is not waited for
// Asked with `not a link' at once; what is one is gone through then.
okl_long opened(const char* name, place& p) {
    if (const okl_long r = find(at_fdcwd, name, last::kept, p); failed(r)) return r;
    if (const okl_long f = openat(at_fdcwd, as(p.at), o_rdonly | o_nofollow | o_cloexec | kNoWait); f != -e_loop) return f;
    if (const okl_long r = find(at_fdcwd, name, last::followed, p); failed(r)) return r;
    return openat(at_fdcwd, as(p.at), o_rdonly | o_cloexec | kNoWait);
}

// The beginning of a program's file, in which its parts are told as a rule: what is asked for with one call.
struct beginning {
    alignas(8) char at[1024];
    okl_uptr        n = 0;
    part            all[kParts];
    const header& head() const { return *reinterpret_cast<const header*>(at); }
    // Its parts; nullptr: it is no program of this machine.
    const part* parts(okl_long f) {
        const header& h = head();
        if (!is_ours(h, static_cast<okl_long>(n))) return nullptr;
        const okl_uptr bytes = h.part_count * sizeof(part);
        if (h.parts % alignof(part) == 0 && h.parts + bytes <= n) return reinterpret_cast<const part*>(at + h.parts);
        return sys(nr_pread64, f, as(all), static_cast<okl_long>(bytes), static_cast<okl_long>(h.parts)) == static_cast<okl_long>(bytes) ? all : nullptr;
    }
    okl_long read(okl_long f) {
        const okl_long k = sys(nr_pread64, f, as(at), sizeof at - 1, 0);
        if (failed(k)) return k;
        n = static_cast<okl_uptr>(k);
        at[n] = 0;
        return k;
    }
};

[[noreturn]] void ends(const char* what, const char* name) {
    char b[kName + 128];
    text t(b, sizeof b);
    t << "openkal: " << name << ": " << what << "\n";
    sys(nr_write, 2, as(b), static_cast<okl_long>(t.n));
    sys(nr_exit_group, 127);
    for (;;) { }
}

okl_uptr g_page = 4096;
struct laid { okl_uptr moved, entry, parts; okl_long count; bool interpreted; };

void lay(okl_long f, const char* name, laid& out) {
    const okl_uptr page = g_page;
    beginning b;
    const part* const all = failed(b.read(f)) ? nullptr : b.parts(f);
    if (all == nullptr) ends("is no program of this machine", name);
    const header& h = b.head();
    okl_u64 low = ~okl_u64{0}, high = 0, align = page;
    out.interpreted = false;
    for (int i = 0; i < h.part_count; ++i) {
        const part& p = all[i];
        if (p.type == kInterpreter) out.interpreted = true;
        if (p.type != kLoaded) continue;
        if (p.at < low) low = p.at;
        if (p.at + p.in_memory > high) high = p.at + p.in_memory;
        if (p.align > align && (p.align & (p.align - 1)) == 0) align = p.align;
    }
    if (high == 0) ends("has nothing to be laid out", name);
    low &= ~static_cast<okl_u64>(page - 1);
    high = (high + page - 1) & ~static_cast<okl_u64>(page - 1);
    const okl_uptr bytes = high - low;
    out.moved = 0;
    if (h.type == kAnywhere) {
        // As much more as its alignment may take, and what is too much given back.
        const okl_uptr more = align > page ? align : 0;
        const okl_long r = mmap(0, static_cast<okl_long>(bytes + more), 0, map_private | map_anonymous | 0x4000, -1, 0);
        if (failed(r)) ends("there is no room for it", name);
        const okl_uptr at = (static_cast<okl_uptr>(r) + (more != 0 ? align - 1 : 0)) & ~(align - 1);
        if (at > static_cast<okl_uptr>(r)) sys(nr_munmap, r, static_cast<okl_long>(at - static_cast<okl_uptr>(r)));
        if (at + bytes < static_cast<okl_uptr>(r) + bytes + more) sys(nr_munmap, static_cast<okl_long>(at + bytes), static_cast<okl_long>(static_cast<okl_uptr>(r) + more - at));
        out.moved = at - low;
    } else {
        const okl_long r = mmap(static_cast<okl_long>(low), static_cast<okl_long>(bytes), 0, map_private | map_anonymous | 0x4000 | 0x100000 /* MAP_FIXED_NOREPLACE */, -1, 0);
        if (failed(r) || static_cast<okl_u64>(r) != low) ends("its place is taken", name);
    }
    out.parts = 0;
    for (int i = 0; i < h.part_count; ++i) {
        const part& p = all[i];
        if (p.type != kLoaded) continue;
        const okl_long prot = ((p.flags & 4) ? prot_read : 0) | ((p.flags & 2) ? prot_write : 0) | ((p.flags & 1) ? prot_exec : 0);
        const okl_uptr at = out.moved + p.at, before = at & (page - 1), end = at + p.in_file, all_end = at + p.in_memory;
        okl_uptr filled = at - before;
        if (p.in_file != 0) {
            if (failed(mmap(static_cast<okl_long>(at - before), static_cast<okl_long>(p.in_file + before), prot, map_private | map_fixed, f, static_cast<okl_i64>(p.offset - before)))) ends("cannot be mapped", name);
            filled = (end + page - 1) & ~(page - 1);
            if (p.in_memory > p.in_file && (prot & prot_write) != 0) for (okl_uptr b = end; b < filled; ++b) *reinterpret_cast<volatile char*>(b) = 0;
        }
        const okl_uptr last = (all_end + page - 1) & ~(page - 1);
        if (last > filled && failed(mmap(static_cast<okl_long>(filled), static_cast<okl_long>(last - filled), prot, map_private | map_anonymous | map_fixed, -1, 0))) ends("there is no room for it", name);
        if (h.parts >= p.offset && h.parts < p.offset + p.in_file) out.parts = at + (h.parts - p.offset);
    }
    out.entry = out.moved + h.entry;
    out.count = h.part_count;
    sys(nr_close, f);
}

}  // namespace

namespace {

// A program that can be started: it, and what lays it out, opened. This is all asked for now: afterwards there is nobody left to be told.
struct files {
    okl_long program = -1, reader = -1;
    ~files() { if (program >= 0) sys(nr_close, program); if (reader >= 0) sys(nr_close, reader); }
};
// 0; 1 where another one reads it, and its first bytes are in `b' then; or an error. `found': its name, in which nothing is a link.
okl_long looked_at(const char* name, beginning& b, files& f, char* found) {
    place p;
    p.found = found;
    f.program = opened(name, p);
    if (failed(f.program)) return f.program;
    kstat st{};
    if (const okl_long r = fstat(f.program, &st); failed(r)) return r;
    if ((st.mode & 0170000) != 0100000) return -e_acces;
    if ((st.mode & 0111) != 0111 && failed(sys(nr_faccessat, at_fdcwd, as(p.at), 1 /* X_OK */))) return -e_acces;
    if (const okl_long k = b.read(f.program); failed(k)) return k;
    if (b.n > 2 && b.at[0] == '#' && b.at[1] == '!') return b.at[255] = 0, 1;    // as much of the line as the kernel reads
    const part* const all = b.parts(f.program);
    if (all == nullptr) return -e_noexec;
    for (int i = 0; i < b.head().part_count; ++i) {
        const part& it = all[i];
        if (it.type != kInterpreter) continue;
        char loader[256];
        if (it.in_file >= sizeof loader) return -e_nametoolong;
        if (it.offset + it.in_file <= b.n) copy(loader, b.at + it.offset, it.in_file);
        else if (const okl_long n = sys(nr_pread64, f.program, as(loader), static_cast<okl_long>(it.in_file), static_cast<okl_long>(it.offset)); failed(n)) return n;
        loader[it.in_file] = 0;
        p.found = nullptr;
        f.reader = opened(loader, p);
        return failed(f.reader) ? f.reader : 0;
    }
    return 0;
}

// `#! a b' in two parts, the second one empty where there is none. False: there is no name.
bool parted(char* line, const char*& name, const char*& with) {
    const auto blank = [](char c) { return c == ' ' || c == '\t'; };
    char* p = line + 2;
    while (blank(*p)) ++p;
    char* e = p;
    while (*e != 0 && *e != '\n' && !blank(*e)) ++e;
    char* a = e;
    while (blank(*a)) ++a;
    char* z = a;
    while (*z != 0 && *z != '\n') ++z;
    while (z > a && blank(z[-1])) --z;
    *z = 0;
    *e = 0;
    name = p;
    with = a;
    return *p != 0;
}

}  // namespace

okl_long start(const char* name, char* const* argv, char* const* envp) {
    constexpr int kDeep = 4;
    okl_uptr count = 0, many = 0;
    while (argv != nullptr && argv[count] != nullptr) ++count;
    while (envp != nullptr && envp[many] != nullptr) ++many;
    // For each program that reads another its name and what it is told; the program's own; its environment, with a value for this image.
    const okl_uptr room = 2 * kDeep + 1 + count + 1 + 1 + many + 1;
    const char* few[512];
    const char** words = few;
    if (room > sizeof few / sizeof few[0]) {
        const okl_long r = mmap(0, static_cast<okl_long>(room * sizeof(char*)), prot_read | prot_write, map_private | map_anonymous, -1, 0);
        if (failed(r)) return r;
        words = reinterpret_cast<const char**>(r);
    }
    struct given_back {
        const char** words; const char** few; okl_uptr bytes;
        ~given_back() { if (words != few) sys(nr_munmap, as(words), static_cast<okl_long>(bytes)); }
    } _{ words, few, room * sizeof(char*) };

    // Written from the end: whoever reads a program comes before it.
    okl_uptr at = room - many - 3;
    const char** const environment = words + at + 1;
    words[at] = nullptr;
    for (okl_uptr i = 0; i < many; ++i) environment[i + 1] = envp[i];
    environment[many + 1] = nullptr;
    for (okl_uptr i = count; i-- > 1;) words[--at] = argv[i];
    words[--at] = count > 0 ? argv[0] : "";
    const okl_uptr own = at;    // where the name of what was asked for is
    char lines[kDeep][256], found[kName];
    const char* program = name;
    files f;
    for (int deep = 0;; ++deep) {
        beginning b;
        const okl_long k = looked_at(program, b, f, found);
        if (failed(k)) return k;
        if (k == 0) break;
        if (deep == kDeep) return -e_loop;
        const char* with;
        words[at] = program;
        copy(lines[deep], b.at, sizeof lines[deep]);
        if (!parted(lines[deep], program, with)) return -e_noexec;
        if (*with != 0) words[--at] = with;
        words[--at] = program;
        sys(nr_close, f.program);
        f.program = -1;
    }
    // It is told which files these are, and two names of the program: the one it was asked for by, and its file's, where that is another.
    char mine[2 * kName + 128];
    text m(mine, sizeof mine);
    const bool whole = program[0] == '/';
    m << kRole << static_cast<okl_u64>(shared().kept) << " " << static_cast<okl_u64>(own - at) << " " << static_cast<okl_u64>(f.program) << " "
      << static_cast<okl_u64>(f.reader >= 0 ? f.reader + 1 : 0) << " " << static_cast<okl_u64>(whole ? length(program) : 0) << " " << (whole ? program : "") << found;
    if (!m.ok) return -e_nametoolong;
    environment[0] = mine;
    sys(nr_fcntl, f.program, f_setfd, 0);
    if (f.reader >= 0) sys(nr_fcntl, f.reader, f_setfd, 0);
    // A program may have had every descriptor closed at its next start.
    sys(nr_fcntl, shared().kept, f_setfd, 0);
    leaves_for_good(true);
    const okl_long e = sys(nr_execve, as("/proc/self/exe"), as(words + at), as(environment));
    leaves_for_good(false);
    return e;
}

namespace {
struct pair { okl_ulong kind, value; };

[[noreturn]] void go(void* stack, okl_uptr entry) {
#if defined(__x86_64__)
    __asm__ __volatile__("mov %0,%%rsp\n xor %%edx,%%edx\n xor %%ebp,%%ebp\n jmp *%1" : : "r"(stack), "r"(entry) : "memory");
#else
    __asm__ __volatile__("mov sp,%0\n mov x0,#0\n mov x29,#0\n mov x30,#0\n br %1" : : "r"(stack), "r"(entry) : "memory");
#endif
    __builtin_unreachable();
}
}  // namespace

namespace {
bool equal_to(const char* s, okl_uptr n, const char* t) {
    for (okl_uptr i = 0; i < n; ++i) if (s[i] != t[i]) return false;
    return t[n] == 0;
}
}  // namespace

okl_uptr page_size() { return g_page; }

const char* role(char** envp) {
    const char* s = envp[0];
    for (const char* r = kRole; s != nullptr && *r != 0; ++r, ++s) if (*r != *s) return nullptr;
    return s;
}

void run(long* stack, const char* told) {
    char** const envp = reinterpret_cast<char**>(stack + 1) + stack[0] + 1;
    const auto number = [&] {
        okl_uptr v = 0;
        for (; *told >= '0' && *told <= '9'; ++told) v = v * 10 + static_cast<okl_uptr>(*told - '0');
        if (*told == ' ') ++told;
        return v;
    };
    const int kept = static_cast<int>(number());
    const okl_uptr asked = number();    // what was asked for: the program, or what it reads, which is then the argument of this number
    const okl_long file = static_cast<okl_long>(number()), reader = static_cast<okl_long>(number()) - 1;
    const okl_uptr n = number();
    // The program's own name lies behind the one it was asked for by; that ends where the other begins, and so goes to where it can.
    static char other[kName];
    const char* program = told + n;
    if (n != 0 && !equal_to(told, n, program)) { copy(other, told, n < kName ? n : kName - 1); called(program); program = other; }
    else called(program);
    const okl_long b = mmap(0, sizeof(book) + kGrants * 2 * kName, prot_read | prot_write, map_shared, kept, 0);
    if (failed(b)) ends("was not told what is found", program);
    use(reinterpret_cast<book*>(b));
    if (shared().version != kVersion) ends("was not told what is found", program);
    listen();
    if (!shared().held) {
        if (const okl_long r = hold(kept); failed(r)) ends("cannot have names of its own here", program);
        shared().held = 1;
    }

    char** e = envp;
    while (*e != nullptr) ++e;
    pair* const facts = reinterpret_cast<pair*>(e + 1);
    pair* end = facts;
    for (; end->kind != 0; ++end) if (end->kind == 6 /* AT_PAGESZ */) g_page = end->value;
    ++end;

    laid it, loader;
    lay(file, program, it);
    okl_uptr entry = it.entry, base = 0;
    if (it.interpreted) {
        lay(reader, program, loader);
        entry = loader.entry;
        base = loader.moved;
    }

    const char* const whole = asked == 0 ? program : reinterpret_cast<char**>(stack + 1)[asked];
    const char* last = whole;
    for (const char* s = whole; *s != 0; ++s) if (*s == '/' && s[1] != 0) last = s + 1;
    sys(nr_prctl, 15 /* PR_SET_NAME */, as(last), 0, 0, 0);

    for (pair* p = facts; p->kind != 0; ++p) switch (p->kind) {
        case 3:  p->value = it.parts; break;                            // AT_PHDR
        case 4:  p->value = sizeof(part); break;                        // AT_PHENT
        case 5:  p->value = static_cast<okl_ulong>(it.count); break;    // AT_PHNUM
        case 7:  p->value = base; break;                                // AT_BASE
        case 9:  p->value = it.entry; break;                            // AT_ENTRY
        case 31: p->value = reinterpret_cast<okl_ulong>(whole); break;  // AT_EXECFN
        default: break;
    }
    // The value for this image is taken out of the program's environment; its count lies where it lay.
    long* const from = reinterpret_cast<long*>(envp);
    const okl_uptr rest = static_cast<okl_uptr>(reinterpret_cast<long*>(end) - from) - 1;
    for (okl_uptr i = 0; i < rest; ++i) from[i] = from[i + 1];
    go(stack, entry);
}

}  // namespace okl::lnx
#endif
