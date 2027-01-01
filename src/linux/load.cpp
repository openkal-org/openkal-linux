// A program is started, and laid out in this image as the kernel would have laid it out (program.h).
#include "../sys.h"
#if defined(OKL_LINUX_PROGRAMS)
#include "file.h"
#include "numbers.h"
#include "ready.h"
#include "../refused.h"

namespace okl::lnx {
namespace {

template <class T> okl_long as(T* p) { return reinterpret_cast<okl_long>(p); }

constexpr okl_long kNoWait = 04000;    // O_NONBLOCK: a pipe with a name is no program, and is not waited for
// Asked with `not a link' at once; what is one is gone through then.
okl_long opened(const char* name, place& p) {
    if (const okl_long r = find(at_fdcwd, name, last::kept, p); failed(r)) return r;
    if (const okl_long f = kopenat(at_fdcwd, as(p.at), o_rdonly | o_nofollow | o_cloexec | kNoWait); f != -e_loop) return f;
    if (const okl_long r = find(at_fdcwd, name, last::followed, p); failed(r)) return r;
    return kopenat(at_fdcwd, as(p.at), o_rdonly | o_cloexec | kNoWait);
}

[[noreturn]] void ends(const char* what, const char* name) {
    char b[kName + 128];
    text t(b, sizeof b);
    t << "openkal: " << name << ": " << what << "\n";
    ask(nr_write, 2, as(b), static_cast<okl_long>(t.n));
    ask(nr_exit_group, 127);
    for (;;) { }
}

okl_uptr g_page = 4096;
struct laid { okl_uptr moved, entry, parts; okl_long count; bool interpreted, runs_its_stack; };

// A PROTOTYPE'S (tests/isolated): where the system maps no file to be executed, as SELinux refuses it of a data file in an isolated process,
// the part is copied into memory of no file.
okl_long part_of(okl_long at, okl_long n, okl_long prot, okl_long how, okl_long f, okl_i64 off) {
    okl_long r = kmmap(at, n, prot, how, f, off);
#if defined(OKL_ANON_WHERE_REFUSED)
    if (r != -13 /* EACCES */ || (prot & prot_exec) == 0) return r;
    r = kmmap(at, n, prot_read | prot_write, how | map_anonymous, -1, 0);
    if (failed(r)) return r;
    for (okl_long done = 0; done < n;) {
        const okl_long k = ask(nr_pread64, f, r + done, n - done, off + done);
        if (failed(k)) return k;
        if (k == 0) break;
        done += k;
    }
    if (const okl_long e = ask(nr_mprotect, r, n, prot); failed(e)) return e;
#endif
    return r;
}

// `number': of those that are ready, or -1.
void lay(okl_long f, int number, const char* name, laid& out) {
    const okl_uptr page = g_page;
    beginning b;
    const part* const all = failed(b.read(f)) ? nullptr : b.parts(f);
    if (all == nullptr) ends("is no program of this machine", name);
    const header& h = b.head();
    okl_u64 low = ~okl_u64{0}, high = 0, align = page;
    out.interpreted = out.runs_its_stack = false;
    for (int i = 0; i < h.part_count; ++i) {
        const part& p = all[i];
        if (p.type == kInterpreter) out.interpreted = true;
        if (p.type == kStack) out.runs_its_stack = (p.flags & 1) != 0;
        if (p.type != kLoaded) continue;
        if (p.at < low) low = p.at;
        if (p.at + p.in_memory > high) high = p.at + p.in_memory;
        if (p.align > align && (p.align & (p.align - 1)) == 0) align = p.align;
    }
    if (high == 0) ends("has nothing to be laid out", name);
    low &= ~static_cast<okl_u64>(page - 1);
    high = (high + page - 1) & ~static_cast<okl_u64>(page - 1);
    const replaced* const made = number < 0 ? nullptr : &of_ready(number);
    const okl_uptr bytes = high - low + (made != nullptr ? made->parts : 0);
    const auto kinds = [](const part& p) { return ((p.flags & 4) ? prot_read : 0) | ((p.flags & 2) ? prot_write : 0) | ((p.flags & 1) ? prot_exec : 0); };
    // THE FIRST PART IS MAPPED AS LONG AS THE WHOLE, and so keeps the place of the others, which are laid over it; each mapping is paid for
    // by every start. What none of them covers is given back.
    out.moved = 0;
    out.parts = 0;
    okl_uptr covered = 0;    // up to where
    for (int i = 0; i < h.part_count; ++i) {
        const part& p = all[i];
        if (p.type != kLoaded) continue;
        const okl_long prot = kinds(p);
        const bool     code = made != nullptr && (p.flags & 1) != 0;
        const okl_uptr before = p.at & (page - 1);
        const bool first = covered == 0;
        const okl_uptr more = first && h.type == kAnywhere && align > page ? align : 0;
        const okl_uptr mapped = first ? bytes + more : p.in_file + before;
        okl_uptr at = out.moved + p.at - before;
        if (first && p.in_file == 0) ends("begins with nothing", name);
        if (p.in_file != 0) {
            const okl_long how = map_private | (!first ? map_fixed : h.type == kFixed ? 0x100000 /* MAP_FIXED_NOREPLACE */ : 0);
            const okl_long r = part_of(first && h.type == kAnywhere ? 0 : static_cast<okl_long>(at), static_cast<okl_long>(mapped), prot, how, code ? shared().kept : f, code ? made->at : static_cast<okl_i64>(p.offset - before));
            if (failed(r)) ends(first ? "there is no room for it" : "cannot be mapped", name);
            if (first && h.type == kAnywhere) {
                // As much more as its alignment may take: what is before it is given back, and the file is laid again where it begins.
                const okl_uptr is = static_cast<okl_uptr>(r), to = (is + align - 1) & ~(align - 1);
                if (more != 0 && to != is) {
                    ask(nr_munmap, r, static_cast<okl_long>(to - is));
                    if (failed(part_of(static_cast<okl_long>(to), static_cast<okl_long>(bytes), prot, map_private | map_fixed, code ? shared().kept : f, code ? made->at : static_cast<okl_i64>(p.offset - before)))) ends("cannot be mapped", name);
                }
                if (more != 0 && to != is + more) ask(nr_munmap, static_cast<okl_long>(to + bytes), static_cast<okl_long>(is + more - to));
                at = to;
                out.moved = at - low;
            } else if (static_cast<okl_uptr>(r) != at) ends("its place is taken", name);
        }
        const okl_uptr end = out.moved + p.at + p.in_file, all_end = out.moved + p.at + p.in_memory;
        const okl_uptr filled = p.in_file != 0 ? (end + page - 1) & ~(page - 1) : at, last = (all_end + page - 1) & ~(page - 1);
        if (!first && covered < at) ask(nr_munmap, static_cast<okl_long>(covered), static_cast<okl_long>(at - covered));
        if (p.in_file != 0 && p.in_memory > p.in_file && (prot & prot_write) != 0) for (okl_uptr b = end; b < filled; ++b) *reinterpret_cast<volatile char*>(b) = 0;
        if (last > filled && failed(kmmap(static_cast<okl_long>(filled), static_cast<okl_long>(last - filled), prot, map_private | map_anonymous | map_fixed, -1, 0))) ends("there is no room for it", name);
        if (h.parts >= p.offset && h.parts < p.offset + p.in_file) out.parts = out.moved + p.at + (h.parts - p.offset);
        if (code && failed(kmmap(static_cast<okl_long>(at + made->near), static_cast<okl_long>(made->parts), prot, map_private | map_fixed, shared().kept, made->at + static_cast<okl_long>(made->bytes)))) ends("cannot be mapped", name);
        covered = last;
    }
    out.entry = out.moved + h.entry;
    out.count = h.part_count;
    ask(nr_close, f);
}

}  // namespace

namespace {

// A program that can be started: it, and what lays it out, opened. This is all asked for now: afterwards there is nobody left to be told.
struct files {
    okl_long program = -1, reader = -1;
    int      program_ready = -1, reader_ready = -1;
    ~files() { if (program >= 0) ask(nr_close, program); if (reader >= 0) ask(nr_close, reader); }
};
// An image is told by the mark an identification carries (openkal, clause 12), or by its name's ending, as a list of program formats would
// tell it (view.cpp).
bool is_image(const beginning& b, const char* name) {
    static constexpr char mark[] = "OPENKAL";
    bool is = b.n > 16 && b.at[0] == 0x7f && b.at[1] == 'E';
    for (int i = 0; i < 7 && is; ++i) is = b.at[9 + i] == mark[i];
    const okl_uptr n = length(name);
    return is || (n > 4 && (equal(name + n - 4, ".oke") || equal(name + n - 4, ".okb")));
}
// ANOTHER COPY OF A LOADER, which lies where this image does and so cannot be laid out beside it: a program at this place that says it runs
// images (the note of openkal, clause 12.4, type 7). What it would do with its arguments this one does.
bool is_loader(okl_long f, const beginning& b, const part* all) {
    const auto any = [&](auto&& is) { for (int i = 0; i < b.head().part_count; ++i) if (is(all[i])) return true; return false; };
    return any([](const part& p) { return p.type == kLoaded && p.at == kPlace; }) && any([&](const part& p) {
        struct { unsigned name, value, kind; char owner[8]; } note;
        for (okl_u64 at = 0; p.type == kNote && at + sizeof note <= p.in_file; at += 12 + ((okl_u64{note.name} + 3) & ~okl_u64{3}) + ((okl_u64{note.value} + 3) & ~okl_u64{3})) {
            if (ask(nr_pread64, f, as(&note), sizeof note, static_cast<okl_long>(p.offset + at)) != static_cast<okl_long>(sizeof note)) return false;
            if (note.kind == 7 && note.name == sizeof note.owner && equal(note.owner, "OPENKAL")) return true;
        }
        return false;
    });
}
// 0; 1 where another one reads it, and its first bytes are in `b' then; 2 for an image, 3 for this image's own file or a copy of it; or an
// error. `found': its name, in which nothing is a link.
okl_long looked_at(const char* name, beginning& b, files& f, char* found) {
    place p;
    p.found = found;
    f.program = opened(name, p);
    if (failed(f.program)) return f.program;
    kstat st{};
    if (const okl_long r = kfstat(f.program, &st); failed(r)) return r;
    if ((st.mode & 0170000) != 0100000) return -e_acces;
    if (st.ino == shared().loader_node && st.dev == shared().loader_device) return 3;
    if ((st.mode & 0111) != 0111 && failed(ask(nr_faccessat, at_fdcwd, as(p.at), 1 /* X_OK */))) return -e_acces;
    if (const okl_long k = b.read(f.program); failed(k)) return k;
    if (b.n > 2 && b.at[0] == '#' && b.at[1] == '!') return b.at[255] = 0, 1;    // as much of the line as the kernel reads
    if (is_image(b, name)) return shared().images != 0 ? 2 : -e_noexec;
    const part* const all = b.parts(f.program);
    if (all == nullptr) return -e_noexec;
    if (is_loader(f.program, b, all)) return 3;
    for (int i = 0; i < b.head().part_count; ++i) {
        const part& it = all[i];
        if (it.type != kInterpreter) continue;
        char loader[256];
        if (it.in_file >= sizeof loader) return -e_nametoolong;
        if (it.offset + it.in_file <= b.n) copy(loader, b.at + it.offset, it.in_file);
        else if (const okl_long n = ask(nr_pread64, f.program, as(loader), static_cast<okl_long>(it.in_file), static_cast<okl_long>(it.offset)); failed(n)) return n;
        loader[it.in_file] = 0;
        p.found = nullptr;
        f.reader = opened(loader, p);
        if (failed(f.reader)) return f.reader;
        if (const okl_long r = kfstat(f.reader, &st); failed(r)) return r;
        f.reader_ready = ready(f.reader, st);
        return 0;
    }
    f.program_ready = ready(f.program, st);    // it has no other to ask for it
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
        const okl_long r = kmmap(0, static_cast<okl_long>(room * sizeof(char*)), prot_read | prot_write, map_private | map_anonymous, -1, 0);
        if (failed(r)) return r;
        words = reinterpret_cast<const char**>(r);
    }
    struct given_back {
        const char** words; const char** few; okl_uptr bytes;
        ~given_back() { if (words != few) ask(nr_munmap, as(words), static_cast<okl_long>(bytes)); }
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
    bool image = false;
    files f;
    for (int deep = 0;; ++deep) {
        beginning b;
        const okl_long k = looked_at(program, b, f, found);
        if (failed(k)) return k;
        if (k == 0) break;
        if (k >= 2) {
            // Run by this image: `okrun <image> <arguments>', as a list of program formats would start it. Asked for itself, it has its arguments.
            if (k == 2) { words[at] = program; words[--at] = "okrun"; }
            image = true;
            break;
        }
        if (deep == kDeep) return -e_loop;
        const char* with;
        words[at] = program;
        copy(lines[deep], b.at, sizeof lines[deep]);
        if (!parted(lines[deep], program, with)) return -e_noexec;
        if (*with != 0) words[--at] = with;
        words[--at] = program;
        ask(nr_close, f.program);
        f.program = -1;
    }
    // It is told which files these are, and two names of the program: the one it was asked for by, and its file's, where that is another.
    char mine[2 * kName + 128];
    text m(mine, sizeof mine);
    const bool whole = program[0] == '/';
    if (image) {
        const char* last = program;
        for (const char* s = program; *s != 0; ++s) if (*s == '/' && s[1] != 0) last = s + 1;
        m << kRole << static_cast<okl_u64>(shared().kept) << " 0 " << static_cast<okl_u64>(whose_here()) << " " << last;
    } else m << kRole << static_cast<okl_u64>(shared().kept) << " 1 " << static_cast<okl_u64>(whose_here()) << " " << static_cast<okl_u64>(own - at) << " " << static_cast<okl_u64>(f.program) << " "
      << static_cast<okl_u64>(f.reader >= 0 ? f.reader + 1 : 0) << " "
      << static_cast<okl_u64>((f.reader >= 0 ? f.reader_ready : f.program_ready) + 1) << " " << static_cast<okl_u64>(whole ? length(program) : 0) << " " << (whole ? program : "") << found;
    if (!m.ok) return -e_nametoolong;
    environment[0] = mine;
    if (!image) ask(nr_fcntl, f.program, f_setfd, 0);
    if (f.reader >= 0) ask(nr_fcntl, f.reader, f_setfd, 0);
    // A program may have had every descriptor closed at its next start.
    ask(nr_fcntl, shared().kept, f_setfd, 0);
    ask(nr_fcntl, shared().kept + 1, f_setfd, 0);
    if (shared().guarded != 0) ask(nr_fcntl, shared().kept + 2, f_setfd, 0);
    leaves_for_good(true);
    const okl_long e = ask(nr_execveat, shared().kept + 1, as(""), as(words + at), as(environment), at_empty_path);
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

// Its count lies where it lay, and what comes after the value moves down.
void out_of_the_environment(long* stack) {
    long* const from = stack + 1 + stack[0] + 1;
    long* e = from;
    while (*e != 0) ++e;
    const pair* end = reinterpret_cast<const pair*>(e + 1);
    while (end->kind != 0) ++end;
    const okl_uptr rest = static_cast<okl_uptr>(reinterpret_cast<const long*>(end + 1) - from) - 1;
    for (okl_uptr i = 0; i < rest; ++i) from[i] = from[i + 1];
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
    number();                          // a program's file, and no image (image.cpp)
    const okl_u32 whose = static_cast<okl_u32>(number());    // by which grant it is where it is
    const okl_uptr asked = number();    // what was asked for: the program, or what it reads, which is then the argument of this number
    const okl_long file = static_cast<okl_long>(number()), reader = static_cast<okl_long>(number()) - 1;
    const int made = static_cast<int>(number()) - 1;    // of what asks for the most: what lays the program out, or itself where nothing does
    const okl_uptr n = number();
    // The program's own name lies behind the one it was asked for by; that ends where the other begins, and so goes to where it can.
    static char other[kName];
    const char* program = told + n;
    if (n != 0 && !equal_to(told, n, program)) { copy(other, told, n < kName ? n : kName - 1); called(program); program = other; }
    else called(program);
    const okl_long b = kmmap(0, kBookBytes, prot_read | prot_write, map_shared, kept, 0);
    if (failed(b)) ends("was not told what is found", program);
    use(reinterpret_cast<book*>(b));
    if (shared().version != kVersion) ends("was not told what is found", program);
    began_here(whose);
    is_run();
    listen();
    if (!shared().held) {
        if (const okl_long r = hold(shared()); failed(r)) ends("cannot have names of its own here", program);
        shared().held = 1;
    }

    char** e = envp;
    while (*e != nullptr) ++e;
    pair* const facts = reinterpret_cast<pair*>(e + 1);
    for (const pair* p = facts; p->kind != 0; ++p) if (p->kind == 6 /* AT_PAGESZ */) g_page = p->value;

    laid it, loader;
    lay(file, reader < 0 ? made : -1, program, it);
    okl_uptr entry = it.entry, base = 0;
    if (it.interpreted) {
        lay(reader, made, program, loader);
        entry = loader.entry;
        base = loader.moved;
    }

    // A program that puts instructions on its stack says so. One that says so and does not is started where the system refuses it that.
    if (it.runs_its_stack) ask(nr_mprotect, static_cast<okl_long>(reinterpret_cast<okl_uptr>(stack) & ~(g_page - 1)), static_cast<okl_long>(g_page), prot_read | prot_write | prot_exec | 0x01000000 /* PROT_GROWSDOWN */);

    const char* const whole = asked == 0 ? program : reinterpret_cast<char**>(stack + 1)[asked];
    const char* last = whole;
    for (const char* s = whole; *s != 0; ++s) if (*s == '/' && s[1] != 0) last = s + 1;
    ask(nr_prctl, 15 /* PR_SET_NAME */, as(last), 0, 0, 0);

    for (pair* p = facts; p->kind != 0; ++p) switch (p->kind) {
        case 3:  p->value = it.parts; break;                            // AT_PHDR
        case 4:  p->value = sizeof(part); break;                        // AT_PHENT
        case 5:  p->value = static_cast<okl_ulong>(it.count); break;    // AT_PHNUM
        case 7:  p->value = base; break;                                // AT_BASE
        case 9:  p->value = it.entry; break;                            // AT_ENTRY
        case 31: p->value = reinterpret_cast<okl_ulong>(whole); break;  // AT_EXECFN
        default: break;
    }
    out_of_the_environment(stack);
    go(stack, entry);
}

}  // namespace okl::lnx
#endif
