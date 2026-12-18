// A lock over the whole file excludes the programs that lock with `flock', and a
// range does not (src/fs.cpp, `kal_fs_lock').
//
// This kernel's two families of file lock do not exclude each other: a holder
// of `flock' and a holder of an open-file record lock over the same file both
// succeed. openkal locked by the record lock alone, so a program run as an
// image and the same program built for this kernel each held one lock file at
// once. The other side of each case is a descriptor of this process opened
// without openkal: both families exclude another open file description, so one
// process stands for two programs.
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
import openkal.types;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

constexpr char kName[] = "okl_whole_file_lock";
constexpr kal_uintptr kNameLen = sizeof kName - 1;

kal_file open_kal() {
    kal_file f{};
    const auto how = kal::fs::open::read | kal::fs::open::write | kal::fs::open::create;
    expect(fatal(kal_fs_open(kal::fs::working(), kName, kNameLen, how.bits, &f) == kal_ok)) << "the file opens";
    return f;
}

// Whether a descriptor of its own, opened without openkal, takes `flock' now.
bool host_flock_taken(int op) {
    const int fd = ::open(kName, O_RDWR);
    expect(fatal(fd >= 0)) << "the host opens the file";
    const bool taken = ::flock(fd, op | LOCK_NB) == 0;
    ::close(fd);
    return taken;
}

}  // namespace

UTest a_whole_file_lock_excludes_the_kernels_flock_test{"a_whole_file_lock_excludes_the_kernels_flock", [] {
    const kal_file f = open_kal();

    expect(fatal(kal_fs_lock(f, 0, 0, kal::fs::lock::exclusive.bits) == kal_ok)) << "the whole file is locked";
    expect(!host_flock_taken(LOCK_EX)) << "an exclusive whole-file lock excludes an exclusive flock";
    expect(!host_flock_taken(LOCK_SH)) << "and a shared one";
    expect(kal_fs_unlock(f, 0, 0) == kal_ok) << "the lock is released";
    expect(host_flock_taken(LOCK_EX)) << "releasing the whole file releases its flock";

    expect(fatal(kal_fs_lock(f, 0, 0, kal::fs::lock::shared.bits) == kal_ok)) << "the whole file is locked shared";
    expect(host_flock_taken(LOCK_SH)) << "a shared whole-file lock admits a shared flock";
    expect(!host_flock_taken(LOCK_EX)) << "and excludes an exclusive one";
    expect(kal_fs_unlock(f, 0, 0) == kal_ok);

    expect(fatal(kal_fs_lock(f, 16, 8, kal::fs::lock::exclusive.bits) == kal_ok)) << "a range is locked";
    expect(host_flock_taken(LOCK_EX)) << "a range is the record lock's alone";
    expect(kal_fs_unlock(f, 16, 8) == kal_ok);

    // The other order: a program holds flock first.
    const int held = ::open(kName, O_RDWR);
    expect(fatal(held >= 0 && ::flock(held, LOCK_EX | LOCK_NB) == 0)) << "the host holds the file by flock";
    expect(kal_fs_lock(f, 0, 0, kal::fs::lock::exclusive.bits) == kal_err_again)
        << "a whole-file lock is refused while another program holds flock";
    // What the refused call took is given back: another openkal file locks a range.
    const kal_file g = open_kal();
    expect(kal_fs_lock(g, 0, 8, kal::fs::lock::exclusive.bits) == kal_ok)
        << "the record lock taken before the refusal was released";
    kal::fs::close(g);
    ::close(held);
    expect(kal_fs_lock(f, 0, 0, kal::fs::lock::exclusive.bits) == kal_ok) << "taken once the holder ends";

    // Closing the file ends both families.
    kal::fs::close(f);
    expect(host_flock_taken(LOCK_EX)) << "closing the file releases its flock";
    expect(kal_fs_remove(kal::fs::working(), kName, kNameLen) == kal_ok);
}};
