// Memory without a name can be sealed by whoever it is given to (src/fs.cpp,
// `kal_fs_open' with KAL_OPEN_ANONYMOUS).
//
// A program hands a display the memory its picture is in. The display maps it,
// and a page of it that is taken away afterwards ends the display as it reads.
// So it seals the memory against being shortened first; the kernel lets it
// only where the memory was made so. What is done to the descriptor here is
// done without openkal, as by another program.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openkal/fs.h>
#include <openkal/stream.h>
import std;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

// A descriptor of the newest memory openkal made here, opened anew.
int given() {
    int fd = -1;
    for (const auto& each : std::filesystem::directory_iterator{"/proc/self/fd"}) {
        std::error_code why;
        const auto      to = std::filesystem::read_symlink(each.path(), why).string();
        if (to.starts_with("/memfd:openkal")) fd = ::open(each.path().c_str(), O_RDWR);
    }
    return fd;
}

}  // namespace

UTest memory_without_a_name_can_be_sealed_test{"memory_without_a_name_can_be_sealed", [] {
    kal_file f{};
    expect(fatal(kal_fs_open(kal_dir{}, nullptr, 0, KAL_OPEN_ANONYMOUS | KAL_OPEN_READ | KAL_OPEN_WRITE, &f) == kal_ok)) << "memory without a name";
    expect(fatal(kal_fs_truncate(f, 1 << 16) == kal_ok)) << "it has a length";

    const int fd = given();
    expect(fatal(fd >= 0)) << "another program has it";
    expect(::fcntl(fd, F_GET_SEALS) == 0) << "openkal seals nothing";
    expect(::fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0) << "it is sealed against being shortened";
    expect(kal_fs_truncate(f, 1 << 12) != kal_ok) << "and is not shortened any more";
    struct stat s{};
    expect(::fstat(fd, &s) == 0 && s.st_size == 1 << 16);
    expect(kal_fs_truncate(f, 1 << 17) == kal_ok) << "it may still grow";
    ::close(fd);
    kal_close(kal_handle{ KAL_KIND_FILE, f.h });
}};
