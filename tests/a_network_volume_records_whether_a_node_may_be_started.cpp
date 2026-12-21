// A network volume records whether a node may be started (src/fs.cpp, `volume_props', 0.28.4):
// on NFS the volume claims KAL_FS_PROP_EXECUTABLE, `kal_fs_set_executable_at' sets and clears the
// property, and the enquiry reports it. The kernel's own record (the mode `stat' reads) is the
// witness, so that the operation and the enquiry cannot agree while both are wrong. Before 0.28.4
// the volume claimed nothing, a program copied onto it lost the property without an error, and its
// start was refused.
//
// The volume is the directory OPENKAL_TEST_NETWORK_VOLUME names, an absolute path on a network
// volume; CI mounts an NFSv3 export of the runner and names it. Without it there is nothing to
// observe.
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <sys/vfs.h>
import openkal.types;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {
kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return kal_dir{};
}

bool started_by_mode(const std::string& path) {
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 && (st.st_mode & 0111) != 0;
}
}  // namespace

UTest a_network_volume_records_whether_a_node_may_be_started_test{
    "a_network_volume_records_whether_a_node_may_be_started", [] {
    const char* named = std::getenv("OPENKAL_TEST_NETWORK_VOLUME");
    if (named == nullptr || named[0] != '/') {
        skip("OPENKAL_TEST_NETWORK_VOLUME names no network volume; nothing to observe");
        return;
    }
    const std::string dir = named;
    struct statfs sf{};
    expect(fatal(::statfs(dir.c_str(), &sf) == 0 && sf.f_type == 0x6969))
        << dir << " is on NFS";

    kal_dir d{};
    const std::string relative = dir.substr(1);
    expect(fatal(kal_fs_open_dir(root(), relative.data(), relative.size(), &d) == kal_ok))
        << "the volume's directory opens";
    expect((kal_fs_props(d) & kal::fs::executable.bits) != 0)
        << "the volume records whether a node may be started";

    const char* prog = "okl-network-program.tmp";
    const kal_uintptr pn = std::strlen(prog);
    kal_file f{};
    const auto flags = kal::fs::open::write | kal::fs::open::create | kal::fs::open::truncate;
    expect(fatal(kal::fs::open_file(d, prog, pn, flags, &f) == kal_ok)) << "a file is made there";
    kal::fs::close(f);
    const std::string path = dir + "/" + prog;
    expect(!started_by_mode(path)) << "a new file is not recorded as startable";

    expect(eq(kal_fs_set_executable_at(d, prog, pn, 1), static_cast<int>(kal_ok)))
        << "the node is recorded as startable";
    expect(started_by_mode(path)) << "the kernel's record says so";
    kal_node_info info = kal::fs::info_for_caller();
    expect(kal_fs_info(d, prog, pn, 0, kal::fs::field::executable, &info) == kal_ok
           && (info.present & kal::fs::field::executable) != 0 && info.executable == 1)
        << "and the enquiry reports it";

    expect(eq(kal_fs_set_executable_at(d, prog, pn, 0), static_cast<int>(kal_ok)))
        << "the record is cleared";
    expect(!started_by_mode(path)) << "the kernel's record says so";

    kal_fs_remove(d, prog, pn);
    kal::fs::close(d);
}};
