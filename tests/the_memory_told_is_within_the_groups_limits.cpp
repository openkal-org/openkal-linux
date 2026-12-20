// The memory a program is told is within what its control groups allow it (src/memory.cpp,
// `kal_memory_info', 0.28.3): the total is at most the least of `memory.max' and `memory.high' of
// its group and each ancestor on the unified hierarchy, and what can be given now is at most the
// total. A machine whose groups set no limit is told the machine's memory, as before.
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
import openkal.types;
import openkal.memory;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

std::string read(const std::string& path) {
    std::ifstream in(path);
    std::stringstream s;
    s << in.rdbuf();
    return s.str();
}

// The least limit of the unified hierarchy's group and its ancestors, read as a test reads it;
// 0 where none is set.
std::uint64_t least_limit() {
    const auto cg = read("/proc/self/cgroup");
    const auto at = cg.find("0::");
    if (at == std::string::npos) return 0;
    auto path = cg.substr(at + 3, cg.find('\n', at) - at - 3);
    while (!path.empty() && path.back() == '/') path.pop_back();
    static const char* const kLimits[] = {"/memory.max", "/memory.high"};
    std::uint64_t least = 0;
    for (std::size_t end = 0; end <= path.size(); ++end) {
        if (end != path.size() && path[end] != '/') continue;
        for (const char* leaf : kLimits) {
            const auto v = read("/sys/fs/cgroup" + path.substr(0, end) + leaf);
            if (v.empty() || v[0] < '0' || v[0] > '9') continue;
            const auto n = std::stoull(v);
            if (least == 0 || n < least) least = n;
        }
    }
    return least;
}

}  // namespace

UTest the_memory_told_is_within_the_groups_limits_test{"the_memory_told_is_within_the_groups_limits", [] {
    kal_memory_status m{};
    m.self_size = sizeof m;
    expect(fatal(kal_memory_info(&m) == kal_ok)) << "the memory is told";
    expect(fatal((m.present & kal::mstatus::total) && (m.present & kal::mstatus::available)))
        << "both figures are present on Linux";
    expect(m.total_bytes > 0) << "the total is some memory";
    expect(m.available_bytes <= m.total_bytes) << "what can be given now is at most the total";
    if (const auto least = least_limit(); least != 0)
        expect(m.total_bytes <= least) << "and the total is at most the least limit of the groups, " << least;
}};
