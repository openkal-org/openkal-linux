// The names a directory holds outlast a loss of power once they are committed (openkal 0.27.6, clause 7.30:
// `kal_fs_flush_dir', KAL_FS_PROP_DURABLE_NAMES), on each file system the position is stated for that this machine makes.
//
// The power is taken by tests/power/volume.sh, which has the device drop whatever is written from then on, and mounts the
// volume again as a computer would find it. OPENKAL_TEST_POWER names that script and OPENKAL_TEST_POWER_VOLUMES the volumes,
// absolute directories with `:' between them; CI makes one of each format. Without them there is nothing to observe.
//
// Two things are observed beside it. A name that was not committed is lost on one volume at least, or the power was not
// taken. And whether a file that is made in the directory, flushed and removed brings the names with it is said for each
// format and required of none: it is what a program did that could not ask for the directory.
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>
import openkal.types;
import openkal.fs;
import openkal.stream;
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

// Nothing of the volume is held between two of these: it is taken away.
struct directory {
    kal_dir d{};
    explicit directory(const std::string& at) { expect(fatal(kal_fs_open_dir(root(), at.data() + 1, at.size() - 1, &d) == kal_ok)) << at; }
    ~directory() { kal::fs::close(d); }
    void put(std::string_view name, std::string_view text) const {
        kal_file f{};
        const auto how = (kal::fs::open::write | kal::fs::open::create | kal::fs::open::truncate).bits;
        expect(fatal(kal_fs_open(d, name.data(), name.size(), how, &f) == kal_ok)) << name;
        expect(eq(kal_stream_write(kal::fs::stream_of(f), text.data(), text.size()), static_cast<kal_intptr>(text.size())));
        expect(eq(kal_stream_flush(kal::fs::stream_of(f)), kal_ok));
        kal::fs::close(f);
    }
    std::string text_of(std::string_view name) const {
        kal_file f{};
        if (kal_fs_open(d, name.data(), name.size(), kal::fs::open::read.bits, &f) != kal_ok) return "(none)";
        char b[64];
        const kal_intptr n = kal_stream_read(kal::fs::stream_of(f), b, sizeof b);
        kal::fs::close(f);
        return n < 0 ? "(failed)" : std::string(b, static_cast<std::size_t>(n));
    }
};

enum class How { committed, by_a_file, not_committed };

// A name that is replaced, one that is new and one that is taken away; `replaced new gone' where all three are as they were
// left, and otherwise what is there.
std::string after_a_cut(const std::string& script, const std::string& volume, How how) {
    const auto cut = "sudo '" + script + "' cut '" + volume + "'";
    {
        const directory at{ volume };
        at.put("kept", "old"); at.put("goes", "old");
        kal_fs_remove(at.d, "new", 3);
        expect(eq(kal_fs_flush_dir(at.d), kal_ok));
    }
    {
        const directory at{ volume };
        at.put("kept.beside", "replaced"); at.put("new.beside", "new");
        expect(eq(kal_fs_rename(at.d, "kept.beside", 11, at.d, "kept", 4), kal_ok));
        expect(eq(kal_fs_rename(at.d, "new.beside", 10, at.d, "new", 3), kal_ok));
        expect(eq(kal_fs_remove(at.d, "goes", 4), kal_ok));
        if (how == How::committed) expect(eq(kal_fs_flush_dir(at.d), kal_ok));
        if (how == How::by_a_file) at.put("mark", ""), kal_fs_remove(at.d, "mark", 4);
    }
    expect(fatal(std::system(cut.c_str()) == 0)) << cut;
    const directory at{ volume };
    const auto goes = at.text_of("goes");
    return at.text_of("kept") + " " + at.text_of("new") + " " + (goes == "(none)" ? "gone" : "still there");
}

}  // namespace

UTest names_outlast_a_loss_of_power{"names_outlast_a_loss_of_power", [] {
    const char* script = std::getenv("OPENKAL_TEST_POWER");
    const char* named  = std::getenv("OPENKAL_TEST_POWER_VOLUMES");
    if (script == nullptr || named == nullptr) return skip("OPENKAL_TEST_POWER names nothing that takes the power; nothing to observe");
    const std::string all = "replaced new gone";
    int lost = 0;
    for (std::string_view rest = named; !rest.empty();) {
        const auto        end = rest.find(':');
        const std::string volume{ rest.substr(0, end) };
        rest = end == rest.npos ? std::string_view{} : rest.substr(end + 1);
        { const directory at{ volume }; expect((kal_fs_props(at.d) & kal::fs::durable_names.bits) != 0) << volume; }
        for (int i = 0; i < 5; ++i) expect(eq(after_a_cut(script, volume, How::committed), all)) << volume << ", cut " << i;
        const auto by_a_file = after_a_cut(script, volume, How::by_a_file), not_committed = after_a_cut(script, volume, How::not_committed);
        lost += not_committed != all;
        std::printf("  %s: not committed: %s; by a file made, flushed and removed: %s\n", volume.c_str(), not_committed.c_str(), by_a_file.c_str());
    }
    expect(lost > 0) << "the power was taken from none of them: every name is there that nobody committed";
}};
