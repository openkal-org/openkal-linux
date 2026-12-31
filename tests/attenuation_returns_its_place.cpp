// A regression test: a directory attenuated and closed leaves nothing behind.
//
// `kal_fs_dir_attenuate` keeps a table of the trees it has made, 64 places for the life of the program.
// Until 0.28.9 a place was taken by every attenuation and given back by none, so the 65th was refused
// (`kal_err_no_memory`) with every handle long closed. An image meets the same: its handles are those of
// the program that runs it.
//
// A tree that keeps a record still holds its place until the program ends, which is when its record is
// ended; this test attenuates without one.
#include <vector>
import openkal.types;
import openkal.fs;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

constexpr kal_uintptr kReadOnly = kal::fs::dir_read_only.bits;
constexpr kal_uintptr kFrozen = (kal::fs::dir_read_only | kal::fs::dir_unchanging).bits;

int attenuated(kal_dir of, kal_uintptr rights, kal_dir& out) {
    kal_dir_rights r{};
    r.self_size = sizeof r;
    r.flags = rights;
    return kal_fs_dir_attenuate(of, &r, &out);
}

}  // namespace

UTest attenuation_returns_its_place_test{"attenuation_returns_its_place", [] {
    const kal_dir here = kal::fs::working();
    constexpr char kName[] = "okl-attenuation-probe.dir";
    kal_fs_mkdir(here, kName, sizeof kName - 1);

    // Four times the table, each closed before the next: of the directory, with one opened beneath it, and
    // with one derived from it.
    int refused = 0;
    for (int i = 0; i < 256; ++i) {
        kal_dir held{}, beneath{}, derived{};
        if (attenuated(here, i % 2 ? kFrozen : kReadOnly, held) != kal_ok) { ++refused; continue; }
        refused += kal_fs_open_dir(held, kName, sizeof kName - 1, &beneath) != kal_ok;
        refused += attenuated(beneath, kFrozen, derived) != kal_ok;
        // The tree is held by whichever handle is left of it.
        kal::fs::close(held);
        kal::fs::close(derived);
        kal::fs::close(beneath);
    }
    expect(refused == 0) << "256 attenuations, each closed before the next, are all made: " << refused << " refused";

    // And the table bounds what is held at once; closing gives every place back.
    std::vector<kal_dir> many;
    for (kal_dir d{}; many.size() < 80 && attenuated(here, kFrozen, d) == kal_ok;) many.push_back(d);
    expect(many.size() >= 60 && many.size() < 80) << "the trees held at once are bounded: " << many.size();
    for (const kal_dir d : many) kal::fs::close(d);
    kal_dir again{};
    expect(attenuated(here, kFrozen, again) == kal_ok) << "one is made again once the held ones are closed";
    kal::fs::close(again);

    // What may only be read has nothing to keep, and is no place of the table: a run is given a hundred such directories.
    many.clear();
    for (kal_dir d{}; many.size() < 300 && attenuated(here, kReadOnly, d) == kal_ok;) many.push_back(d);
    expect(many.size() == 300) << "directories that may only be read are held at once as handles are: " << many.size();
    int wrong = 0;
    for (const kal_dir d : many) {
        kal_dir made{};
        if (kal_fs_open_dir(d, kName, sizeof kName - 1, &made) != kal_ok) { ++wrong; continue; }
        wrong += kal_fs_mkdir(made, "x", 1) != kal_err_permission;
        kal::fs::close(made);
        kal::fs::close(d);
    }
    expect(wrong == 0) << "each opens what is beneath it, where nothing is made: " << wrong << " do not";
    kal_fs_remove(here, kName, sizeof kName - 1);
}};
