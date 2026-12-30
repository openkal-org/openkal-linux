#!/usr/bin/env bash
# Linux programs as they are, on a system that gives no namespaces (src/linux/program.h): each case runs a program of this computer
# twice, by itself and with names of its own, and what it writes and how it ends is the same.
#
#   tests/linux/programs.sh <starter> [<release of Android>|none]... [-- <case>...]
#
# <starter> is what tools/linux-programs.sh builds. With a release, a call beside its list raises a signal, as it does there. A case
# whose program is not here is passed over, and said to be; NEED="git node" makes that a failure for these, and `unit' for a unit that
# keeps its programs.
set -uo pipefail
starter="$(realpath "$1")"; shift
releases=(); cases=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do releases+=("$1"); shift; done
[ $# -eq 0 ] || shift; cases=("$@")
[ ${#releases[@]} -gt 0 ] || releases=(none)
top="$(mktemp -d)"; trap 'rm -rf "$top"' EXIT
fails=0; here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The root is one of its own, in which this computer's directories are found where they are.
mkdir -p "$top"/root/{work,kept,far/away}; given=()
for d in /*; do
    case "$d" in /work | /kept | /far | /lost+found) continue ;; esac
    if [ -L "$d" ]; then ln -s "$(readlink "$d")" "$top/root$d"; elif [ -d "$d" ] && [ -x "$d" ]; then mkdir "$top/root$d"; given+=("$d=$d"); fi
done

# Where the program finds its work is `/work' with names of its own; what it writes by itself says another name, and is read so.
native() { ( cd "$1" && W="$1" HOME="$1/home" timeout 120 "${@:2}" ) < /dev/null > "$1.out" 2>&1; echo "ended $?" >> "$1.out"; sed -i "s|$1|/work|g" "$1.out"; }
named() {
    local list=(); [ "$release" = none ] || list=(--android "$release")
    W=/work HOME=/work/home timeout 120 "$starter" "${list[@]}" -C "$1" "/=$top/root" "${given[@]}" "/work=$1" "/kept=$1:ro" "/far/away=$1" -- "${@:2}" < /dev/null > "$1.out" 2>&1
    echo "ended $?" >> "$1.out"
}
passed() { echo "ok    $1"; }
failed() { echo "FAIL  $1"; [ -z "${2:-}" ] || sed 's/^/        /' "$2" | head -40; fails=$((fails + 1)); }

# alike <case> <program> [<arguments>]: the program is looked for on the path. `$W' in an argument is where its work is.
alike() {
    local name="$1" program; shift
    [ ${#cases[@]} -eq 0 ] || [[ " ${cases[*]} " = *" $name "* ]] || return 0
    if ! program="$(command -v "$1")"; then
        case " ${NEED:-} " in *" $1 "*) failed "$name: no $1 here" ;; *) echo "skip  $name: no $1 here" ;; esac
        return 0
    fi
    program="$(realpath "$program")"; shift
    local a="$top/$name.native"
    mkdir -p "$a/home"; cp -r "$here/programs/." "$a/"
    native "$a" "$program" "$@"
    for release in "${releases[@]}"; do
        local b="$top/$name.$release"
        mkdir -p "$b/home"; cp -r "$here/programs/." "$b/"
        named "$b" "$program" "$@"
        if diff "$a.out" "$b.out" > "$top/$name.$release.diff"; then passed "$name ($release)"; else failed "$name ($release)" "$top/$name.$release.diff"; fi
        rm -rf "$b"
    done
    rm -rf "$a"
}

alike files   bash files.sh
alike signals bash signals.sh
alike scripts bash scripts.sh
alike python  python3 python.py
alike older   python3 older.py
alike git     bash git.sh
alike cc      bash cc.sh
alike node    node node.js
alike bun     bun bun.js
alike go      bash go.sh
alike java    java Names.java

# What only a program with names of its own finds.
if [ ${#cases[@]} -eq 0 ] || [[ " ${cases[*]} " = *" names "* ]]; then
    for release in "${releases[@]}"; do
        b="$top/names.$release"; mkdir -p "$b/home"; cp -r "$here/programs/." "$b/"
        named "$b" "$(realpath "$(command -v bash)")" names.sh
        if diff "$here/programs/names.expected" "$b.out" > "$b.diff"; then passed "names ($release)"; else failed "names ($release)" "$b.diff"; fi
    done
fi
# Where a start has no top of its own, what the caller finds as `/etc' is found there (`KAL_ETC', src/fs.cpp).
if [ ${#cases[@]} -eq 0 ] || [[ " ${cases[*]} " = *" etc "* ]]; then
    mkdir -p "$top/etc"; echo "nameserver 192.0.2.1" > "$top/etc/names-of-this-case"
    for release in "${releases[@]}"; do
        list=(); [ "$release" = none ] || list=(--android "$release")
        said=$(KAL_ETC="$top/etc" timeout 60 "$starter" "${list[@]}" -C "$top" "/usr=/usr" -- "$(realpath "$(command -v cat)")" /etc/names-of-this-case 2>&1 < /dev/null)
        if [ "$said" = "nameserver 192.0.2.1" ]; then passed "etc ($release)"; else echo "$said" > "$top/etc.said"; failed "etc ($release)" "$top/etc.said"; fi
    done
fi
# A start keeps nothing else of the caller's waiting or from being done.
if [ ${#cases[@]} -eq 0 ] || [[ " ${cases[*]} " = *" beside "* ]]; then
    for _ in $(seq 200); do timeout 20 "$starter" --beside "$(realpath "$(type -P true)")" || { echo "ended with $?"; break; }; done > "$top/beside.said" 2>&1
    if [ -s "$top/beside.said" ]; then failed beside "$top/beside.said"; else passed beside; fi
fi
# What the started image says of its unit reaches the caller, who holds and ends it.
if [ ${#cases[@]} -eq 0 ] || [[ " ${cases[*]} " = *" unit "* ]]; then
    timeout 60 "$starter" --keep "/kept=$top" -- "$(realpath "$(type -P sh)")" -c 'setsid sleep 50 & exec sleep 50' > "$top/unit.said" 2>&1 < /dev/null; ended=$?
    if [ $ended = 0 ]; then passed unit
    elif [[ " ${NEED:-} " != *" unit "* ]] && grep -q "no unit is kept here" "$top/unit.said"; then echo "skip  unit: this system hands no control group to this user's programs"
    else failed "unit ($ended)" "$top/unit.said"; fi
fi
echo "$fails failed"
[ "$fails" = 0 ]
