#!/usr/bin/env bash
# Builds tests/linux/starter.cpp with this implementation as the whole of it, at the place a loader has: what starts Linux programs that
# find names of their own where the kernel gives no namespace (src/linux/program.h).
#
#   tools/linux-programs.sh <file> [LLVM_BIN]     # the program goes to <file>
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
into="${1:?usage: tools/linux-programs.sh <file> [LLVM_BIN]}"
llvm="${2:-$(ls -d "${MCPP_HOME:-$HOME/.mcpp}"/registry/data/xpkgs/xim-x-llvm/*/bin 2>/dev/null | sort -V | tail -1)}"
spec="${OPENKAL_INCLUDE:-$(ls -d "${MCPP_HOME:-$HOME/.mcpp}"/xpkgs/mcpplibs-x-openkal/*/openkal-*/include 2>/dev/null | sort -V | tail -1)}"
arch="${ARCH:-$(uname -m)}"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
flags=(--target="$arch-linux-musl" -std=c++23 -O2 -g -ffreestanding -fno-exceptions -fno-rtti -nostdlibinc -fPIC -fno-omit-frame-pointer
       -DOKL_STANDALONE -DOKL_LINUX_PROGRAMS -D__OPENKAL__ -I"$spec" -Werror)
# Where it lies is kPlace. A weak function that is not there is at 0, which no call from there reaches: it is asked for through a table.
case "$arch" in
    x86_64)  place=0x550000000000; pages=16384; flags+=(-fno-plt) ;;    # pages: the largest a system may have, each part begins on one
    aarch64) place=0x400000000;    pages=65536; flags+=(-mno-outline-atomics -ffixed-x28) ;;    # x28: src/linux/direct.cpp
    *)       echo "no such thing on $arch" >&2; exit 2 ;;
esac
made=()
flags+=(${OKL_EXTRA:-})    # a prototype's (tests/isolated)
for f in "$here"/src/*.cpp "$here"/src/linux/*.cpp "$here"/tests/arch/library.cpp "$here"/tests/linux/starter.cpp; do
    o="$out/$(basename "$(dirname "$f")")-$(basename "$f" .cpp).o"
    also=()
    [ "$(basename "$f")" != direct.cpp ] || also=(-mgeneral-regs-only)    # as mcpp.toml has it
    [ "$(basename "$f")" != starter.cpp ] || also=(-idirafter /usr/include -idirafter "/usr/include/$arch-linux-gnu")
    "$llvm/clang++" "${flags[@]}" "${also[@]}" -c "$f" -o "$o" &
    made+=("$o")
    [ "$(jobs -r | wc -l)" -lt 6 ] || wait -n
done
wait
# lld up to 18 makes a comparison with an address one with its lower half (x86_64; mcpp-community/mcpp#1027, UP-28): it is told to leave
# such things as they are.
# In two parts, for each is mapped at every start.
"$llvm/ld.lld" -static -e _start --no-relax --no-rosegment -z norelro -z max-page-size=$pages --image-base=$place -o "$into" "${made[@]}"
