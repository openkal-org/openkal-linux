#!/usr/bin/env bash
# Builds this implementation standalone for an architecture the building machine does not run
# natively, and runs the programs of tests/arch: i386 on the machine that built it (an x86_64 kernel runs a
# static i386 program; clause 5.5 of the specification, a thirty-two bit word with sixty-four bit
# positions and times), riscv64 under qemu's user-mode translator. The full conformance suite runs
# for these rows where the C library and the C++ runtime of this family are built for them
# (openkal-platform).
#
#   tools/arch-check.sh i386|riscv64|x86_64|aarch64 [LLVM_BIN]     # default: the llvm payload mcpp installed
#
# KEEP=<file> leaves the program there. A program this implementation is the whole environment of is
# also the helper a start may need (src/view.h), so CI installs it as one.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
arch="${1:?usage: tools/arch-check.sh i386|riscv64|x86_64|aarch64 [LLVM_BIN]}"
spec="${OPENKAL_INCLUDE:-}"
llvm="${2:-$(ls -d "${MCPP_HOME:-$HOME/.mcpp}"/registry/data/xpkgs/xim-x-llvm/*/bin 2>/dev/null | sort -V | tail -1)}"
[ -x "$llvm/clang++" ] || { echo "no clang++ in '$llvm'" >&2; exit 2; }
if [ -z "$spec" ]; then
    spec="$(ls -d "${MCPP_HOME:-$HOME/.mcpp}"/xpkgs/mcpplibs-x-openkal/*/openkal-*/include 2>/dev/null | sort -V | tail -1)"
fi
[ -d "$spec/openkal" ] || { echo "no openkal include directory (set OPENKAL_INCLUDE)" >&2; exit 2; }
case "$arch" in
    i386)    target=(--target=i686-linux-musl -march=i686); emulation=elf_i386; run=() ;;
    # lld relaxes no general-dynamic TLS access on riscv64, and a static program has no
    # `__tls_get_addr': the accesses are compiled as the static link resolves them.
    riscv64) target=(--target=riscv64-linux-musl -march=rv64gc -mabi=lp64d -ftls-model=initial-exec)
             emulation=elf64lriscv
             run=("${QEMU_RISCV64:-qemu-riscv64}")
             command -v "${run[0]}" > /dev/null || { echo "no ${run[0]} to run a riscv64 program" >&2; exit 2; } ;;
    x86_64)  target=(--target=x86_64-linux-musl); emulation=elf_x86_64; run=() ;;
    # The compiler's helpers that choose an atomic instruction by the processor are a library's, and none is linked here. Return
    # addresses are signed, as in every image of openkal's platform.
    aarch64) target=(--target=aarch64-linux-musl -mno-outline-atomics -mbranch-protection=pac-ret); emulation=aarch64linux; run=()
             [ "$(uname -m)" = aarch64 ] || run=("${QEMU_AARCH64:-qemu-aarch64}") ;;
    *)       echo "unknown architecture '$arch'" >&2; exit 2 ;;
esac
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
flags=("${target[@]}" -std=c++23 -O1 -ffreestanding -fno-exceptions -fno-rtti -nostdlibinc -fPIC
       -fno-omit-frame-pointer -DOKL_STANDALONE -D__OPENKAL__ -I"$spec" -Werror)
mkdir "$out/program"
for f in "$here"/src/*.cpp "$here"/tests/arch/library.cpp; do
    "$llvm/clang++" "${flags[@]}" -c "$f" -o "$out/$(basename "$f" .cpp).o"
done
# Two programs: one whose process is its own, and one whose process is another's.
for p in runs lent; do
    "$llvm/clang++" "${flags[@]}" -c "$here/tests/arch/$p.cpp" -o "$out/program/$p.o"
    "$llvm/ld.lld" -m "$emulation" -static -e _start -o "$out/$p" "$out/program/$p.o" "$out"/*.o
    ( cd "$out" && "${run[@]}" "./$p" )
done
[ -z "${KEEP:-}" ] || cp "$out/runs" "$KEEP"
