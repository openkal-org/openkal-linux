#!/usr/bin/env bash
# root.sh <directory> <program>...: a root with these programs of this computer, unmodified, where they are here, and the libraries they name.
set -euo pipefail
to="$1"; shift
mkdir -p "$to"/{etc,tmp,dev/shm,proc,work,usr/{bin,lib,lib64,sbin}}
for l in bin sbin lib lib64; do ln -sfn "usr/$l" "$to/$l"; done
echo 'root:x:0:0:root:/work:/bin/bash' > "$to/etc/passwd"
put() { local real; real=$(realpath "$1"); mkdir -p "$to$(dirname "$real")"; [ -e "$to$real" ] || cp "$real" "$to$real"; [ "$1" = "$real" ] || { mkdir -p "$to$(dirname "$1")"; [ -e "$to$1" ] || ln -s "$real" "$to$1"; }; }
for name in "$@"; do
    program=$(type -P "$name"); program="/usr${program#/usr}"
    put "$program"
    # The loader and each library, by the names they are asked for.
    { ldd "$program" 2> /dev/null || true; } | grep -oE '/[^ ]+' | while read -r library; do put "$(realpath -s "$library" | sed -E 's#^/lib#/usr/lib#')"; done
done
# git asks for parts of itself by names of their own.
if [ -e "$to/usr/bin/git" ]; then for one in upload-pack receive-pack upload-archive; do ln -sfn git "$to/usr/bin/git-$one"; done; fi
