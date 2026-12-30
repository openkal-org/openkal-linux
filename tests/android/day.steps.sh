#!/usr/bin/env bash
# day.steps.sh <starter> <directory>: what run.sh puts into the application for a day of work (day.sh) in a root of this computer's programs,
# and what that day says here, by the same start, in `expected' beside the directory.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; starter="$(realpath "$1")"; to="$2"
mkdir -p "$to/work" "$to/root"
bash "$here/root.sh" "$to/root" bash sh ls cat cut ln mkdir mv rm readlink chmod seq sort head tail tr tac wc sed sha256sum sleep grep git tar gzip date true diff ps node
cp "$here/day.sh" "$to/work/"
try=$(mktemp -d); trap 'rm -rf "$try"' EXIT; cp "$here/day.sh" "$try/"
{ LC_ALL=C "$starter" -C "$try" "/=$to/root" "/work=$try" -- /usr/bin/bash /work/day.sh < /dev/null; echo "-> $?"; } > "$to.expected" 2>&1
tar -C "$to/root" -cf "$to/root.tar" . && rm -rf "$to/root"
printf 'starter\t-C\t@/work\t/=@/root\t/work=@/work\t--\t/usr/bin/bash\t/work/day.sh\n' > "$to/steps"
