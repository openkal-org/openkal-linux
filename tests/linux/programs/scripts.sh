# Programs that others read.
printf '#!/usr/bin/env -S bash -e\necho "$0 $1"; tr "\\0" "|" < /proc/$$/cmdline; echo\n' > first
printf '#!%s/first inner word \n' "$W" > second
printf 'echo no line\n' > third; printf '#!/nothing\n' > fourth; printf '#! /bin/sh\ncat /proc/$$/comm\n' > fifth
chmod +x first second third fourth fifth; mkdir -p deep; ln -s ../first deep/link
./first a; "$W/second" b; ./third; ./fourth 2> /dev/null; echo $?; ./fifth; deep/link c; (cd deep; ./link d); PATH="$W:$PATH" first e
./w 2>&1 | sed 's/line [0-9]*/line/'; ./deep 2> /dev/null; echo $?; ./python.py 2> /dev/null; echo $?
