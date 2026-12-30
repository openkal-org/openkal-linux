# Signals while calls are answered, and how programs end.
sleep 5 & k=$!; kill $k; wait $k; echo "ended $?"
( trap 'echo term; exit 3' TERM; kill -TERM $BASHPID; sleep 1 ); echo "$?"
trap 'n=$((n + 1))' USR1; n=0
for i in $(seq 50); do kill -USR1 $$; [ -e /usr/bin/env ]; done; echo "$n of 50"
timeout 0.2 sleep 5; echo "$?"; timeout -s INT 0.2 cat <(sleep 5); echo "$?"
(bash -c 'kill -SEGV $$'; echo "$?") 2> /dev/null; bash -c 'exec /nothing' 2> /dev/null; echo "$?"
mkfifo q; timeout 0.2 cat q; echo "$?"    # an open that waits ends by a signal
set -m; sleep 5 & kill -STOP %1; kill -CONT %1; kill %1; wait %1; echo "$?"
