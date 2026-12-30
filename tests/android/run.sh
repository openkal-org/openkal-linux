#!/usr/bin/env bash
# run.sh <apk> <directory>: what the application of apk.sh says of the steps in that directory, on the one device adb has. The directory
# becomes the application's own: `steps', and what they need. An archive in it, `<name>.tar', is unpacked there as <name>.
set -euo pipefail
apk="$1"; from="$2"; app=org.openkal.probe; there=/data/local/tmp/probe
# A device that answers nothing any more ends this, and not the time of the job.
adb() { timeout 240 adb "$@" || { local e=$?; [ $e != 124 ] || echo "the device does not answer: adb $1" >&2; return $e; }; }
as() { adb shell run-as $app sh -c "'$1'"; }
adb wait-for-device; adb uninstall $app > /dev/null 2>&1 || true
# An emulator may stand still at the first thing it is asked for once it says it has started. Nothing of the application has run by then.
installed=; for n in 1 2 3; do timeout 80 adb install --no-incremental -r "$apk" > /dev/null && { installed=1; break; }; echo "not installed at time $n" >&2; timeout 20 adb reconnect > /dev/null || true; timeout 60 adb wait-for-device || true; done
[ -n "$installed" ] || { echo "the device takes no application" >&2; exit 1; }
adb shell rm -rf $there; adb push "$from" $there > /dev/null; adb shell chmod -R a+rX $there
as "mkdir -p files && rm -rf files/* && cp -R $there/* files/ && cd files && for a in *.tar; do [ -f \$a ] && mkdir -p \${a%.tar} && tar -xf \$a -C \${a%.tar} 2> /dev/null; rm -f \$a; done; true"
adb logcat -c || true
adb shell am start -W -n $app/android.app.NativeActivity > /dev/null
over=$((SECONDS + ${LIMIT:-300})); until as '[ -f files/done ]' 2> /dev/null || ((SECONDS > over)); do sleep 1; done
adb exec-out run-as $app cat files/said
as '[ -f files/done ]' || { echo "it did not end"; adb logcat -d | grep -E "$app|DEBUG  |linker|AndroidRuntime" | grep -v AppsFilter | tail -60; exit 1; }
adb logcat -d | grep "avc: " | grep -E "$app|untrusted_app" | sort -u > "${DENIED:-/dev/null}" || true
