#!/usr/bin/env bash
# run.sh <apk> <directory>: the phases of the prototype on the one device adb has. What is measured comes out as `ISO <question> <name>
# <result>'; the log beside it keeps what the system denied, in order with what was being asked.
set -uo pipefail
apk="$1"; out="$2"; app=org.openkal.iso; mkdir -p "$out"; said="$out/said"; : > "$said"
adb() { timeout 120 adb "$@" || { local e=$?; [ $e != 124 ] || echo "the device does not answer: adb $1" >&2; return $e; }; }
note() { echo "ISO $*" | tee -a "$said"; }
adb wait-for-device
timeout 40 adb root > /dev/null 2>&1; timeout 60 adb wait-for-device; note "1 adbd-user $(adb shell id -un | tr -d '\r')"
installed=; for n in 1 2 3; do timeout 90 adb install --no-incremental -r "$apk" > /dev/null && { installed=1; break; }; timeout 20 adb reconnect > /dev/null 2>&1; timeout 60 adb wait-for-device; done
[ -n "$installed" ] || { echo "the device takes no application" >&2; exit 1; }
adb logcat -G 16M
# Android lets five lines of denials through in a second; what is refused is all to be seen.
note "1 audit-rate-limit lifted: $(adb shell 'auditctl -r 0 2>&1 | tail -1' | tr -d '\r')"
note "1 device release=$(adb shell getprop ro.build.version.release | tr -d '\r') sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r') kernel=$(adb shell uname -r | tr -d '\r') selinux=$(adb shell getenforce | tr -d '\r') lsm=$(adb shell cat /sys/kernel/security/lsm 2> /dev/null | tr -d '\r')"
note "4 phantom-limit device_config=$(adb shell device_config get activity_manager max_phantom_processes | tr -d '\r') monitor=$(adb shell settings get global settings_enable_monitor_phantom_procs | tr -d '\r')"
sleep 15    # what starts with the device has started

begin() { local phase="$1"; shift; adb shell am force-stop $app; adb logcat -b all -c; adb shell am start -n $app/.Main --es phase "$phase" "$@" > /dev/null; }
seen() { adb logcat -d -v raw -s ISO:I | grep -E "$1"; }
wait_for() { local until=$((SECONDS + $2)); until seen "$1" > /dev/null; do ((SECONDS < until)) || { note "0 waited-in-vain for '$1' ${2}s"; return 1; }; sleep 2; done; }
collect() {    # <name> [quiet]
    adb logcat -d -b all -v threadtime > "$out/whole" 2> /dev/null
    grep -E " ISO +:|avc: |am_(kill|proc_died|freeze|unfreeze|proc_start|low_memory|crash)|lowmemorykiller|lmkd|[Pp]hantom|Zygote|ZygotePreload|DEBUG +:|Fatal signal|AndroidRuntime|openkal" "$out/whole" > "$out/log-$1.txt"
    grep "avc: " "$out/whole" | grep -E "isolated_app|openkal|app_zygote" > "$out/avc-$1.txt"
    rm -f "$out/whole"
    seen '^ISO ' | grep -v -E '^ISO (mark|done|hold)' >> "$said"
    [ -n "${2:-}" ] || seen '^ISO ' | grep -v -E '^ISO mark'
}

# What is left of the processes a service started, when the service ends.
alive() { adb shell "[ -d /proc/$1 ] && ! grep -q '^State:.*Z' /proc/$1/status && echo alive || echo gone" < /dev/null | tr -d '\r'; }    # adb would read the loop's lines
orphans() {    # <label>
    local line="$1 service=$(alive "$(seen '^ISO 5 ends-bound' | head -1 | sed -E 's/.*isolated_pid=([0-9]+).*/\1/' | tr -d '\r')")"
    while read -r how pid; do line+=" $how=$(alive "$pid")"; done < <(seen '^ISO 5 orphan ' | tr -d '\r' | sed -E 's/^ISO 5 orphan ([^ ]+) pid=([0-9]+)/\1 \2/')
    note "5 ends $line"
}
ends() {
    begin ends --ez unbind true; wait_for '^ISO 5 ends-unbound' 60; sleep 5; orphans after-unbindService; collect ends-unbind
    begin ends; wait_for '^ISO 5 ends-bound' 60; sleep 3; orphans while-bound
    adb shell kill -9 "$(seen '^ISO 5 ends-bound' | head -1 | sed -E 's/.*app_pid=([0-9]+).*/\1/' | tr -d '\r')"; sleep 5; orphans after-the-application-was-killed; collect ends-kill quiet
    adb shell am force-stop $app
}
ends
if [ "${ONLY:-}" = ends ]; then note "0 end seconds=$SECONDS"; exit 0; fi

begin probe; wait_for '^ISO done probe' 420; collect probe
note "3 audit-seccomp-records $(adb shell 'dmesg | grep -c type=1326' | tr -d '\r')"
echo "--- denials of the probe phase"; sed -E 's/.*(avc: .*)/\1/; s/ (pid|ino|dev)=[^ ]+//g' "$out/avc-probe.txt" | sort | uniq -c | head -150
{ echo "--- denials beside what was asked"; grep -E "ISO +: ISO mark|avc: " "$out/log-probe.txt" | grep -B1 "avc: " | head -300; } > "$out/denials-in-order.txt"

for kind in plain zygote; do
    for run in 1 2 3 4 5; do
        begin start --es kind $kind --ei run $run
        if [ $run = 5 ] && wait_for '^ISO hold ' 90; then
            sleep 8
            read -r -a pids <<< "$(seen '^ISO hold ' | head -1 | sed 's/.*pids //' | tr -d '\r')"
            for p in "${pids[@]}"; do note "4 meminfo-$kind isolated pid=$p $(adb shell dumpsys meminfo $p | tr -d '\r' | grep -E 'TOTAL PSS|TOTAL RSS' | head -1 | tr -s ' ')"; done
            adb shell ps -A -o PID,PPID,USER,RSS,NAME | grep -E "openkal|_zygote" | tr -d '\r' | head -20 > "$out/ps-$kind.txt"; cat "$out/ps-$kind.txt"
            for p in $(awk -v a=$app '$5==a || $5 ~ /_zygote/ && $5 ~ /openkal/ {print $1}' "$out/ps-$kind.txt"); do note "4 meminfo-$kind other pid=$p $(grep "^ *$p " "$out/ps-$kind.txt" | awk '{print $5}') $(adb shell dumpsys meminfo $p | tr -d '\r' | grep -E 'TOTAL PSS' | head -1 | tr -s ' ')"; done
        fi
        wait_for '^ISO done start' 90; collect start-$kind-$run
    done
done

for kind in plain zygote; do
    begin max --es kind $kind; wait_for '^ISO done max' 240; collect max-$kind
    note "4 max-$kind killed-by-system $(grep -c -E 'am_kill.*org.openkal.iso|lowmemorykiller.*Kill' "$out/log-max-$kind.txt")"
    grep -E 'am_kill.*openkal|lowmemorykiller.*Kill' "$out/log-max-$kind.txt" | head -5
done

children() { adb shell dumpsys activity processes | grep -c -E 'PhantomProcessRecord'; }
for phase in phantom phantom-app; do
    begin $phase; wait_for 'made=' 60; sleep 8
    note "4 $phase system-knows-phantoms=$(children)"
    adb shell dumpsys cpuinfo > /dev/null; sleep 12
    note "4 $phase after-cpu-update system-knows-phantoms=$(children)"
    adb shell dumpsys activity processes | grep -E 'PhantomProcessRecord' | head -3
    adb shell dumpsys cpuinfo > /dev/null
    wait_for "^ISO done $phase" 150; collect $phase
    grep -E 'Trimming phantom|[Pp]hantom' "$out/log-$phase.txt" | head -8
done

# In the background: a tick each second in the isolated process, in a child of it and in the application.
state() {
    local line="$1"
    for p in $apppid $isopid; do
        line+=" | $([ $p = $apppid ] && echo app || echo isolated) pid=$p $(adb shell "if [ -d /proc/$p ]; then echo adj=\$(cat /proc/$p/oom_score_adj) freeze=\$(cat /sys/fs/cgroup\$(grep ^0:: /proc/$p/cgroup | cut -d: -f3)/cgroup.freeze 2>/dev/null); else echo dead; fi" | tr -d '\r')"
    done
    note "5 state $line"
}
away() { adb shell input keyevent KEYCODE_HOME; sleep 2; adb shell am start -a android.settings.SETTINGS > /dev/null; sleep 4; adb shell input keyevent KEYCODE_HOME; }
pids() { apppid=$(seen '^ISO 5 bound' | head -1 | sed -E 's/.*app_pid=([0-9]+).*/\1/' | tr -d '\r'); isopid=$(seen '^ISO 5 bound' | head -1 | sed -E 's/.*isolated_pid=([0-9]+).*/\1/' | tr -d '\r'); }
begin background; wait_for '^ISO 5 bound' 60; pids
sleep 5; state foreground
adb shell input keyevent KEYCODE_HOME; sleep 15; state left-by-home-15s
away; sleep 20; state another-app-then-home-20s
sleep 60; state another-app-then-home-80s
note "5 freezer-events $(adb logcat -d -b events | grep -E 'am_(freeze|unfreeze)' | grep -c openkal)"
adb logcat -d -b events | grep -E 'am_(freeze|unfreeze)' | grep openkal | head -10
adb shell am start -n $app/.Main > /dev/null; sleep 12; state brought-back
away; sleep 25; state away-again-25s
adb shell am kill $app; sleep 5; state after-am-kill
collect background
begin background; wait_for '^ISO 5 bound' 60; pids
sleep 5; adb shell kill -9 $apppid; sleep 5; state after-the-application-was-killed-by-signal-9
collect background-2 quiet
adb shell am force-stop $app
note "5 phase with-a-foreground-service"
begin background --ez fgs true; wait_for '^ISO 5 bound' 60; pids
sleep 5; state fgs-foreground
away; sleep 20; state fgs-another-app-then-home-20s
sleep 45; state fgs-another-app-then-home-65s
collect background-fgs quiet
seen '^ISO 5 tick .*gap_ms=([2-9][0-9]{3}|[0-9]{5,})' | head -4 || note "5 fgs no-gap-in-the-ticks"
adb shell am force-stop $app
cat "$out"/avc-*.txt | sed -E 's/.*(avc: .*)/\1/; s/ (pid|ino|dev)=[^ ]+//g' | sort | uniq -c | sort -rn > "$out/avc-all-counted.txt"
note "0 end seconds=$SECONDS"
