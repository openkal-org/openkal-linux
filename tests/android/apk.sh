#!/usr/bin/env bash
# apk.sh <out.apk> <name>=<program>...: the application of this directory, with these programs in the place an application may execute.
# Of the Android SDK it needs the build tools, a platform and the NDK ($ANDROID_HOME, or $ANDROID_SDK_ROOT).
set -euo pipefail
out="$(realpath -m "${1:?usage: apk.sh <out.apk> <name>=<program>...}")"; shift
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?names the Android SDK}}"; abi="${ABI:-x86_64}"
tools=$(ls -d "$sdk"/build-tools/* | sort -V | tail -1); platform=$(ls -d "$sdk"/platforms/android-*/ | grep -E 'android-[0-9.]+/$' | sort -V | tail -1); ndk=$(ls -d "$sdk"/ndk/* | sort -V | tail -1)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/lib/$abi"
"$ndk"/toolchains/llvm/prebuilt/linux-x86_64/bin/clang --target="${abi/arm64-v8a/aarch64}-linux-android29" -shared -fPIC -O2 -Wall -Werror -Wl,-z,max-page-size=16384 \
    -o "$work/lib/$abi/libprobe.so" "$here/probe.c" -landroid -ldl
for one in "$@"; do install -m 755 "${one#*=}" "$work/lib/$abi/lib${one%%=*}.so"; done
"$tools/aapt2" link -I "$platform/android.jar" --manifest "$here/AndroidManifest.xml" -o "$work/bare.apk"
(cd "$work" && zip -q -r bare.apk lib)
"$tools/zipalign" -P 16 -f 4 "$work/bare.apk" "$work/aligned.apk" 2> /dev/null || "$tools/zipalign" -f 4 "$work/bare.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/key" -storepass probe-probe -keypass probe-probe -alias probe -keyalg EC -dname CN=probe -validity 30 > /dev/null 2>&1
"$tools/apksigner" sign --ks "$work/key" --ks-pass pass:probe-probe --out "$out" "$work/aligned.apk"
ls -l "$out"
