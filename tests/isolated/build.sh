#!/usr/bin/env bash
# build.sh <out.apk> <starter> <busybox> <starter that copies>: the prototype's application, with the loader, a static busybox and the small test programs in the
# place an application may execute. Of the SDK it needs the build tools, a platform and the NDK, and a JDK.
set -euo pipefail
out="$(realpath -m "$1")"; starter="$(realpath "$2")"; busybox="$(realpath "$3")"; anon="$(realpath "$4")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"; abi=x86_64
tools="${BUILD_TOOLS:-$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)}"
platform="${PLATFORM:-$(ls -d "$sdk"/platforms/android-*/ | grep -E 'android-[0-9.]+/$' | sort -V | tail -1)}"
ndk="${NDK:-$(ls -d "$sdk"/ndk/* | sort -V | tail -1)}"
clang="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/lib/$abi" "$work/assets" "$work/classes" "$work/dex"
to="$work/lib/$abi"; cc=("$clang" --target=$abi-linux-android29 -O2 -Wall -Werror -Wno-unused-function -Wl,-z,max-page-size=16384)
"${cc[@]}" -shared -fPIC -o "$to/libiso.so" "$here"/native/{jni,relay,probe,shell,misc}.c -llog
"${cc[@]}" -static -o "$to/libhello.so" "$here/native/hello.c"
"${cc[@]}" -static -o "$to/libvbench.so" "$here/native/vbench.c"
printf '\xb8\x2a\x00\x00\x00\xc3' > "$to/libstub.so"; truncate -s 4096 "$to/libstub.so"
cp "$anon" "$to/libstarteranon.so"; cp "$starter" "$to/libstarter.so"; cp "$busybox" "$to/libbusybox.so"; chmod 755 "$to"/*
cp "$to/libhello.so" "$work/assets/hello"; cp "$to/libstub.so" "$work/assets/stub"
javac -Xlint:-options --release 11 -classpath "$platform/android.jar" -d "$work/classes" "$here"/java/org/openkal/iso/*.java
"$tools/d8" --min-api 29 --lib "$platform/android.jar" --output "$work/dex" $(find "$work/classes" -name '*.class')
"$tools/aapt2" link -I "$platform/android.jar" --manifest "$here/AndroidManifest.xml" -o "$work/bare.apk"
(cd "$work/dex" && zip -q ../bare.apk classes.dex)
(cd "$work" && zip -q -r bare.apk lib && zip -q -0 -r bare.apk assets)
"$tools/zipalign" -P 16 -f 4 "$work/bare.apk" "$work/aligned.apk" 2> /dev/null || "$tools/zipalign" -f 4 "$work/bare.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/key" -storepass probe-probe -keypass probe-probe -alias probe -keyalg EC -dname CN=probe -validity 30 > /dev/null 2>&1
"$tools/apksigner" sign --ks "$work/key" --ks-pass pass:probe-probe --out "$out" "$work/aligned.apk"
ls -l "$out"
