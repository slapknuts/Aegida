#!/usr/bin/env bash
# Builds and signs aegida-phone.apk with Ubuntu's own Android tools: no Android Studio, no Gradle.
#   sudo apt install openjdk-21-jdk-headless aapt dalvik-exchange zipalign apksigner curl zip
#   AEGIDA_KEY_PASS=... android/build.sh KEYSTORE_FILE OUTPUT.apk
# Keep the keystore: Android only accepts an update signed with the same key.
set -euo pipefail
[ $# = 2 ] || { echo "usage: build.sh KEYSTORE_FILE OUTPUT.apk"; exit 1; }
KS=$(realpath "$1"); APK=$(realpath -m "$2"); : "${AEGIDA_KEY_PASS:?set AEGIDA_KEY_PASS}"; export AEGIDA_KEY_PASS
cd "$(dirname "$0")"
WORK=$(mktemp -d)       # a fresh folder each time; the system clears it
VER=$(sed -n 's/.*VERSION = "\(.*\)".*/\1/p' src/app/aegida/phone/Agent.java)
IFS=. read -r a b c <<<"$VER"; CODE=$((a * 10000 + b * 100 + c))
# Android 14's framework, from Google's mirror of Maven Central; checked against a pinned hash
FW=${ANDROID_JAR:-$HOME/.cache/aegida/android-all-14.jar}
FW_SHA=6be2218c6a53fe3c57bc22ebdc723edcb7270a8a6f187545708aa5c0ed813977
[ -f "$FW" ] || { mkdir -p "$(dirname "$FW")"; curl -fsSL -o "$FW" https://maven-central.storage.googleapis.com/maven2/org/robolectric/android-all/14-robolectric-10818077/android-all-14-robolectric-10818077.jar; }
echo "$FW_SHA  $FW" | sha256sum -c --quiet
mkdir "$WORK/gen" "$WORK/classes"
aapt package -f -m -J "$WORK/gen" -M AndroidManifest.xml -S res -I "$FW" -F "$WORK/raw.apk" -0 arsc \
    --min-sdk-version 31 --target-sdk-version 34 --version-code "$CODE" --version-name "$VER"
javac -nowarn -Xlint:-options --release 8 -encoding UTF-8 -cp "$FW" -d "$WORK/classes" \
    $(find src "$WORK/gen" -name '*.java')
dalvik-exchange --dex --min-sdk-version=28 --output="$WORK/classes.dex" "$WORK/classes"
(cd "$WORK" && zip -q -X raw.apk classes.dex)
zipalign -f 4 "$WORK/raw.apk" "$WORK/aligned.apk"
apksigner sign --ks "$KS" --ks-pass env:AEGIDA_KEY_PASS --v1-signing-enabled false --v2-signing-enabled true \
    --v3-signing-enabled true --v4-signing-enabled false --min-sdk-version 31 --out "$APK" "$WORK/aligned.apk"
apksigner verify --min-sdk-version 31 --print-certs "$APK"
sha256sum "$APK"
