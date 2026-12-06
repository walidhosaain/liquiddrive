#!/bin/bash
# Builds the LiquidDrive APK and verifies it.
# Uses JDK 17 + build-tools 34.0.0 (same toolchain as the offline core).
set -e
JDK="$HOME/tools/jdk17/bin"
BT="$HOME/android-sdk/build-tools/34.0.0"
ROOT="$HOME/workspace/liquiddrive"
CORE="$ROOT/build/core/src/com/htmlapk/core"
OUT="$ROOT/build/classes"
rm -rf "$OUT"
mkdir -p "$OUT"
"$JDK/javac" -J-Xmx512m -encoding UTF-8 -d "$OUT" "$CORE"/*.java "$ROOT/build/BuildLiquidDrive.java"
echo "compiled OK"
"$JDK/java" -Xmx512m -cp "$OUT" BuildLiquidDrive
echo "--- apksigner ---"
export PATH="$JDK:$BT:$PATH"
"$BT/apksigner" verify --verbose "$ROOT/liquiddrive.apk"
echo "--- aapt2 badging ---"
"$BT/aapt2" dump badging "$ROOT/liquiddrive.apk"
echo "--- zipalign ---"
"$BT/zipalign" -c -v 4 "$ROOT/liquiddrive.apk" | tail -4
echo "--- embedded HTML ---"
unzip -p "$ROOT/liquiddrive.apk" assets/www/index.html | head -c 300
echo
unzip -l "$ROOT/liquiddrive.apk"
ls -la "$ROOT/liquiddrive.apk"
