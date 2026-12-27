#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
  printf 'Building the native application requires macOS and Apple Clang.\n' >&2
  exit 1
fi
app=build/SysCleanMac.app
mkdir -p "$app/Contents/MacOS"
cp Resources/Info.plist "$app/Contents/Info.plist"
for language in en zh-Hans; do
  mkdir -p "$app/Contents/Resources/$language.lproj"
  cp "Resources/$language.lproj/"*.strings "$app/Contents/Resources/$language.lproj/"
done
cp Resources/LegacyHistory.plist "$app/Contents/Resources/LegacyHistory.plist"
source Scripts/native-sources.sh
xcrun --sdk macosx clang "${SC_NATIVE_FLAGS[@]}" -Os Sources/App/main.m Sources/UI/SCMainWindowController.m "${SC_NATIVE_MODULES[@]}" "${SC_NATIVE_FRAMEWORKS[@]}" -o "$app/Contents/MacOS/SysCleanMac"
printf 'Built %s (not notarized; target x86_64 macOS 10.15).\n' "$app"
