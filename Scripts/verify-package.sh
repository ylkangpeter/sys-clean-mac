#!/usr/bin/env bash
# Verify only artifacts produced by package.sh. No installation, personal
# data scan, or release upload. The CLI self-test is a pure synthetic parser test.
set -euo pipefail
cd "$(dirname "$0")/../build"
[[ "$(uname -s)" == Darwin ]] || { echo 'Native package verification requires macOS.' >&2; exit 1; }
app=SysCleanMac.app
binary=Contents/MacOS/SysCleanMac
arch=$(uname -m)
case "$arch" in x86_64|arm64) ;; *) exit 1 ;; esac
shasum -a 256 -c checksums.txt
stage=$(mktemp -d "$PWD/.verify-package.XXXXXXXX")
mount="$stage/mounted"
mounted=0
cleanup() {
  if (( mounted )); then
    hdiutil detach "$mount" >&2 || { printf 'Read-only image still mounted at %s\n' "$mount" >&2; return 1; }
  fi
  # Retain the private extraction fixture rather than recurse through a
  # potentially changed local path. Hosted disposable runners reclaim it.
  printf "Package verification fixture retained: %s\n" "$stage" >&2
}
trap cleanup EXIT
verify_app() {
  local bundle="$1" expected="$2" b="$1/$binary"
  test -x "$b"
  codesign --verify --strict --all-architectures "$bundle"
  plutil -lint "$bundle/Contents/Info.plist"
  plutil -extract CFBundleIconFile raw "$bundle/Contents/Info.plist" | grep -Fx 'AppIcon.icns'
  cmp "$bundle/Contents/Resources/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
  plutil -extract LSMinimumSystemVersion raw "$bundle/Contents/Info.plist" | grep -x '10.15'
  if [[ "$expected" == universal ]]; then
    lipo "$b" -verify_arch x86_64 arm64
  else
    [[ "$(lipo -archs "$b")" == "$expected" ]]
  fi
  for slice in $(lipo -archs "$b"); do
    case "$slice" in
      x86_64) min='10[.]15' ;;
      arm64) min='11[.]0' ;;
      *) return 1 ;;
    esac
    xcrun vtool -arch "$slice" -show-build "$b" | grep -E "minos[[:space:]]+${min}([.]0)?$"
    # Compare each ZIP/DMG slice with the same signed Universal source
    # before archive-specific ad-hoc signatures. A new signature changes
    # Mach-O bytes, so compare the original build's deployment metadata above,
    # and preserve package.sh's exact archive roundtrip binary comparison.
  done
  if [[ "$expected" == universal || "$expected" == "$arch" ]]; then
    "$b" --self-test --json | python3 -c 'import json,sys; x=json.load(sys.stdin); assert x["command"]=="self-test" and x["result"]["passed"] is True'
  fi
}
iconutil -c iconset "$app/Contents/Resources/AppIcon.icns" -o "$stage/AppIcon.iconset"
for size in 16 32 128 256 512; do
  test -s "$stage/AppIcon.iconset/icon_${size}x${size}.png"
  test -s "$stage/AppIcon.iconset/icon_${size}x${size}@2x.png"
done
for spec in 'universal:' 'x86_64:-intel' 'arm64:-arm64'; do
  expected=${spec%%:*}; suffix=${spec#*:}
  mkdir "$stage/$expected"
  ditto -x -k "SysCleanMac$suffix.zip" "$stage/$expected"
  verify_app "$stage/$expected/$app" "$expected"
done
mkdir "$mount"
hdiutil verify SysCleanMac.dmg >/dev/null
hdiutil attach SysCleanMac.dmg -readonly -nobrowse -mountpoint "$mount" >/dev/null
mounted=1
verify_app "$mount/$app" universal
[[ -L "$mount/Applications" && "$(readlink "$mount/Applications")" == /Applications ]]
cmp "$mount/$app/$binary" "$stage/universal/$app/$binary"
hdiutil detach "$mount" >/dev/null
mounted=0
printf 'Verified all ZIP/DMG signatures, architectures, deployment targets, native CLI launch and checksums (%s).\n' "$arch"
