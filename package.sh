#!/usr/bin/env bash
set -euo pipefail
release=0
case "${1:-}" in
  '') ;;
  --release) release=1 ;;
  *) printf 'Usage: bash package.sh [--release]\n' >&2; exit 2 ;;
esac
if (( $# > 1 )); then printf 'Unexpected arguments.\n' >&2; exit 2; fi
if [[ $(uname -s) != Darwin ]]; then printf 'Packaging requires macOS.\n' >&2; exit 1; fi
if (( release )); then
  : "${SYSCLEAN_SIGN_IDENTITY:?Set the Developer ID Application certificate name}"
  : "${SYSCLEAN_NOTARY_PROFILE:?Set the notarytool keychain profile name}"
  if [[ $SYSCLEAN_SIGN_IDENTITY != "Developer ID Application: "* ]]; then
    printf 'A Developer ID Application identity is required.\n' >&2; exit 2
  fi
  xcrun --find notarytool >/dev/null
fi
cd "$(dirname "$0")/build"
app=SysCleanMac.app
binary=Contents/MacOS/SysCleanMac
codesign --verify --strict "$app"
lipo -verify_arch x86_64 arm64 "$app/$binary"
stage=$(mktemp -d "$PWD/.package.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/output"
sign_bundle() {
  if (( release )); then
    codesign --force --options runtime --timestamp --sign "$SYSCLEAN_SIGN_IDENTITY" "$1"
  else
    codesign --force --sign - "$1"
  fi
  codesign --verify --strict --all-architectures "$1"
}
notarize() {
  xcrun notarytool submit "$1" --keychain-profile "$SYSCLEAN_NOTARY_PROFILE" --wait
  xcrun stapler staple "$2"
  xcrun stapler validate "$2"
}
for arch in universal x86_64 arm64; do
  case "$arch" in
    universal) suffix='' ;;
    x86_64) suffix=-intel ;;
    arm64) suffix=-arm64 ;;
  esac
  mkdir "$stage/$arch"
  dest="$stage/$arch/$app"
  ditto "$app" "$dest"
  if [[ "$arch" != universal ]]; then
    # Always derive the individual apps from this exact Universal build.
    lipo "$app/$binary" -thin "$arch" -output "$dest/$binary"
    chmod 755 "$dest/$binary"
    [[ $(lipo -archs "$dest/$binary") == "$arch" ]]
  fi
  sign_bundle "$dest"
  if (( release )); then
    ditto -c -k --keepParent "$dest" "$stage/$arch.zip"
    notarize "$stage/$arch.zip" "$dest"
    spctl --assess --type execute "$dest"
  fi
  archive="$stage/output/SysCleanMac$suffix.zip"
  ditto -c -k --keepParent "$dest" "$archive"
  mkdir "$stage/check-$arch"
  ditto -x -k "$archive" "$stage/check-$arch"
  restored="$stage/check-$arch/$app"
  codesign --verify --strict --all-architectures "$restored"
  cmp "$dest/$binary" "$restored/$binary"
  test -x "$restored/$binary"
done
ln -s /Applications "$stage/universal/Applications"
image="$stage/output/SysCleanMac.dmg"
hdiutil create -volname SysCleanMac -srcfolder "$stage/universal" -format UDZO "$image"
if (( release )); then
  codesign --timestamp --sign "$SYSCLEAN_SIGN_IDENTITY" "$image"
  notarize "$image" "$image"
  codesign --verify --strict "$image"
  spctl --assess --type open --context context:primary-signature "$image"
fi
hdiutil verify "$image"
(
  cd "$stage/output"
  shasum -a 256 SysCleanMac{,-intel,-arm64}.zip SysCleanMac.dmg >checksums.txt
  shasum -a 256 -c checksums.txt
)
mv "$stage/output/"* .
