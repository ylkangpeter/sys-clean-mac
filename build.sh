#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
  printf 'Building the native application requires macOS and Apple Clang.\n' >&2
  exit 1
fi
app=build/SysCleanMac.app
rm -rf "$app" build/SysCleanMac-x86_64 build/SysCleanMac-arm64
mkdir -p "$app/Contents/MacOS"
cp Resources/Info.plist "$app/Contents/Info.plist"
for language in en zh-Hans; do
  mkdir -p "$app/Contents/Resources/$language.lproj"
  cp "Resources/$language.lproj/"*.strings "$app/Contents/Resources/$language.lproj/"
done
cp Resources/LegacyHistory.plist "$app/Contents/Resources/LegacyHistory.plist"
# Generate the standard 1x and Retina representations before signing.
iconset=build/AppIcon.iconset
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" Resources/AppIcon.png --out "$iconset/icon_${size}x${size}.png" >/dev/null
  pixels=$((size * 2))
  sips -z "$pixels" "$pixels" Resources/AppIcon.png --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/AppIcon.icns"
flags=(-fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra -Os
 -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/UI -I Sources/Execution)
sources=(Sources/{App,Analysis,Localization,Core,Execution,FileSystem,Inspection,Safety,Storage,UI}/*.m)
frameworks=(-framework Foundation -framework AppKit -framework CoreServices -framework SystemConfiguration
 -framework OpenDirectory -framework QuartzCore -framework CoreFoundation -framework IOKit -framework Security -framework Quartz -framework ImageIO -framework CoreGraphics -lsqlite3)
for arch in x86_64 arm64; do
  min=10.15
  if [[ $arch == arm64 ]]; then min=11.0; fi
  xcrun --sdk macosx clang -target "$arch-apple-macos$min" "${flags[@]}" "${sources[@]}" "${frameworks[@]}" -o "build/SysCleanMac-$arch"
done
bin="$app/Contents/MacOS/SysCleanMac"
xcrun lipo -create build/SysCleanMac-{x86_64,arm64} -output "$bin"
xcrun lipo "$bin" -verify_arch x86_64 arm64
codesign --force --sign - "$app"
printf 'Built %s (Universal 2, ad hoc signature).\n' "$app"
