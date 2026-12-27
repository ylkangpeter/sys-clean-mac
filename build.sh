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
flags=(-arch x86_64 -mmacosx-version-min=10.15 -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra -Os
 -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/UI -I Sources/Execution)
sources=(Sources/Localization/SCLocalization.m Sources/App/main.m Sources/UI/SCMainWindowController.m Sources/Core/SCCore.m Sources/Safety/SCPathPolicy.m Sources/FileSystem/SCReadOnlyWalker.m Sources/Analysis/SCScanEngine.m Sources/Analysis/SCMetadataAnalyzer.m Sources/Inspection/SCInspection.m Sources/Inspection/SCManagementInspector.m Sources/Storage/SCStorage.m Sources/Execution/SCTrashPlan.m)
xcrun --sdk macosx clang "${flags[@]}" "${sources[@]}" -framework Foundation -framework AppKit -framework CoreServices -framework CoreFoundation -o "$app/Contents/MacOS/SysCleanMac"
printf 'Built %s (not notarized; target x86_64 macOS 10.15).\n' "$app"
