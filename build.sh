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
flags=(-arch x86_64 -mmacosx-version-min=10.15 -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra -Os
 -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/UI -I Sources/Execution)
sources=(Sources/App/main.m Sources/UI/SCMainWindowController.m Sources/Core/SCCore.m Sources/Safety/SCPathPolicy.m Sources/FileSystem/SCReadOnlyWalker.m Sources/Analysis/SCScanEngine.m Sources/Inspection/SCInspection.m Sources/Storage/SCStorage.m Sources/Execution/SCTrashPlan.m)
xcrun --sdk macosx clang "${flags[@]}" "${sources[@]}" -framework Foundation -framework AppKit -framework CoreServices -o "$app/Contents/MacOS/SysCleanMac"
printf 'Built %s (not notarized; target x86_64 macOS 10.15).\n' "$app"
