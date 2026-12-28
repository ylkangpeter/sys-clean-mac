#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then printf 'Native screenshots require macOS.\n' >&2; exit 1; fi
source Scripts/native-sources.sh
mkdir -p build/ui-screenshots build/ui-diagnostics
# Screenshot fixture imports the controller implementation directly to inject synthetic rows.
xcrun --sdk macosx clang "${SC_NATIVE_FLAGS[@]}" -DSC_TRASH_TESTING -DSC_I18N_TESTING Tests/SCUIScreenshot.m "${SC_NATIVE_MODULES[@]}" "${SC_NATIVE_FRAMEWORKS[@]}" -o build/SCUIScreenshot
build/SCUIScreenshot
test "$(find build/ui-screenshots -name '*.png' | wc -l | tr -d ' ')" = 24
