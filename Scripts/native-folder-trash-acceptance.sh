#!/usr/bin/env bash
# Separate production-plan acceptance for newly created synthetic files only.
# Never run on a user's computer; require an opt-in disposable hosted macOS VM.
set -euo pipefail
cd "$(dirname "$0")/.."
arch="$(uname -m)"
if [[ "${SYSCLEAN_CI_NATIVE_TRASH:-}" != I_ACCEPT_DISPOSABLE_SYNTHETIC_TRASH ||
      "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${RUNNER_OS:-}" != macOS || "$(uname -s)" != Darwin ||
      "$(id -u)" = 0 ]]; then
  printf 'Production folder Trash acceptance is opt-in for disposable GitHub-hosted macOS only.\n' >&2
  exit 1
fi
case "$arch:${RUNNER_ARCH:-}" in
  x86_64:X64) min=10.15 ;;
  arm64:ARM64) min=11.0 ;;
  *) echo 'Unsupported native architecture.' >&2; exit 1 ;;
esac
mkdir -p build/tests
# The production protection integrity marker is shared with the ordinary
# application. An unbundled test binary uses a different defaults domain
# and would fail closed if the application has initialized that marker.
# Use a private, disposable acceptance-only app bundle with the same
# Info.plist identity and resource catalogs; never reset or override policy.
testroot="$(mktemp -d "$PWD/build/tests/folder-acceptance-XXXXXX")"
testapp="$testroot/SysCleanMac.app"
testbin="$testapp/Contents/MacOS/SysCleanMac"
mkdir -p "$testapp/Contents/MacOS"
cp build/SysCleanMac.app/Contents/Info.plist "$testapp/Contents/Info.plist"
cp -R build/SysCleanMac.app/Contents/Resources "$testapp/Contents/Resources"
flags=(-target "$arch-apple-macos$min" -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra
 -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Storage -I Sources/Execution)
sources=(Sources/Core/{SCCore,SCLanguage}.m Sources/Localization/SCLocalization.m Sources/Safety/SCPathPolicy.m Sources/FileSystem/SCReadOnlyWalker.m Sources/Analysis/{SCScanEngine,SCMetadataAnalyzer}.m Sources/Storage/SCStorage.m Sources/Execution/SCTrashPlan.m)
xcrun --sdk macosx clang "${flags[@]}" "${sources[@]}" Tests/SCNativeFolderTrashAcceptance.m \
  -framework Foundation -framework AppKit -framework CoreServices -framework SystemConfiguration -framework Security -framework CoreFoundation -lsqlite3 -o "$testbin"
codesign --force --sign - "$testapp"
"$testbin"
