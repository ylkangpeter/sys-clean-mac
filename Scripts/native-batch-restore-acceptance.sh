#!/usr/bin/env bash
# Native production batch restoration for newly generated fixture directories.
# Never execute outside an opt-in disposable GitHub-hosted macOS runner.
set -euo pipefail
cd "$(dirname "$0")/.."
arch="$(uname -m)"
if [[ "${SYSCLEAN_CI_NATIVE_TRASH:-}" != I_ACCEPT_DISPOSABLE_SYNTHETIC_TRASH ||
      "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${RUNNER_OS:-}" != macOS || "$(uname -s)" != Darwin || "$(id -u)" = 0 ]]; then
  printf 'Native batch restore acceptance requires disposable GitHub-hosted macOS opt-in.\n' >&2
  exit 1
fi
case "$arch:${RUNNER_ARCH:-}" in
  x86_64:X64) min=10.15 ;;
  arm64:ARM64) min=11.0 ;;
  *) echo 'Unsupported native architecture.' >&2; exit 1 ;;
esac
# Same verified production app defaults identity. No reset/override of
# protections, or broad inventory. The fixture binary is distinct from the
# distributable app and never shipped.
mkdir -p build/tests
testroot="$(mktemp -d "$PWD/build/tests/batch-restore-XXXXXX")"
testapp="$testroot/SysCleanMac.app"
testbin="$testapp/Contents/MacOS/SysCleanMac"
mkdir -p "$testapp/Contents/MacOS"
cp build/SysCleanMac.app/Contents/Info.plist "$testapp/Contents/Info.plist"
cp -R build/SysCleanMac.app/Contents/Resources "$testapp/Contents/Resources"
flags=(-target "$arch-apple-macos$min" -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra
 -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Storage -I Sources/Execution)
# SCTrashManager.m is included in the fixture TU to access its private
# post-confirmation controller/plan helpers without adding any production
# bypass or test hook. Other modules compile with genuine production flags.
sources=(Sources/Core/{SCCore,SCLanguage}.m Sources/Localization/SCLocalization.m Sources/Safety/SCPathPolicy.m Sources/FileSystem/SCReadOnlyWalker.m Sources/Analysis/{SCScanEngine,SCMetadataAnalyzer}.m Sources/Storage/SCStorage.m Sources/Execution/{SCTrashPlan,SCTrashDelete}.m)
xcrun --sdk macosx clang "${flags[@]}" "${sources[@]}" Tests/SCNativeBatchRestoreAcceptance.m \
  -framework Foundation -framework AppKit -framework CoreServices -framework SystemConfiguration -framework Security -framework CoreFoundation -lsqlite3 -o "$testbin"
codesign --force --sign - "$testapp"
"$testbin"
