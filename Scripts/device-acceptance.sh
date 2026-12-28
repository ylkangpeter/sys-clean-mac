#!/usr/bin/env bash
# Read-only packaged-app smoke check and explicit isolated synthetic CLI tests
# on a real system. No permissions are changed; no cleanup is performed.
set -euo pipefail
if [[ "$(uname -s)" != Darwin || "$(id -u)" = 0 ]]; then
  printf 'Run on macOS as the normal account.\n' >&2; exit 2
fi
cd "$(dirname "$0")/.."
app=${1:-build/SysCleanMac.app}
bin="$app/Contents/MacOS/SysCleanMac"
test -x "$bin"
printf '=== SysClean real-device smoke check ===\n'
sw_vers
uname -m
printf 'Commit: '
git rev-parse HEAD 2>/dev/null || printf 'No checkout; use binary checksum below.\n'
shasum -a 256 "$bin"
codesign --verify --strict "$app"
if command -v lipo >/dev/null; then lipo -archs "$bin"; fi
"$bin" --self-test --json
printf 'This verifies executable start and CLI parsing, not permission dialogs or live personal file cleanup.\n'
if [[ "${SYSCLEAN_DEVICE_SYNTHETIC_CLI:-}" == I_ACCEPT_ISOLATED_SYNTHETIC_CLI ]]; then
  python3 Tests/test-cli.py --binary "$bin"
fi
printf 'Remaining manual acceptance: first GUI launch; language and dark/light modes; keyboard and VoiceOver; permissions denied/granted; isolated disposable file review and recovery; disconnect/sleep/upgrade. Report each separately.\n'
