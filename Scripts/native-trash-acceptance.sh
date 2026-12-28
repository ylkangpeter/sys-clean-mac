#!/usr/bin/env bash
# Only a disposable GitHub-hosted macOS Intel job can opt into this separate
# native Trash API acceptance test. Never called by normal build/test.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${SYSCLEAN_CI_NATIVE_TRASH:-}" != I_ACCEPT_DISPOSABLE_SYNTHETIC_TRASH ||
      "${GITHUB_ACTIONS:-}" != true || "${RUNNER_ENVIRONMENT:-}" != github-hosted ||
      "${RUNNER_OS:-}" != macOS || "${RUNNER_ARCH:-}" != X64 ||
      "$(uname -s)" != Darwin || "$(uname -m)" != x86_64 || "$(id -u)" = 0 ]]; then
  printf 'Native Trash acceptance is opt-in for a disposable GitHub-hosted Intel Mac runner only.\n' >&2
  exit 1
fi
mkdir -p build/tests
xcrun --sdk macosx clang -arch x86_64 -mmacosx-version-min=10.15 -fobjc-arc \
  -Werror=unguarded-availability-new -Wall -Wextra Tests/SCNativeTrashAcceptance.m \
  -framework Foundation -o build/tests/SCNativeTrashAcceptance
build/tests/SCNativeTrashAcceptance
