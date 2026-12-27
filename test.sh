#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
  printf 'Tests require macOS and Apple Clang.\n' >&2
  exit 1
fi
if [[ "$(id -u)" = 0 ]]; then printf 'Do not run as root.\n' >&2; exit 1; fi
mkdir -p build/tests
flags=(-arch x86_64 -mmacosx-version-min=10.15 -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra -O0 -g
 -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/Execution)
frameworks=(-framework Foundation -framework AppKit -framework CoreServices)
core=Sources/Core/SCCore.m
policy=Sources/Safety/SCPathPolicy.m
walker=Sources/FileSystem/SCReadOnlyWalker.m
engine=Sources/Analysis/SCScanEngine.m
storage=Sources/Storage/SCStorage.m
trash=Sources/Execution/SCTrashPlan.m
run_test() {
    local name="$1"; shift
    xcrun --sdk macosx clang "${flags[@]}" "$@" "${frameworks[@]}" -o "build/tests/$name"
    "build/tests/$name"
}
run_test SCCoreTests "$core" Tests/SCCoreTests.m
run_test SCPathPolicyTests "$core" "$policy" Tests/SCPathPolicyTests.m
run_test SCReadOnlyWalkerTests -DSC_WALKER_SYNTHETIC_TEST "$core" "$policy" "$walker" Tests/SCReadOnlyWalkerTests.m
run_test SCScanEngineTests "$core" "$policy" "$walker" "$storage" Tests/SCScanEngineTests.m
run_test SCInspectionTests "$core" Tests/SCInspectionTests.m
run_test SCTrashPlanTests -DSC_TRASH_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$trash" Tests/SCTrashPlanTests.m
printf 'Passed all synthetic test executables.\n'
