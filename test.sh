#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
  printf 'Tests require macOS and Apple Clang.\n' >&2
  exit 1
fi
if [[ "$(id -u)" = 0 ]]; then printf 'Do not run as root.\n' >&2; exit 1; fi
mkdir -p build/tests
arch=$(uname -m)
min=10.15
if [[ $arch == arm64 ]]; then min=11.0; fi
flags=(-target "$arch-apple-macos$min" -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra -O0 -g
 -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/Execution)
frameworks=(-framework Foundation -framework AppKit -framework CoreServices -framework SystemConfiguration -framework Security -framework IOKit -framework ImageIO -framework CoreGraphics -lsqlite3)
core=Sources/Core/SCCore.m
policy=Sources/Safety/SCPathPolicy.m
walker=Sources/FileSystem/SCReadOnlyWalker.m
engine=Sources/Analysis/SCScanEngine.m
storage=Sources/Storage/SCStorage.m
trash=Sources/Execution/SCTrashPlan.m
run_test() {
    local name="$1"; shift
    xcrun --sdk macosx clang "${flags[@]}" "$@" Sources/Core/SCLanguage.m "${frameworks[@]}" -o "build/tests/$name"
    "build/tests/$name"
}
run_test SCCoreTests "$core" Tests/SCCoreTests.m
run_test SCPathPolicyTests "$core" "$policy" Tests/SCPathPolicyTests.m
run_test SCReadOnlyWalkerTests -DSC_WALKER_SYNTHETIC_TEST "$core" "$policy" "$walker" Tests/SCReadOnlyWalkerTests.m
run_test SCScanEngineTests -DSC_TRASH_TESTING "$core" "$policy" "$walker" "$storage" "$trash" Tests/SCScanEngineTests.m
run_test SCStorageTests -DSC_STORAGE_TESTING "$core" "$storage" Tests/SCStorageTests.m
run_test SCInspectionTests "$core" Tests/SCInspectionTests.m
run_test SCRulesTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Sources/Storage/SCRules.m Tests/SCRulesTests.m
run_test SCSnapshotTests Tests/SCSnapshotTests.m
run_test SCMigrationTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Tests/SCMigrationTests.m
extra=(Sources/Analysis/{SCDeveloper,SCIndex,SCSpecial}.m Sources/Execution/{SCTrashDelete,SCTrashManager}.m Sources/Inspection/SCApple.m)
run_test SCAutomationTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Tests/SCAutomationTests.m
run_test SCAppleTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Tests/SCAppleTests.m
run_test SCIndexTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Tests/SCIndexTests.m
run_test SCDeveloperTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Sources/Analysis/SCDeveloper.m Tests/SCDeveloperTests.m
run_test SCTrashDeleteTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" Tests/SCTrashDeleteTests.m
run_test SCTrashManagerTests -DSC_TRASH_TESTING "$core" "$storage" "$engine" "${extra[@]}" Tests/SCTrashManagerTests.m
run_test SCCLITests Sources/Storage/SCRules.m Sources/Analysis/SCSnapshots.m "${extra[@]}" -DSC_TRASH_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$trash" Sources/Inspection/SCInspection.m Tests/SCCLITests.m
run_test SCWindowTests -framework Quartz Sources/Storage/SCRules.m Sources/Analysis/SCSnapshots.m "${extra[@]}" -DSC_TRASH_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$trash" Sources/Inspection/SCInspection.m Tests/SCWindowTests.m
    "build/tests/SCWindowTests" -SCLanguage en
    "build/tests/SCWindowTests" -SCLanguage zh
run_test SCTrashPlanTests -DSC_TRASH_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$trash" Tests/SCTrashPlanTests.m
printf 'Passed all synthetic test executables.\n'
