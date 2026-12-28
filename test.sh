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
 -DSC_TRASH_TESTING -DSC_I18N_TESTING -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/Execution -I Sources/UI -I Sources/App)
frameworks=(-framework Foundation -framework AppKit -framework CoreServices -framework SystemConfiguration -framework Security -framework OpenDirectory -framework QuartzCore -framework CoreFoundation -framework IOKit -framework ImageIO -framework CoreGraphics -lsqlite3)
core=Sources/Core/SCCore.m
policy=Sources/Safety/SCPathPolicy.m
walker=Sources/FileSystem/SCReadOnlyWalker.m
engine=Sources/Analysis/SCScanEngine.m
storage=Sources/Storage/SCStorage.m
trash=Sources/Execution/SCTrashPlan.m
metadata=Sources/Analysis/SCMetadataAnalyzer.m
management=Sources/Inspection/SCManagementInspector.m
# The two integrated UI/CLI paths share production modules. Build a test-only
# static archive once so dependencies of explicitly compiled fixture modules
# resolve without silently dropping one side of the merged implementation.
mkdir -p build/tests/objects
objects=()
while IFS= read -r module; do
    [[ "$module" == Sources/App/main.m ]] && continue
    obj="build/tests/objects/${module//\//_}.o"
    xcrun --sdk macosx clang "${flags[@]}" -c "$module" -o "$obj"
    objects+=("$obj")
done < <(find Sources -type f -name '*.m' | LC_ALL=C sort)
xcrun libtool -static -o build/tests/libSCFixtureModules.a "${objects[@]}"
failed_tests=()
failures=0
run_existing() {
    local name="$1"; shift
    if "build/tests/$name" "$@"; then
        :
    else
        local rc=$?
        printf '%s exited with status %d\n' "$name" "$rc" >&2
        failed_tests+=("$name runtime status=$rc $*")
        failures=$((failures+1))
    fi
}
run_test() {
    local name="$1"; shift
    printf '\n=== %s ===\n' "$name"
    if ! xcrun --sdk macosx clang "${flags[@]}" "$@" Sources/Core/SCLanguage.m Sources/Localization/SCLocalization.m build/tests/libSCFixtureModules.a "${frameworks[@]}" -o "build/tests/$name"; then
        failed_tests+=("$name compile")
        failures=$((failures+1))
        return
    fi
    if [[ "$name" == SCWindowTests && "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ARCH:-}" == X64 ]]; then
        SYSCLEAN_CAPTURE_PRIMARY=1 run_existing "$name"
    else
        run_existing "$name"
    fi
    if [[ "$name" == SCWindowTests ]]; then
        run_existing "$name" -SCLanguage en
        run_existing "$name" -SCLanguage zh
    fi
}
run_test SCCoreTests "$core" Tests/SCCoreTests.m
run_test SCPathPolicyTests "$core" "$policy" Tests/SCPathPolicyTests.m
run_test SCReadOnlyWalkerTests -DSC_WALKER_SYNTHETIC_TEST "$core" "$policy" "$walker" Tests/SCReadOnlyWalkerTests.m
run_test SCScanEngineTests "$metadata" "$core" "$policy" "$walker" "$storage" "$trash" Tests/SCScanEngineTests.m
run_test SCStorageTests -DSC_STORAGE_TESTING "$core" "$storage" Tests/SCStorageTests.m
run_test SCInspectionTests "$core" "$management" Tests/SCInspectionTests.m
run_test SCRulesTests "$metadata" "$core" "$storage" "$engine" Sources/Storage/SCRules.m Tests/SCRulesTests.m
run_test SCSnapshotTests Tests/SCSnapshotTests.m
run_test SCMigrationTests "$metadata" "$core" "$storage" "$engine" Tests/SCMigrationTests.m
extra=(Sources/Analysis/{SCDeveloper,SCIndex,SCSpecial}.m Sources/Execution/{SCTrashDelete,SCTrashManager}.m Sources/Inspection/SCApple.m)
run_test SCAutomationTests "$metadata" "$core" "$storage" "$engine" Tests/SCAutomationTests.m
run_test SCAppleTests "$metadata" "$core" "$storage" "$engine" Tests/SCAppleTests.m
run_test SCIndexTests "$metadata" "$core" "$storage" "$engine" Tests/SCIndexTests.m
run_test SCDeveloperResourcesTests -DSC_DEVELOPER_RESOURCE_TESTING Sources/Analysis/SCDeveloperResources.m Tests/SCDeveloperResourcesTests.m
run_test SCDeveloperTests "$metadata" "$core" "$storage" "$engine" Sources/Analysis/SCDeveloper.m Tests/SCDeveloperTests.m
run_test SCTrashDeleteTests "$metadata" "$core" "$storage" "$engine" Tests/SCTrashDeleteTests.m
run_test SCTrashManagerTests "$metadata" "$core" "$storage" "$engine" "${extra[@]}" Tests/SCTrashManagerTests.m
run_test SCCLITests Sources/Storage/SCRules.m Sources/Analysis/SCSnapshots.m "${extra[@]}" "$metadata" "$core" "$policy" "$walker" "$engine" "$storage" "$trash" "$management" Sources/Inspection/SCInspection.m Tests/SCCLITests.m
run_test SCWindowTests -framework Quartz Sources/Storage/SCRules.m Sources/Analysis/SCSnapshots.m "${extra[@]}" "$metadata" "$core" "$policy" "$walker" "$engine" "$storage" "$trash" "$management" Sources/Inspection/SCInspection.m Tests/SCWindowTests.m
run_test SCLocalizationTests Tests/SCLocalizationTests.m
run_test SCMetadataAnalyzerTests -DSC_METADATA_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$metadata" Tests/SCMetadataAnalyzerTests.m
run_test SCManagementInspectorTests "$core" "$management" Tests/SCManagementInspectorTests.m
run_test SCAppActionsTests "$core" "$management" "$storage" Sources/Inspection/SCInspection.m Sources/Inspection/SCAppActions.m Tests/SCAppActionsTests.m
run_test SCSystemStorageDiagnosticsTests "$core" Sources/Inspection/SCSystemStorageDiagnostics.m Tests/SCSystemStorageDiagnosticsTests.m
run_test SCExtraDiagnosticsTests "$core" Sources/Inspection/SCExtraDiagnostics.m Tests/SCExtraDiagnosticsTests.m
run_test SCVolumeSnapshotsTests "$core" Sources/Analysis/SCVolumeSnapshots.m Tests/SCVolumeSnapshotsTests.m
run_test SCDeveloperInventoryTests -DSC_METADATA_TESTING "$core" "$metadata" Sources/Analysis/SCDeveloperInventory.m Tests/SCDeveloperInventoryTests.m
run_test SCMigrationPlanTests -DSC_METADATA_TESTING "$core" "$metadata" Sources/Analysis/SCMigrationPlan.m Tests/SCMigrationPlanTests.m
run_test SCMigrationCopyTests -DSC_MIGRATION_COPY_TESTING "$core" Sources/Analysis/SCMigrationCopy.m Tests/SCMigrationCopyTests.m
run_test SCVolumeUsageTests Sources/Analysis/SCVolumeUsage.m Tests/SCVolumeUsageTests.m
run_test SCCustomRulesTests -DSC_METADATA_TESTING "$core" "$policy" "$walker" "$engine" "$metadata" "$storage" "$trash" Sources/Storage/SCCustomRules.m Tests/SCCustomRulesTests.m
run_test SCTrashPlanTests "$metadata" "$core" "$policy" "$walker" "$engine" "$storage" "$trash" Tests/SCTrashPlanTests.m
xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Werror -I Sources/Analysis Tests/SCVolumeMathTests.c -o build/tests/SCVolumeMathTests
build/tests/SCVolumeMathTests
if (( failures )); then
    printf 'FAILED: %s\n' "${failed_tests[@]}" >&2
    exit 1
fi
printf 'Passed all synthetic test executables.\n'
