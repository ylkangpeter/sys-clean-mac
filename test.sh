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
 -DSC_I18N_TESTING -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/Execution)
source Scripts/native-sources.sh
frameworks=("${SC_NATIVE_FRAMEWORKS[@]}")
core=Sources/Core/SCCore.m
i18n=Sources/Localization/SCLocalization.m
policy=Sources/Safety/SCPathPolicy.m
walker=Sources/FileSystem/SCReadOnlyWalker.m
engine=Sources/Analysis/SCScanEngine.m
metadata=Sources/Analysis/SCMetadataAnalyzer.m
management=Sources/Inspection/SCManagementInspector.m
storage=Sources/Storage/SCStorage.m
trash=Sources/Execution/SCTrashPlan.m
run_test() {
    local name="$1"; shift
    xcrun --sdk macosx clang "${flags[@]}" "$i18n" "$@" "${frameworks[@]}" -o "build/tests/$name"
    "build/tests/$name"
}
run_test SCLocalizationTests Tests/SCLocalizationTests.m
run_test SCCoreTests "$core" Tests/SCCoreTests.m
run_test SCPathPolicyTests "$core" "$policy" Tests/SCPathPolicyTests.m
run_test SCReadOnlyWalkerTests -DSC_WALKER_SYNTHETIC_TEST "$core" "$policy" "$walker" Tests/SCReadOnlyWalkerTests.m
run_test SCScanEngineTests "$core" "$policy" "$walker" "$storage" Tests/SCScanEngineTests.m
run_test SCInspectionTests "$core" "$management" Tests/SCInspectionTests.m
run_test SCMetadataAnalyzerTests -DSC_METADATA_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$metadata" Tests/SCMetadataAnalyzerTests.m
run_test SCManagementInspectorTests "$core" "$management" Tests/SCManagementInspectorTests.m
run_test SCAppActionsTests "$core" "$management" "$storage" Sources/Inspection/SCInspection.m Sources/Inspection/SCAppActions.m Tests/SCAppActionsTests.m
run_test SCSystemStorageDiagnosticsTests "$core" Sources/Inspection/SCSystemStorageDiagnostics.m Tests/SCSystemStorageDiagnosticsTests.m
run_test SCExtraDiagnosticsTests "$core" Sources/Inspection/SCExtraDiagnostics.m Tests/SCExtraDiagnosticsTests.m
run_test SCStorageTests -DSC_STORAGE_TESTING "$storage" Tests/SCStorageTests.m
run_test SCVolumeSnapshotsTests "$core" Sources/Analysis/SCVolumeSnapshots.m Tests/SCVolumeSnapshotsTests.m
run_test SCDeveloperInventoryTests -DSC_METADATA_TESTING "$core" "$metadata" Sources/Analysis/SCDeveloperInventory.m Tests/SCDeveloperInventoryTests.m
run_test SCMigrationPlanTests -DSC_METADATA_TESTING "$core" "$metadata" Sources/Analysis/SCMigrationPlan.m Tests/SCMigrationPlanTests.m
run_test SCMigrationCopyTests -DSC_MIGRATION_COPY_TESTING "$core" Sources/Analysis/SCMigrationCopy.m Tests/SCMigrationCopyTests.m
run_test SCVolumeUsageTests Sources/Analysis/SCVolumeUsage.m Tests/SCVolumeUsageTests.m
xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Werror -I Sources/Analysis Tests/SCVolumeMathTests.c -o build/tests/SCVolumeMathTests
build/tests/SCVolumeMathTests
run_test SCTrashPlanTests -DSC_TRASH_TESTING -DSC_METADATA_TESTING "$core" "$policy" "$walker" "$engine" "$storage" "$metadata" "$trash" Tests/SCTrashPlanTests.m
run_test SCCustomRulesTests -DSC_METADATA_TESTING "$core" "$policy" "$walker" "$engine" "$metadata" "$storage" "$trash" Sources/Storage/SCCustomRules.m Tests/SCCustomRulesTests.m
printf 'Passed all synthetic test executables.\n'
