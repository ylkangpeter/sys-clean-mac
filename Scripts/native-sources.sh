#!/usr/bin/env bash
# Shared source and framework list for application and native screenshot entry points.
# Run from repository root. Deliberately compile only tracked project source areas;
# test-only fixtures live under Tests and are excluded.
SC_NATIVE_FLAGS=(-arch x86_64 -mmacosx-version-min=10.15 -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra
 -I Sources/Localization -I Sources/Core -I Sources/Safety -I Sources/FileSystem -I Sources/Analysis -I Sources/Inspection -I Sources/Storage -I Sources/UI -I Sources/Execution)
SC_NATIVE_FRAMEWORKS=(-framework Foundation -framework AppKit -framework CoreServices -framework CoreFoundation -framework CoreGraphics -framework QuartzCore -framework Security -framework SystemConfiguration -framework OpenDirectory -framework Quartz -framework ImageIO -framework IOKit -lsqlite3)
SC_NATIVE_MODULES=()
while IFS= read -r file; do
  case "$file" in
    Sources/App/main.m|Sources/UI/SCStorageWindowController.m) ;;
    *) SC_NATIVE_MODULES+=("$file");;
  esac
done < <(find Sources -type f -name '*.m' -print | LC_ALL=C sort)
