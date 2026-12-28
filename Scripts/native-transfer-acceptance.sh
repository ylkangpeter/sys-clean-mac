#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)" == Darwin && "$(id -u)" != 0 ]]
[[ "${SYSCLEAN_CI_NATIVE_TRANSFER:-}" == I_ACCEPT_DISPOSABLE_SYNTHETIC_TRANSFER ]] || {
  echo 'Requires explicit disposable macOS runner synthetic-test opt-in.' >&2; exit 2;
}
root="$(mktemp -d "${TMPDIR:-/private/tmp}/sysclean-transfer.XXXXXXXX")"
root="$(cd "$root" && pwd -P)"
chmod 700 "$root"
mkdir -m 700 "$root/source" "$root/volume"
# The outer fixture remains 0700; the seed volume root only needs traversal.
mkdir -m 755 "$root/seed"
mkdir -m 700 "$root/seed/target"
image="$root/transfer.dmg"
# Seed an ordinary user-owned private target instead of assuming that the
# topmost newly formatted APFS directory is writable with ownership enabled.
# With an explicit source folder -format UDRW is valid (unlike a blank image).
# The seed tree contains only the newly generated empty target directory.
hdiutil create -size 128m -fs APFS -volname SysCleanSyntheticTransfer -srcfolder "$root/seed" -format UDRW "$image"
hdiutil attach -plist -owners on -nobrowse -noautoopen -mountpoint "$root/volume" "$image" > "$root/attach.plist"
device="$(python3 - "$root/attach.plist" "$root/volume" <<'PY'
import plistlib, sys
obj=plistlib.load(open(sys.argv[1],"rb"))
matches=[x["dev-entry"] for x in obj["system-entities"] if x.get("mount-point")==sys.argv[2]]
assert len(matches)==1 and matches[0].startswith("/dev/disk")
print(matches[0])
PY
)"
detach(){
  # This process attached the image under this newly created fixture. Verify
  # attachment correspondence again and never force detach a substituted disk.
  if hdiutil info -plist | python3 -c 'import plistlib,sys; d=plistlib.loads(sys.stdin.buffer.read()); image,device,mount=sys.argv[1:]; assert any(x.get("image-path")==image and any(y.get("dev-entry")==device and y.get("mount-point")==mount for y in x.get("system-entities",[])) for x in d.get("images",[]))' "$image" "$device" "$root/volume"; then
    hdiutil detach "$root/volume" || true
  else
    echo "Attachment binding indeterminate; no automatic detach: $root" >&2
  fi
}
trap detach EXIT
# Verify this is the exact mounted synthetic image, not the underlying
# mountpoint or an unrelated volume. No real disks are used.
diskutil info -plist "$root/volume" | python3 -c 'import plistlib,sys; d=plistlib.loads(sys.stdin.buffer.read()); assert d.get("DeviceNode")==sys.argv[1] and d.get("MountPoint")==sys.argv[2] and d.get("VolumeName")=="SysCleanSyntheticTransfer"' "$device" "$root/volume"
[[ "$(stat -f '%d' "$root/source")" != "$(stat -f '%d' "$root/volume")" ]]
# A copied seed must actually retain ownership and private mode. Never
# change mount ownership policy or elevate privileges to make it pass.
[[ -d "$root/volume/target" && ! -L "$root/volume/target" ]]
[[ "$(stat -f '%u' "$root/volume/target")" == "$(id -u)" && "$(stat -f '%Lp' "$root/volume/target")" == 700 ]]
[[ "$(stat -f '%d' "$root/volume/target")" == "$(stat -f '%d' "$root/volume")" ]]
arch="$(uname -m)"
min=10.15
[[ "$arch" == arm64 ]] && min=11.0
xcrun --sdk macosx clang -target "$arch-apple-macos$min" -fobjc-arc -fblocks -Werror=unguarded-availability-new -Wall -Wextra -I Sources/Execution Tests/SCTransferMetadataTests.m -framework Foundation -o "$root/transfer-test"
"$root/transfer-test" "$root/source" "$root/volume/target"
echo "Synthetic source/image retained in disposable runner: $root"
