#!/usr/bin/env bash
# Test branching and failed-release isolation with inert tools. No Apple services.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
cp package.sh "$root/"
cd "$root"
mkdir -p tools build/SysCleanMac.app/Contents/MacOS
printf 'universal\n' >build/SysCleanMac.app/Contents/MacOS/SysCleanMac
chmod 755 build/SysCleanMac.app/Contents/MacOS/SysCleanMac
export PATH="$root/tools:$PATH" LOG="$root/commands"
cat >tools/inert <<'SH'
#!/usr/bin/env bash
set -eu
tool=${0##*/}
printf '%s %s\n' "$tool" "$*" >>"$LOG"
case "$tool" in
  uname) echo Darwin ;;
  lipo)
    if [[ $1 == -archs ]]; then cat "$2"
    elif [[ $2 == -thin ]]; then echo "$3" >"$5"
    else [[ $2 == -verify_arch && $3 == x86_64 && $4 == arm64 && -f $1 ]]; fi ;;
  ditto)
    if [[ $1 == -c ]]; then cp "$4/Contents/MacOS/SysCleanMac" "$5"
    elif [[ $1 == -x ]]; then
      mkdir -p "$4/SysCleanMac.app/Contents/MacOS"
      cp "$3" "$4/SysCleanMac.app/Contents/MacOS/SysCleanMac"
    else cp -R "$1" "$2"; fi ;;
  hdiutil)
    if [[ $1 == create ]]; then echo image >"${!#}"; else test -s "$2"; fi ;;
  xcrun)
    if [[ $1 == notarytool && ${REJECT:-0} == 1 ]]; then exit 1; fi ;;
  codesign|spctl) ;;
  *) exit 90 ;;
esac
SH
chmod +x tools/inert
for tool in uname lipo ditto hdiutil xcrun codesign spctl; do ln -s inert "tools/$tool"; done
unset SYSCLEAN_SIGN_IDENTITY SYSCLEAN_NOTARY_PROFILE REJECT
bash package.sh
! grep -E 'notarytool|stapler|--timestamp' "$LOG" || exit 1
grep -qx arm64 build/SysCleanMac-arm64.zip
grep -qx x86_64 build/SysCleanMac-intel.zip
grep -qx universal build/SysCleanMac.zip
if bash package.sh --release 2>/dev/null; then exit 1; fi
export SYSCLEAN_SIGN_IDENTITY='Developer ID Application: Test Fixture' SYSCLEAN_NOTARY_PROFILE=fixture
echo preserved >build/SysCleanMac.zip
if REJECT=1 bash package.sh --release; then exit 1; fi
grep -qx preserved build/SysCleanMac.zip
: >"$LOG"
bash package.sh --release
[[ $(grep -c '^xcrun notarytool submit ' "$LOG") == 4 ]]
[[ $(grep -c '^xcrun stapler validate ' "$LOG") == 4 ]]
[[ $(grep -c '^spctl --assess ' "$LOG") == 4 ]]
(cd build && shasum -a 256 -c checksums.txt)
