#!/bin/sh
set -eu
cd "$(dirname "$0")"
APP="build/SysCleanMac.app"
mkdir -p "$APP/Contents/MacOS"
xcrun clang -arch x86_64 -mmacosx-version-min=10.12 -fobjc-arc -fblocks -O2 -framework Cocoa main.m -o "$APP/Contents/MacOS/SysCleanMac"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleName</key><string>SysClean Mac</string><key>CFBundleIdentifier</key><string>org.sysclean.mac</string><key>CFBundleExecutable</key><string>SysCleanMac</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleVersion</key><string>0.1</string><key>CFBundleShortVersionString</key><string>0.1</string><key>LSMinimumSystemVersion</key><string>10.12</string><key>NSHighResolutionCapable</key><true/></dict></plist>
PLIST
echo "Built $APP"
