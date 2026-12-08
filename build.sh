#!/bin/bash
# Builds "dist/Advanced IP Scanner.app".
set -euo pipefail
cd "$(dirname "$0")"

swift build -c release --product SubnetScanner
BIN="$(swift build -c release --show-bin-path)"
APP="dist/Advanced IP Scanner.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/SubnetScanner" "$APP/Contents/MacOS/"
cp Info.plist "$APP/Contents/"
swift make-icon.swift .build/AppIcon.iconset
iconutil -c icns .build/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns"
codesign --force --sign - "$APP"
echo "Built $APP"
