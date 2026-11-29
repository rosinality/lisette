#!/usr/bin/env bash
# Build target/lisette.app with the icon baked in, ad-hoc signed.
#
#   scripts/make-bundle.sh [--install]
#
# The icon files are prebuilt by scripts/make-icon.sh. `--install` replaces
# /Applications/lisette.app and refreshes Launch Services and the Dock.
# The app links only system libraries, so nothing else is bundled.
set -euo pipefail
cd "$(dirname "$0")/.."
INSTALL=0
for a in "$@"; do
  case "$a" in
    --install) INSTALL=1 ;;
    *) echo "unknown argument: $a" >&2; exit 2 ;;
  esac
done
APP_NAME=lisette BIN=lisette-app BUNDLE_ID=com.lisette.app
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
ICON=assets/icon
for f in Assets.car lisette.icns; do
  [ -f "$ICON/$f" ] || { echo "missing $ICON/$f: run scripts/make-icon.sh" >&2; exit 1; }
done

echo "==> Building $BIN (release)"
cargo build --release -p lisette-app

APP="target/$APP_NAME.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "target/release/$BIN" "$APP/Contents/MacOS/$APP_NAME"
cp "$ICON/lisette.icns" "$ICON/Assets.car" "$APP/Contents/Resources/"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>$APP_NAME</string>
    <key>CFBundleDisplayName</key><string>$APP_NAME</string>
    <key>CFBundleExecutable</key><string>$APP_NAME</string>
    <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
    <key>CFBundleIconFile</key><string>lisette</string>
    <key>CFBundleIconName</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundleVersion</key><string>$VERSION</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
codesign --force --sign - "$APP"
touch "$APP"
echo "==> Done: $APP"

if [ "$INSTALL" = 1 ]; then
  DEST="/Applications/$APP_NAME.app"
  if pgrep -qf "$DEST/Contents/MacOS/$APP_NAME"; then
    echo "    $APP_NAME is running from $DEST: quit it, then rerun with --install" >&2
    exit 1
  fi
  echo "==> Installing to $DEST"
  rm -rf "$DEST"
  ditto "$APP" "$DEST"
  touch "$DEST"
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$DEST"
  killall Dock 2>/dev/null || true
  echo "    Run with: open \"$DEST\""
else
  echo "    Run with: open \"$APP\" (or rerun with --install)"
fi
