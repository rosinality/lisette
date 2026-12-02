#!/usr/bin/env bash
# Build target/Lisette.app with the icon baked in, signed with this Mac's
# Apple Development identity and the hardened runtime.
#
#   scripts/make-bundle.sh [--install]
#
# The icon files are prebuilt by scripts/make-icon.sh. `--install` replaces
# /Applications/Lisette.app (an older lowercase lisette.app too: the same
# path on a case-insensitive volume) and refreshes Launch Services and the
# Dock.
# The app links only system libraries, so nothing else is bundled.
#
# The signature's team is what Charlotte checks (both ways) before it talks
# to Lisette, so an ad-hoc build cannot be reached from Charlotte. Set
# LISETTE_SIGN_IDENTITY to choose an identity (a name or SHA-1 hash);
# LISETTE_SIGN_IDENTITY=- signs ad hoc. A new signature changes the app's
# designated requirement: macOS asks once more before giving Lisette its
# Keychain items.
set -euo pipefail
cd "$(dirname "$0")/.."
INSTALL=0
for a in "$@"; do
  case "$a" in
    --install) INSTALL=1 ;;
    *) echo "unknown argument: $a" >&2; exit 2 ;;
  esac
done
# The name people see is capitalized; the bundle id (the app's identity for
# the Keychain, Touch ID and privacy settings) stays as it always was.
APP_NAME=Lisette BIN=lisette-app BUNDLE_ID=com.lisette.app
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
ICON=assets/icon
for f in Assets.car lisette.icns; do
  [ -f "$ICON/$f" ] || { echo "missing $ICON/$f: run scripts/make-icon.sh" >&2; exit 1; }
done

# The icons are SVG: only a dev-dependency (nsh-testing) turns on nsh-core's
# svg feature for the tests, so check the app's own build has it.
if ! cargo tree -p "$BIN" -e normal,features -i nsh-core 2>/dev/null | grep -q 'nsh-core feature "svg"'; then
  echo "nsh-core is built without its svg feature: the icons would not show" >&2
  exit 1
fi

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
IDENTITY="${LISETTE_SIGN_IDENTITY:-$(security find-identity -v -p codesigning \
  | awk '/"Apple Development: / && !found { print $2; found = 1 }')}"
if [ -z "$IDENTITY" ]; then
  echo "no Apple Development identity in the keychain; set LISETTE_SIGN_IDENTITY (- for ad hoc)" >&2
  exit 1
fi
if [ "$IDENTITY" = "-" ]; then
  echo "==> Signing ad hoc (Charlotte will not connect)"
  codesign --force --sign - --identifier "$BUNDLE_ID" "$APP"
else
  echo "==> Signing with $IDENTITY (hardened runtime)"
  codesign --force --sign "$IDENTITY" --identifier "$BUNDLE_ID" --options runtime --timestamp=none "$APP"
fi
codesign --verify --strict --verbose=1 "$APP"
touch "$APP"
echo "==> Done: $APP"

if [ "$INSTALL" = 1 ]; then
  DEST="/Applications/$APP_NAME.app"
  # Case-insensitive: an older /Applications/lisette.app is this path too.
  if pgrep -qif "$DEST/Contents/MacOS/$APP_NAME"; then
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
