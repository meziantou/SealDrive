#!/bin/sh
# Builds macos/build/SealDrive.app, signed with the Hardened Runtime: other processes of the user can neither read its
# memory (the vaults' keys) nor load a library into it. `swift run` and `swift build` give no such protection.
#
# Needs no Apple Developer account: the signature is ad hoc by default. Touch ID and the Finder integration are not
# available then, as they need entitlements that only a developer identity can have (macos/README.md).
#
#   macos/build-app.sh                           ad hoc signature
#   CODESIGN_IDENTITY="..." macos/build-app.sh   signed with this identity of the keychain
set -eu
cd "$(dirname "$0")"

identity="${CODESIGN_IDENTITY:--}"
app="build/SealDrive.app"
exe="$app/Contents/MacOS/SealDriveApp"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' ../Cargo.toml | head -n 1)"

./build-core.sh
# SwiftPM says in the executable that it was built with the SDK of the minimum macOS version: macOS then gives the app the
# old behaviors of SwiftUI, among them drags that Finder can't take files from. Say the real one, as Xcode does.
sdk="$(xcrun --sdk macosx --show-sdk-version)"
swift build -c release --product SealDriveApp \
    -Xlinker -platform_version -Xlinker macos -Xlinker 15.0 -Xlinker "$sdk"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp AppIcon.icns "$app/Contents/Resources/"
cp "$(swift build -c release --show-bin-path)/SealDriveApp" "$exe"
cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>net.meziantou.sealdrive</string>
    <key>CFBundleName</key><string>SealDrive</string>
    <key>CFBundleExecutable</key><string>SealDriveApp</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>$version</string>
    <key>LSMinimumSystemVersion</key><string>15.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>UTExportedTypeDeclarations</key>
    <array><dict>
        <key>UTTypeIdentifier</key><string>net.meziantou.sealdrive.item</string>
        <key>UTTypeDescription</key><string>SealDrive item</string>
        <key>UTTypeConformsTo</key><array><string>public.data</string></array>
    </dict></array>
</dict>
</plist>
EOF
plutil -lint -s "$app/Contents/Info.plist"

# No entitlements: each of them could only weaken the Hardened Runtime (get-task-allow, disable-library-validation...).
codesign --force --options runtime --sign "$identity" "$app"

# The protection is lost silently: check it.
fail() { echo "error: $*" >&2; rm -rf "$app"; exit 1; }
codesign --verify --strict "$app" || fail "invalid signature"
signature="$(codesign --display --verbose --entitlements - "$app" 2>&1)"
echo "$signature" | grep -Eq '^CodeDirectory .*flags=[^ ]*[(,]runtime[,)]' || fail "the Hardened Runtime is off"
if echo "$signature" | grep -q 'com\.apple\.security\.'; then fail "unexpected entitlements"; fi
otool -l "$exe" | grep -Eq "^ +sdk $sdk\$" || fail "not marked as built with the SDK $sdk"
libraries="$(otool -L "$exe" | tail -n +2 | grep -Ev '^[[:space:]]+(/usr/lib/|/System/)' || true)"
[ -z "$libraries" ] || fail "libraries outside of the system: $libraries"

echo "Built macos/$app"
