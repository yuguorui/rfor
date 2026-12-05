#!/usr/bin/env bash
set -euo pipefail

# Public macOS Developer ID release pipeline for RforApp.app:
#   1. Auto-discovers Developer ID signing identity (Keychain) & Provisioning Profiles
#      (~/Library/Developer/Xcode/UserData/Provisioning Profiles/) unless overridden
#   2. Builds signed Hardened Runtime app bundle (Universal arm64 + x86_64 by default)
#   3. Packages drag-to-Applications .dmg and signs it
#   4. Submits to Apple Notarization (notarytool keychain profile) & staples ticket
#   5. Verifies with stapler + spctl

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/target/macos-ne}"

export RFOR_APP_NAME="${RFOR_APP_NAME:-rfor}"
export RFOR_TEAM_ID="${RFOR_TEAM_ID:-A5N6H2WBUU}"
export RFOR_APP_ID="${RFOR_APP_ID:-yuguorui.RforApp}"
export RFOR_EXT_ID="${RFOR_EXT_ID:-${RFOR_APP_ID}.RforExtension}"
export RFOR_VERSION="${RFOR_VERSION:-0.7.1}"
export RFOR_BUILD_NUMBER="${RFOR_BUILD_NUMBER:-23}"
export RFOR_UNIVERSAL="${RFOR_UNIVERSAL:-1}"
export RFOR_NOTARY_PROFILE="${RFOR_NOTARY_PROFILE:-rfor-notary}"
export RFOR_LOCAL_DEV_SIGN="0"

if [ -z "${RFOR_SIGN_IDENTITY:-}" ]; then
  RFOR_SIGN_IDENTITY="$(security find-identity -v -p codesigning | sed -n "s/.*\"\(Developer ID Application:.*(${RFOR_TEAM_ID})\)\".*/\1/p" | head -n 1)"
  if [ -z "$RFOR_SIGN_IDENTITY" ]; then
    echo "ERROR: No 'Developer ID Application: ... (${RFOR_TEAM_ID})' identity found in Keychain." >&2
    exit 1
  fi
fi
export RFOR_SIGN_IDENTITY

find_devid_profile() {
  local expected_app_id="$1"
  local require_sysext_install="${2:-0}"
  python3 - "$RFOR_TEAM_ID" "$expected_app_id" "$require_sysext_install" <<'PY'
import datetime, glob, os, plistlib, sys
team_id, app_id, req_install = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
target_id = f"{team_id}.{app_id}"
now = datetime.datetime.now(datetime.timezone.utc)
dirs = [
    os.path.expanduser("~/Library/Developer/Xcode/UserData/Provisioning Profiles"),
    os.path.expanduser("~/Library/MobileDevice/Provisioning Profiles"),
]
matches = []
for d in dirs:
    for path in glob.glob(os.path.join(d, "*.provisionprofile")):
        try:
            raw = open(path, "rb").read()
            start = raw.index(b"<?xml")
            end = raw.index(b"</plist>") + len(b"</plist>")
            pl = plistlib.loads(raw[start:end])
            exp = pl.get("ExpirationDate")
            if not isinstance(exp, datetime.datetime):
                continue
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=datetime.timezone.utc)
            if exp <= now:
                continue
            if pl.get("ProvisionsAllDevices") is not True:
                continue
            ents = pl.get("Entitlements", {})
            if ents.get("com.apple.application-identifier") != target_id:
                continue
            netext = ents.get("com.apple.developer.networking.networkextension") or []
            if "app-proxy-provider-systemextension" not in netext:
                continue
            if req_install and ents.get("com.apple.developer.system-extension.install") is not True:
                continue
            matches.append((exp, path))
        except Exception:
            continue
if matches:
    matches.sort(key=lambda x: x[0], reverse=True)
    print(matches[0][1])
PY
}

if [ -z "${RFOR_APP_PROFILE:-}" ]; then
  RFOR_APP_PROFILE="$(find_devid_profile "$RFOR_APP_ID" 1)"
fi
if [ -z "${RFOR_EXT_PROFILE:-}" ]; then
  RFOR_EXT_PROFILE="$(find_devid_profile "$RFOR_EXT_ID" 0)"
fi
export RFOR_APP_PROFILE RFOR_EXT_PROFILE

validate_profile() {
  local label="$1"
  local profile_path="$2"
  local expected_app_id="$3"
  local require_sysext_install="$4"

  if [ -z "$profile_path" ] || [ ! -f "$profile_path" ]; then
    echo "ERROR: $label Developer ID provisioning profile not found for ${RFOR_TEAM_ID}.${expected_app_id}." >&2
    echo "Place it in ~/Library/Developer/Xcode/UserData/Provisioning Profiles/ or set RFOR_APP_PROFILE / RFOR_EXT_PROFILE." >&2
    exit 1
  fi

  local decoded
  decoded="$(security cms -D -i "$profile_path")"

  python3 -c '
import datetime, plistlib, sys
label, team_id, app_id, req_install = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
pl = plistlib.loads(sys.stdin.buffer.read())
now = datetime.datetime.now(datetime.timezone.utc)
exp = pl.get("ExpirationDate")
if not isinstance(exp, datetime.datetime):
    sys.exit(f"ERROR: {label} profile missing ExpirationDate")
if exp.tzinfo is None:
    exp = exp.replace(tzinfo=datetime.timezone.utc)
if exp <= now:
    sys.exit(f"ERROR: {label} profile is expired ({exp.isoformat()})")
if pl.get("ProvisionsAllDevices") is not True:
    sys.exit(f"ERROR: {label} profile is not a Developer ID (ProvisionsAllDevices=true) profile")
ents = pl.get("Entitlements") or {}
expected_id = f"{team_id}.{app_id}"
if ents.get("com.apple.application-identifier") != expected_id:
    sys.exit(f"ERROR: {label} profile application-identifier mismatch (expected {expected_id})")
netext = ents.get("com.apple.developer.networking.networkextension") or []
if "app-proxy-provider-systemextension" not in netext:
    sys.exit(f"ERROR: {label} profile missing '\''app-proxy-provider-systemextension'\'' entitlement")
if req_install and ents.get("com.apple.developer.system-extension.install") is not True:
    sys.exit(f"ERROR: {label} profile missing '\''com.apple.developer.system-extension.install=true'\'' entitlement")
' "$label" "$RFOR_TEAM_ID" "$expected_app_id" "$require_sysext_install" <<<"$decoded"

  echo "Profile OK ($label): ${RFOR_TEAM_ID}.${expected_app_id} ($(basename "$profile_path"))"
}

echo "=== 1/5 Validating Signing Identity & Provisioning Profiles ==="
echo "Signing Identity: $RFOR_SIGN_IDENTITY"
echo "Notary Profile:   $RFOR_NOTARY_PROFILE"
validate_profile "Host App" "$RFOR_APP_PROFILE" "$RFOR_APP_ID" "1"
validate_profile "System Extension" "$RFOR_EXT_PROFILE" "$RFOR_EXT_ID" "0"

echo "=== 2/5 Building & Signing ${RFOR_APP_NAME}.app (Universal=$RFOR_UNIVERSAL) ==="
bash "$SCRIPT_DIR/build.sh" "$OUT_DIR"

APP_BUNDLE="$OUT_DIR/${RFOR_APP_NAME}.app"
ARCH_TAG="$( [ "$RFOR_UNIVERSAL" = "1" ] && echo "universal" || uname -m )"
DMG_NAME="${RFOR_APP_NAME}-${RFOR_VERSION}-macos-${ARCH_TAG}.dmg"
DMG_PATH="$OUT_DIR/$DMG_NAME"
DMG_STAGING="$OUT_DIR/dmg-staging"

echo "=== 3/5 Packaging $DMG_NAME ==="
rm -rf "$DMG_STAGING" "$DMG_PATH"
mkdir -p "$DMG_STAGING"
cp -R "$APP_BUNDLE" "$DMG_STAGING/${RFOR_APP_NAME}.app"
ln -s /Applications "$DMG_STAGING/Applications"

hdiutil create \
  -volname "$RFOR_APP_NAME" \
  -srcfolder "$DMG_STAGING" \
  -ov \
  -format UDZO \
  "$DMG_PATH" >/dev/null

rm -rf "$DMG_STAGING"

DMG_SIGN_FLAGS=(--force --sign "$RFOR_SIGN_IDENTITY" --timestamp)
if [ -n "${RFOR_SIGN_KEYCHAIN:-}" ]; then
  DMG_SIGN_FLAGS+=(--keychain "$RFOR_SIGN_KEYCHAIN")
fi
codesign "${DMG_SIGN_FLAGS[@]}" "$DMG_PATH"

echo "=== 4/5 Submitting to Apple Notarization (notarytool) ==="
xcrun notarytool submit "$DMG_PATH" \
  --keychain-profile "$RFOR_NOTARY_PROFILE" \
  --wait

echo "=== 5/5 Stapling & Gatekeeper Verification ==="
xcrun stapler staple "$DMG_PATH"
xcrun stapler validate "$DMG_PATH"

# Also staple the standalone .app bundle (notarytool notarized it inside the DMG)
xcrun stapler staple "$APP_BUNDLE"
xcrun stapler validate "$APP_BUNDLE"

spctl --assess --type execute -vv "$APP_BUNDLE"
spctl --assess --type open --context context:primary-signature -vv "$DMG_PATH"

echo ""
echo "Release artifact ready for public macOS distribution:"
echo "  DMG: $DMG_PATH"
echo "  APP: $APP_BUNDLE"
