#!/usr/bin/env bash
set -euo pipefail

# A sibling preserves the relative paths to Bun's store and local Capacitor pods.
ios=packages/mobile/ios
project=$(mktemp -d "$ios/Core.XXXXXX")
trap 'rm -rf "$project"' EXIT
ditto "$ios/App" "$project"
test -s "$project/Pods/Manifest.lock"
cmp "$project/Podfile.lock" "$project/Pods/Manifest.lock"
pbx="$project/App.xcodeproj/project.pbxproj"
python3 .github/scripts/ios-core-project.py "$pbx"
plutil -lint "$pbx"

work=$(mktemp -d "${RUNNER_TEMP:?}/ios-core.XXXXXX")
xcodebuild build -workspace "$project/App.xcworkspace" -scheme App \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath "$work/DerivedData" ARCHS=arm64 ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY= \
  CODE_SIGN_ENTITLEMENTS= DEVELOPMENT_TEAM= PROVISIONING_PROFILE_SPECIFIER=

mkdir "$work/Payload"
app="$work/Payload/App.app"
ditto "$work/DerivedData/Build/Products/Release-iphoneos/App.app" "$app"
plist() { /usr/libexec/PlistBuddy -c "Print :$2" "$1/Info.plist"; }
[[ $(plist "$app" CFBundleIdentifier) == com.openchamber.app ]]
[[ $(plist "$app" CFBundlePackageType) == APPL ]]
[[ $(plist "$app" CFBundleSupportedPlatforms:0) == iPhoneOS ]]
[[ $(plist "$app" CFBundleExecutable) == App ]]
test -x "$app/App"
xcrun lipo "$app/App" -verify_arch arm64
if codesign -d "$app" 2>/dev/null; then
  echo 'Expected an unsigned app' >&2
  exit 1
fi

for resource in public/index.html capacitor.config.json Assets.car PrivacyInfo.xcprivacy; do
  test -s "$app/$resource" || { echo "Missing $resource" >&2; exit 1; }
done
test -s "$app/Frameworks/Capacitor.framework/Capacitor"
test -s "$app/Frameworks/Cordova.framework/Cordova"
for framework in "$app"/Frameworks/*.framework; do
  executable=$(plist "$framework" CFBundleExecutable)
  xcrun lipo "$framework/$executable" -verify_arch arm64
done
unexpected=$(find "$app" \( -iname '*.appex' -o -iname '*.mobileprovision' \
  -o -iname '*.provisionprofile' -o -name PlugIns -o -name _CodeSignature \) -print)
if [[ -n "$unexpected" ]]; then
  echo "Unexpected bundle contents: $unexpected" >&2
  exit 1
fi

output="$RUNNER_TEMP/ios-core-output"
mkdir "$output"
ipa=OpenChamber-core.ipa
(cd "$work" && zip -qry "$output/$ipa" Payload)
(
  cd "$output"
  unzip -tq "$ipa"
  shasum -a 256 "$ipa" > "$ipa.sha256"
  shasum -a 256 -c "$ipa.sha256"
)
