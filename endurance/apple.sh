#!/usr/bin/env bash
set -euo pipefail
export FORM="$1"
xcrun simctl list runtimes
DEVICE=$(xcrun simctl list devices available -j | python -c '
import os, json, sys, re
items=json.load(sys.stdin)["devices"]
choices=[(tuple(map(int,re.findall(r"\d+",r))), d["name"],d["udid"]) for r,ds in items.items() if ".iOS-" in r for d in ds if d["name"].startswith(os.environ["FORM"])]
item=max(choices)
print(item[:2],file=sys.stderr)
print(item[2])')
export DEVICE
xcrun simctl bootstatus "$DEVICE" -b
mkdir Reader.app
xcrun --sdk iphonesimulator clang -target "$(uname -m)-apple-ios16.0-simulator" -fobjc-arc -framework UIKit -framework Foundation endurance/Reader.m -o Reader.app/Reader
python - <<'PY'
import plistlib
with open("Reader.app/Info.plist","wb") as f:
    plistlib.dump(dict(CFBundleExecutable="Reader",CFBundleIdentifier="org.agentix.Reader",CFBundleName="Reader",CFBundlePackageType="APPL",CFBundleVersion="1",CFBundleShortVersionString="1.0",CFBundleSupportedPlatforms=["iPhoneSimulator"],MinimumOSVersion="16.0",UIDeviceFamily=[1,2],UILaunchScreen={},NSAppTransportSecurity={"NSAllowsLocalNetworking":True}),f)
PY
codesign --force --sign - Reader.app
xcrun simctl install "$DEVICE" Reader.app
bash endurance/mobile.sh apple
