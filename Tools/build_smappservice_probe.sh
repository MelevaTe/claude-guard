#!/bin/bash
set -euo pipefail

if [[ $# != 2 || ! "$2" =~ ^[0-9]+$ ]]; then
    printf 'Usage: %s <signing identity> <numeric revision>\n' "$0" >&2
    exit 64
fi

tools=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$tools/.." && pwd)
identity=$1
revision=$2
name=com.melevate.ClaudeGuard.RegistrationProbe
output="$root/build/registration-probe"
mkdir -p "$output"
stage=$(mktemp -d "$output/revision-$revision.XXXXXX")
app="$stage/Claude Guard Registration Probe.app"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Library/LaunchDaemons" "$contents/Resources"

cat > "$contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>CFBundleExecutable</key><string>SMAppServiceProbe</string>
    <key>CFBundleIdentifier</key><string>$name</string>
    <key>CFBundleName</key><string>Claude Guard Registration Probe</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleVersion</key><string>$revision</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>LSUIElement</key><true/>
</dict></plist>
EOF

plist="$contents/Library/LaunchDaemons/$name.Daemon.plist"
cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>Label</key><string>$name.Daemon</string>
    <key>BundleProgram</key><string>Contents/Resources/ProbeDaemon</string>
    <key>RunAtLoad</key><true/>
    <key>EnvironmentVariables</key><dict>
        <key>PROBE_REVISION</key><string>$revision</string>
    </dict>
</dict></plist>
EOF

arch=$(uname -m)
/usr/bin/xcrun swiftc -target "$arch-apple-macos13.0" "$tools/SMAppServiceProbe.swift" -o "$contents/MacOS/SMAppServiceProbe"
/usr/bin/xcrun swiftc -target "$arch-apple-macos13.0" -D PROBE_DAEMON "$tools/SMAppServiceProbe.swift" -o "$contents/Resources/ProbeDaemon"
/usr/bin/plutil -lint "$contents/Info.plist" "$plist" >&2
/usr/bin/codesign --force --options runtime --identifier "$name.Daemon" --sign "$identity" "$contents/Resources/ProbeDaemon"
/usr/bin/codesign --force --options runtime --sign "$identity" "$app"
/usr/bin/codesign --verify --strict "$contents/Resources/ProbeDaemon"
/usr/bin/codesign --verify --deep --strict "$app"
printf '%s\n' "$app"
