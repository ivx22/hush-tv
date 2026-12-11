#!/bin/sh
# Build Hush and install it on an Android TV over ADB, then start protection.
# Usage: ./install.sh <tv-ip:port>                e.g. ./install.sh 192.168.1.50:5555
#        APK=hush.apk ./install.sh <tv-ip:port>   install a downloaded APK, no build
set -e
TV="${1:?usage: ./install.sh <tv-ip:port>}"
cd "$(dirname "$0")"
[ -n "$APK" ] && SKIP_BUILD=1
APK="${APK:-app/build/outputs/apk/release/app-release.apk}"

if [ -z "$SKIP_BUILD" ]; then
  [ -n "$JAVA_HOME" ] || JAVA_HOME=$(/usr/libexec/java_home -v 17 2>/dev/null || true); export JAVA_HOME
  ./gradlew -q testReleaseUnitTest assembleRelease
fi

adb connect "$TV" >/dev/null 2>&1 || true
SDK=$(adb -s "$TV" shell getprop ro.build.version.sdk | tr -d '\r')
if [ -n "$SDK" ] && [ "$SDK" -lt 33 ]; then
  echo "This TV runs Android API $SDK; Hush needs Android 13 (API 33) or newer." >&2; exit 1
fi
adb -s "$TV" install -r "$APK"
# Many TVs have no VPN consent screen: grant the permission directly.
adb -s "$TV" shell appops set tv.hush.blocker ACTIVATE_VPN allow
# Private DNS in "hostname" mode sends lookups around Hush; Hush encrypts them itself.
if [ "$(adb -s "$TV" shell settings get global private_dns_mode | tr -d '\r')" = "hostname" ]; then
  echo "Private DNS was set to a provider; turning it off so Hush can filter."
  adb -s "$TV" shell settings put global private_dns_mode off
fi
adb -s "$TV" shell am start -n tv.hush.blocker/tv.hush.MainActivity --ez autostart true
echo "Hush is installed and protection is starting on $TV."
