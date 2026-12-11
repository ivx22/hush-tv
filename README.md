# Hush

Ad and tracker blocker for Android TV / Google TV. Blocks at the DNS level for every app, with uBlock-style filter lists.

- Local VPN that captures only DNS; other traffic is untouched
- Blocked domains get `0.0.0.0`; the rest go out over DNS-over-HTTPS (Cloudflare, Quad9, Google, AdGuard), falling back to the router's DNS
- Filter lists: hosts, domain lists and `||domain^` / `@@||domain^` rules; add any by URL; update on demand or automatically
- Live log per app, your own allow/block rules
- ~75 KB APK, no dependencies, ~8 bytes per blocked domain in memory

## Install

```sh
./install.sh <tv-ip:port>
```

Needs JDK 17, Android SDK 35 and ADB debugging on the TV. The script grants the VPN permission via `appops` and turns off Private DNS if it's set to a provider (it would bypass Hush).

Uninstall: `adb shell pm uninstall tv.hush.blocker`

## Limits

DNS blocking can't hide page elements or YouTube ads. If an app breaks, allow its blocked domain from the Live log.
