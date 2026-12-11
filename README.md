# Hush

Ad and tracker blocker for Android TV / Google TV. Blocks at the DNS level for every app, with uBlock-style filter lists.

- Local VPN that captures only DNS; other traffic is untouched
- Blocked domains get `0.0.0.0`; the rest go out over DNS-over-HTTPS (Cloudflare, Quad9, Google, AdGuard), falling back to the router's DNS
- Filter lists: hosts, domain lists and `||domain^` / `@@||domain^` rules; add any by URL; update on demand or automatically
- Catches apps that skip the system DNS: lookups sent straight to Google, Cloudflare, Quad9 and other public resolvers are filtered too, and encrypted DNS to them is refused so apps fall back
- Live log per app, your own allow/block rules
- Pause (lookups stay encrypted, nothing blocked) or turn off completely; green / amber / red status
- ~230 KB APK, no dependencies, ~8 bytes per blocked domain in memory

## Requirements

Any Android TV or Google TV device on **Android 13 or newer**, e.g. Google TV Streamer or Chromecast with Google TV 4K. Check under Settings › System › About › Android TV OS version. Works with a remote, the phone remote app, or a mouse.

## Install

```sh
./install.sh <tv-ip:port>
```

Needs JDK 17, Android SDK 35 and ADB debugging on the TV. The script grants the VPN permission via `appops` (most TVs have no VPN consent screen) and turns off Private DNS if it's set to a provider (it would bypass Hush). Or skip the build: download [hush.apk](https://github.com/ivx22/hush-tv/releases/latest/download/hush.apk) and run `APK=hush.apk ./install.sh <tv-ip:port>`.

Uninstall: `adb shell pm uninstall tv.hush.blocker`

## Limits

DNS blocking can't hide page elements or ads stitched into the video stream (YouTube, Prime Video). If an app breaks, allow its blocked domain from the Live log, or turn off Settings › Stop apps bypassing Hush.

From a computer: `adb shell dumpsys activity service tv.hush.blocker/tv.hush.HushVpnService [app or domain]` prints the log; add `block|allow|remove <domain>…` to edit your rules.

Font: [Outfit](https://github.com/Outfitio/Outfit-Fonts), SIL Open Font License (`FONT-LICENSE-OFL.txt`).
