# wifipilot on Android

There are two ways to run wifipilot on a rooted Android device:

## 1. Kali NetHunter (recommended)

Install Kali NetHunter (chroot) for your device, open Termux or
Termux:X11, and run the aarch64 installer from the GitHub release:

```
chmod +x wifipilot-gui-aarch64-install.sh
./wifipilot-gui-aarch64-install.sh
```

Then:
- CLI:  `wifipilot` in any terminal
- GUI: `wifipilot gui` inside Termux:X11

Live attacks work with a USB-OTG WiFi adapter whose driver supports
monitor mode (most adapters supported by Kali's `aircrack-ng` work in
NetHunter's kernel).

## 2. Standalone APK (build your own)

This tarball contains a Kivy-based native Android UI at
`wifipilot/gui_android/` plus a `buildozer.spec`. The web UI is
intentionally NOT included on Android.

**Prerequisites:** Linux, Python 3, pip, Java 17, buildozer
(`pip install buildozer`), ~5 GB disk for the Android SDK/NDK.

```
tar -xzf wifipilot-android-source.tar.gz
cd wifipilot-android-source
buildozer -v android debug
```

The first run downloads Android SDK, NDK, and python-for-android
recipes (~15–25 minutes depending on network). The finished APK lands
in `bin/`. Install it on a rooted device with:

```
adb install -r bin/wifipilot-*-armeabi-v7a-debug.apk
```

### Live attacks on a real APK

Stock Android does not expose nl80211 monitor mode or AF_PACKET to
regular apps even when rooted. For live attacks you need either:

* a custom ROM whose kernel supports monitor mode and allows raw
  sockets from an app UID, **or**
* a USB-OTG WiFi adapter whose driver can be put into monitor mode
  from a root shell (NetHunter setup).

Without those, the app runs in **demo mode** (simulated neighbourhood)
and supports offline pcap analysis and wordlist cracking against
captures placed in shared storage.
