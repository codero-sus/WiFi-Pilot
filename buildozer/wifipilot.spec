[app]
title = wifipilot
package.name = wifipilot
package.domain = io.github.codero_sus
source.dir = .
# This spec lives in buildozer/ but sources are one level up; we set source.dir
# to . and copy in the build script to keep paths predictable.
source.include_exts = py,png,jpg,kv,atlas,json,txt,md,html,css,js,cfg,ini
version = 0.3.2

requirements = python3, kivy==2.3.0, certifi, charset_normalizer, idna, requests, urllib3, rich, cryptography
# wifipilot itself is added as a source directory (see the build script).

orientation = portrait
fullscreen = 0

# Android permissions we *declare* even though live attacks need root; needed
# for reading shared storage (pcap wordlists) and network status.
android.permissions = INTERNET, WRITE_EXTERNAL_STORAGE, READ_EXTERNAL_STORAGE, ACCESS_WIFI_STATE, CHANGE_WIFI_MULTICAST_STATE, ACCESS_NETWORK_STATE
android.api = 34
android.minapi = 24
android.ndk = 25b
android.archs = arm64-v8a, armeabi-v7a

# Entry point
entrypoint = wifipilot.gui_android.__main__

# Presets
android.apptheme = @android:style/Theme.Material.Light.NoActionBar
android.activity_launch_mode = singleTask
p4a.branch = master

[buildozer]
log_level = 2
warn_on_root = 1
