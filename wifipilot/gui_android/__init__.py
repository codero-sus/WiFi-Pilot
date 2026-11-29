# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Kivy-based GUI for rooted Android / Kali NetHunter.

This is the mobile UI. On desktop you probably want :mod:`wifipilot.gui`
(CustomTkinter). The Kivy app is built into an APK via buildozer /
python-for-android in GitHub Actions; the web UI is intentionally NOT
shipped on Android (per user request).

Because Android apps run as an unprivileged UID and the WiFi stack on
stock Android does not expose monitor mode to userspace, live attacks
work only:

* when run as root inside Kali NetHunter (chroot) with a USB-OTG adapter
  that supports monitor mode, **or**
* on rooted custom ROMs with an adapter whose driver supports monitor mode.

Otherwise the app runs in demo mode (simulated neighbourhood) and supports
offline pcap analysis + wordlist cracking against captures on shared
storage.
"""
from __future__ import annotations

__all__ = ["main"]


def main():  # pragma: no cover - APK-only path
    from .app import WifiPilotApp
    WifiPilotApp().run()
