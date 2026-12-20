# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Windows-native WiFi/Bluetooth attack layer.

Modules under ``windows/`` use Windows APIs (wlanapi.dll, bthprops.cpl,
Npcap) to implement the same attacks wifipilot runs on Linux. They share
frame parsers and crypto code with the Linux engines but use a completely
different IO path.

This package is only importable on Windows; Linux builds must not import
it. Entry points:

* :mod:`windows.lib.adapters` — enumerate WiFi + Bluetooth adapters, let
  the user pick one; returns a GUID/handle the rest of the stack uses.
* :mod:`windows.lib.wifi` — ctypes wrappers for the Native Wifi API
  (``wlanapi.dll``): open handle, scan, connect/disconnect, set channel
  via driver ioctl when supported.
* :mod:`windows.lib.npcap` — open a raw 802.11 capture handle via Npcap,
  set the adapter to monitor mode (where driver + Npcap support it),
  inject frames, read radiotap-tagged frames.
* :mod:`windows.lib.bluetooth` — enumerate Bluetooth radios (Microsoft
  Bluetooth stack + BLE via Bleak when installed).
* :mod:`windows.attacks.*` — attack implementations reusing
  :mod:`wifipilot.native.ieee80211` frame builders + :mod:`wifipilot.crypto`
  verifiers, but driving hardware via ``windows.lib.*``.
"""
from __future__ import annotations

import sys

if not sys.platform.startswith("win"):  # pragma: no cover
    raise ImportError("the windows/ package only runs on Windows")

__all__ = ["lib", "attacks"]
