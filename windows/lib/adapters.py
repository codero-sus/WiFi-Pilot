# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Enumerate WiFi + Bluetooth adapters on Windows and let the user pick one.

Uses Native Wifi (wlanapi.dll) for 802.11 interfaces and SetupAPI /
Bluetooth APIs for BT radios. Returns dataclass descriptors that the rest
of the stack can pass to ``windows.lib.wifi`` or ``windows.lib.npcap``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional

from . import wifi as _w
from . import npcap as _n
from . import bluetooth as _b


@dataclass
class WifiAdapter:
    guid: str                  # interface GUID (used by Wlan* APIs)
    description: str           # human-readable name (e.g. "Intel Wi-Fi 6 AX200")
    state: str                 # "connected"/"disconnected"/"unavailable"
    mac: str                   # permanent MAC aa:bb:cc:dd:ee:ff
    npcap_name: str = ""       # Npcap device name (e.g. "\\Device\\NPF_{GUID}")
    supports_monitor: bool = False
    supports_injection: bool = False

    def open(self):
        """Return a :class:`windows.lib.wifi.WlanHandle` for this adapter."""
        return _w.WlanHandle(self.guid)


@dataclass
class BluetoothAdapter:
    name: str
    address: str               # aa:bb:cc:dd:ee:ff
    is_ble: bool = True


@dataclass
class AdapterList:
    wifi: List[WifiAdapter] = field(default_factory=list)
    bluetooth: List[BluetoothAdapter] = field(default_factory=list)

    def pick_wifi(self,
                 selector: Optional[Callable[[List[WifiAdapter]], int]] = None) -> Optional[WifiAdapter]:
        """Pick a WiFi adapter. ``selector`` gets the list and returns an index.

        When no selector is provided the GUI/CLI is responsible for calling
        :func:`pick_interactive`. When exactly one adapter exists it is chosen
        silently.
        """
        if not self.wifi:
            return None
        if len(self.wifi) == 1:
            return self.wifi[0]
        if selector is None:
            return None
        idx = selector(self.wifi)
        return self.wifi[idx] if 0 <= idx < len(self.wifi) else None

    def pick_bluetooth(self,
                      selector: Optional[Callable[[List[BluetoothAdapter]], int]] = None) -> Optional[BluetoothAdapter]:
        if not self.bluetooth:
            return None
        if len(self.bluetooth) == 1:
            return self.bluetooth[0]
        if selector is None:
            return None
        idx = selector(self.bluetooth)
        return self.bluetooth[idx] if 0 <= idx < len(self.bluetooth) else None


# --------------------------------------------------------------------------- #
# Enumeration
# --------------------------------------------------------------------------- #


def enumerate_adapters() -> AdapterList:
    """Collect every WiFi and Bluetooth adapter visible to the system."""
    out = AdapterList()
    out.wifi = _enumerate_wifi()
    out.bluetooth = _enumerate_bluetooth()
    return out


def _enumerate_wifi() -> List[WifiAdapter]:
    """Call WlanEnumInterfaces and cross-reference with Npcap's device list."""
    adapters: List[WifiAdapter] = []
    try:
        npcap_devices = _n.list_devices() if _n.is_available() else []
    except Exception:
        npcap_devices = []

    try:
        handle, negotiated_version = _w.open_handle()
    except OSError:
        return adapters

    try:
        wlan_ifaces = _w.enum_interfaces(handle)
    finally:
        _w.close_handle(handle)

    for iface in wlan_ifaces:
        guid_str = iface["guid"]
        mac = ":".join(f"{b:02x}" for b in iface["mac"])
        desc = iface["description"]
        state = {0: "ready", 1: "connected", 2: "ad-hoc", 3: "disconnecting",
                 4: "disconnected", 5: "associating", 6: "discovering",
                 7: "authenticating"}.get(iface["state"], f"state_{iface['state']}")
        # Match an Npcap device whose description contains this adapter name.
        npcap = ""
        monitor = False
        inject = False
        for nd in npcap_devices:
            if guid_str.strip("{}").lower() in nd["guid"].lower() or \
               desc.split()[0].lower() in nd["description"].lower():
                npcap = nd["name"]
                # Npcap supports monitor mode via pcap_set_datalink(DLT_IEEE802_11_RADIO)
                # on drivers that implement it; report True optimistically;
                # actual attempt is deferred until open().
                monitor = nd.get("supports_monitor", False)
                inject = nd.get("supports_injection", True)
                break
        adapters.append(WifiAdapter(
            guid=guid_str, description=desc, state=state, mac=mac,
            npcap_name=npcap, supports_monitor=monitor,
            supports_injection=inject and bool(npcap),
        ))
    return adapters


def _enumerate_bluetooth() -> List[BluetoothAdapter]:
    """Best-effort Bluetooth enumeration via bthprops.cpl / SetupAPI."""
    try:
        return _b.enumerate_radios()
    except Exception:
        return []


def pick_interactive(adapters: AdapterList) -> Optional[WifiAdapter]:
    """CLI/GUI fallback: print a numbered list and read a selection."""
    if not adapters.wifi:
        return None
    if len(adapters.wifi) == 1:
        return adapters.wifi[0]
    print("Multiple WiFi adapters detected — pick one:")
    for i, a in enumerate(adapters.wifi):
        caps = []
        if a.npcap_name:
            caps.append("npcap")
        if a.supports_monitor:
            caps.append("monitor")
        if a.supports_injection:
            caps.append("inject")
        cap_str = f" [{', '.join(caps)}]" if caps else ""
        print(f"  [{i}] {a.description} ({a.mac}){cap_str}")
    try:
        idx = int(input("adapter> ").strip() or "0")
    except (EOFError, ValueError):
        return adapters.wifi[0]
    return adapters.wifi[max(0, min(idx, len(adapters.wifi) - 1))]
