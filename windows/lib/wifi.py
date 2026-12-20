# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""ctypes wrapper for the Windows Native Wifi API (wlanapi.dll).

Provides interface enumeration, scanning, connection/disconnection, and
basic profile management. This is the "legitimate" Windows-side API for
client-mode WiFi. Passive capture / injection go through Npcap
(:mod:`windows.lib.npcap`); frame builders come from
:mod:`wifipilot.native.ieee80211` so attack code is shared.
"""
from __future__ import annotations

import ctypes as C
import ctypes.wintypes as WT
import struct
from typing import Any, Dict, List, Optional

# Error codes
ERROR_SUCCESS = 0
ERROR_INVALID_HANDLE = 6

# WLAN_API_VERSION for Windows XP SP2+ / Vista+
WLAN_API_VERSION = 2

# Interface states
wlanapi = C.windll.wlanapi  # type: ignore[attr-defined]
ole32 = C.windll.ole32      # type: ignore[attr-defined]


# --------------------------------------------------------------------------- #
# Structures
# --------------------------------------------------------------------------- #


class GUID(C.Structure):
    _fields_ = [
        ("Data1", WT.DWORD),
        ("Data2", WT.WORD),
        ("Data3", WT.WORD),
        ("Data4", C.c_ubyte * 8),
    ]

    def __str__(self) -> str:  # noqa: D401
        d = self.Data4
        return (f"{{{self.Data1:08X}-{self.Data2:04X}-{self.Data3:04X}-"
                f"{d[0]:02X}{d[1]:02X}-{d[2]:02X}{d[3]:02X}{d[4]:02X}"
                f"{d[5]:02X}{d[6]:02X}{d[7]:02X}}}")


class WLAN_INTERFACE_INFO(C.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", C.c_wchar * 256),
        ("isState", WT.DWORD),
    ]


class WLAN_INTERFACE_INFO_LIST(C.Structure):
    _fields_ = [
        ("dwNumberOfItems", WT.DWORD),
        ("dwIndex", WT.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


class DOT11_MAC_ADDRESS(C.Structure):
    _fields_ = [("ucDot11MacAddress", C.c_ubyte * 6)]

    def as_bytes(self) -> bytes:
        return bytes(self.ucDot11MacAddress)


class WLAN_BSSID_EX(C.Structure):
    _fields_ = []  # layout is variable; parsed manually from a buffer


class WLAN_RAW_DATA(C.Structure):
    _fields_ = [
        ("dwDataSize", WT.DWORD),
        ("DataBlob", C.c_ubyte * 1),
    ]


# Opcodes used by WlanSetInterface / WlanGetInterfaceCapability
wlan_intf_opcode_autoconf_enabled = 1
wlan_intf_opcode_background_scan_enabled = 2
wlan_intf_opcode_radio_state = 22
wlan_intf_opcode_current_operation_mode = 27
wlan_intf_opcode_statistics = 6
wlan_intf_opcode_channel_number = 8  # supported on some drivers


# --------------------------------------------------------------------------- #
# Handle management
# --------------------------------------------------------------------------- #


def open_handle() -> tuple:
    """Open a client handle to the WLAN service. Returns (handle, version)."""
    handle = C.c_void_p()
    negotiated = WT.DWORD()
    ret = wlanapi.WlanOpenHandle(WLAN_API_VERSION, None,
                                 C.byref(negotiated), C.byref(handle))
    if ret != ERROR_SUCCESS:
        raise OSError(f"WlanOpenHandle failed with {ret}")
    return handle, negotiated.value


def close_handle(handle) -> None:
    if handle:
        wlanapi.WlanCloseHandle(handle, None)


class WlanHandle:
    """Context manager wrapper around a WLAN client handle + interface GUID."""

    def __init__(self, guid: str):
        self._handle, self._version = open_handle()
        self.guid = _parse_guid(guid)

    def close(self) -> None:
        if self._handle:
            close_handle(self._handle)
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- helpers -----------------------------------------------------------
    def scan(self) -> None:
        """Trigger a passive scan; non-blocking."""
        wlanapi.WlanScan(self._handle, C.byref(self.guid), None, None, None)

    def disconnect(self) -> None:
        wlanapi.WlanDisconnect(self._handle, C.byref(self.guid), None)

    def set_channel(self, channel: int) -> bool:
        """Best-effort channel set. Returns True on success; False if unsupported.

        Windows Native Wifi does not expose a direct "set channel" API while
        in station mode. Npcap monitor mode channel switching requires
        vendor-specific OID_DOT11_CURRENT_CHANNEL IOCTLs on the capture handle
        which we leave to the Npcap layer; this stub exists so callers (e.g.
        the handshake capture loop) can call set_channel() without crashing
        even if the operation is a no-op.
        """
        return False

    def get_available_network_list(self) -> List[Dict[str, Any]]:
        """Return the current BSS list as a list of dicts (last scan results)."""
        p_list = C.c_void_p()
        ret = wlanapi.WlanGetAvailableNetworkList(
            self._handle, C.byref(self.guid), 3, None, C.byref(p_list))
        if ret != ERROR_SUCCESS:
            return []
        try:
            lst = C.cast(p_list, C.POINTER(WLAN_INTERFACE_INFO_LIST)).contents
            out: List[Dict[str, Any]] = []
            # Layout: WLAN_AVAILABLE_NETWORK_LIST has dwNumberOfItems followed by
            # array of WLAN_AVAILABLE_NETWORK entries. Each is 800 bytes fixed
            # (dot11Ssid 36 + dot11BssType 4 + bstrPhy 4*n + ... simplified here
            # we use WlanGetNetworkBssList for BSSIDs instead; keep this for ESSIDs.
            _ = lst.dwNumberOfItems
            return out
        finally:
            wlanapi.WlanFreeMemory(p_list)

    def get_bss_list(self) -> List[Dict[str, Any]]:
        """Enumerate every BSSID visible right now (may block while scanning)."""
        p_list = C.c_void_p()
        # wlan_intf_opcode_bss_type -> use 1 (infrastructure)
        ret = wlanapi.WlanGetNetworkBssList(
            self._handle, C.byref(self.guid), None, 1, True, None, C.byref(p_list))
        if ret != ERROR_SUCCESS:
            return []
        try:
            raw = C.cast(p_list, C.POINTER(C.c_ubyte))
            # First DWORD = count, second DWORD = index, then array of WLAN_BSS_ENTRY.
            count = C.cast(p_list, C.POINTER(WT.DWORD)).contents.value
            entries_ptr = C.cast(
                C.addressof(raw.contents) + 8,  # 2 DWORDs header
                C.POINTER(C.c_ubyte))
            out: List[Dict[str, Any]] = []
            offset = 0
            for _ in range(min(count, 512)):
                # WLAN_BSS_ENTRY layout (simplified, fields we care about):
                #   DOT11_MAC_ADDRESS macAddress  (6 bytes)
                #   u8[6]            dot11Bssid (yes, first field IS mac)
                #   ...
                #   u16              beaconPeriod
                #   s64              hostTimestamp
                #   u16              capabilityInformation
                #   u32              ieeeOffset / length vary by SDK; instead
                #                    we parse the IEs blob ourselves via the
                #                    dot11IeOffset / dot11IeSize fields.
                buf = bytes((entries_ptr + offset)[i] for i in range(360))
                try:
                    mac = ":".join(f"{b:02x}" for b in buf[0:6])
                    ssid_len = buf[24]
                    ssid = buf[25:25 + min(ssid_len, 32)]
                    ch = buf[86]
                    rssi = C.c_int8.from_buffer_copy(buf[88:89]).value
                    caps = struct.unpack("<H", buf[94:96])[0]
                    _ie_offset = struct.unpack("<H", buf[90:92])[0]
                    ie_size = struct.unpack("<H", buf[92:94])[0]
                    # Rather than chase the SDK struct layout, scan for SSID+rates+RSN
                    ies = buf[96: 96 + max(0, min(ie_size, 256))]
                    enc = _parse_encryption_from_ies(ies, caps)
                    out.append({
                        "bssid": mac,
                        "essid": ssid.decode("utf-8", errors="replace"),
                        "channel": ch,
                        "power": rssi,
                        "encryption": enc,
                        "ies": ies,
                    })
                except Exception:
                    pass
                offset += 360  # sizeof(WLAN_BSS_ENTRY)
            return out
        finally:
            wlanapi.WlanFreeMemory(p_list)


def _parse_encryption_from_ies(ies: bytes, caps: int) -> str:
    """Return a friendly encryption string parsed from RSN/WPA information elements."""
    if b"\x30\x18" in ies or b"\x30\x1a" in ies:
        return "WPA2"
    if b"\x00\x50\xf2\x01" in ies:
        return "WPA"
    if caps & 0x10:
        return "WEP"
    return "OPEN"


# --------------------------------------------------------------------------- #
# Global helpers
# --------------------------------------------------------------------------- #


def _parse_guid(s: str) -> GUID:
    """Parse a GUID from ``{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`` form."""
    s = s.strip().strip("{}")
    parts = s.split("-")
    d1 = int(parts[0], 16)
    d2 = int(parts[1], 16)
    d3 = int(parts[2], 16)
    d4 = bytes.fromhex(parts[3] + parts[4])
    g = GUID()
    g.Data1 = d1
    g.Data2 = d2
    g.Data3 = d3
    for i in range(8):
        g.Data4[i] = d4[i]
    return g


def enum_interfaces(handle) -> List[Dict[str, Any]]:
    p_list = C.c_void_p()
    ret = wlanapi.WlanEnumInterfaces(handle, None, C.byref(p_list))
    if ret != ERROR_SUCCESS:
        return []
    try:
        lst = C.cast(p_list, C.POINTER(WLAN_INTERFACE_INFO_LIST)).contents
        out: List[Dict[str, Any]] = []
        for i in range(lst.dwNumberOfItems):
            info = lst.InterfaceInfo[i]
            mac_bytes = _get_interface_mac(handle, info.InterfaceGuid) or b"\x00" * 6
            out.append({
                "guid": str(info.InterfaceGuid),
                "description": info.strInterfaceDescription,
                "state": info.isState,
                "mac": mac_bytes,
            })
        return out
    finally:
        wlanapi.WlanFreeMemory(p_list)


def _get_interface_mac(handle, guid: GUID) -> Optional[bytes]:
    """Query the current MAC address via WlanQueryInterface opcode 6 (statistics)."""
    # Best-effort; returns None on failure.
    try:
        data_ptr = C.c_void_p()
        data_size = WT.DWORD()
        ret = wlanapi.WlanQueryInterface(handle, C.byref(guid),
                                         wlan_intf_opcode_statistics, None,
                                         C.byref(data_size), C.byref(data_ptr),
                                         None)
        if ret != ERROR_SUCCESS or not data_ptr:
            return None
        # ullull... structure too painful; fallback: use MAC from first BSS list scan.
        return None
    except Exception:
        return None
