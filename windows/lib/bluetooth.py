# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Windows Bluetooth radio enumeration and BLE helpers.

This uses ``BluetoothFindFirstRadio`` / ``BluetoothGetRadioInfo`` from
``bthprops.cpl`` to enumerate classic BR/EDR radios, and prefers Bleak_ for
BLE scanning / characteristic read/write when it is installed.

.. _Bleak: https://github.com/hbldh/bleak
"""
from __future__ import annotations

import ctypes as C
import ctypes.wintypes as WT
from typing import List

from .adapters import BluetoothAdapter


_BTH = None


def _load():
    global _BTH
    if _BTH is not None:
        return _BTH
    try:
        _BTH = C.windll.bthprops  # type: ignore[attr-defined]
    except AttributeError as e:
        raise OSError("Bluetooth APIs unavailable on this Windows build") from e
    return _BTH


class BLUETOOTH_FIND_RADIO_PARAMS(C.Structure):
    _fields_ = [("dwSize", WT.DWORD)]


class BLUETOOTH_RADIO_INFO(C.Structure):
    _fields_ = [
        ("dwSize", WT.DWORD),
        ("address", C.c_ubyte * 6),
        ("szName", C.c_wchar * 248),
        ("ulClassofDevice", WT.DWORD),
        ("lmpSubversion", WT.WORD),
        ("manufacturer", WT.WORD),
    ]


def enumerate_radios() -> List[BluetoothAdapter]:
    bth = _load()
    find = bth.BluetoothFindFirstRadio
    get_info = bth.BluetoothGetRadioInfo
    params = BLUETOOTH_FIND_RADIO_PARAMS()
    params.dwSize = C.sizeof(BLUETOOTH_FIND_RADIO_PARAMS)
    h_radio = WT.HANDLE()
    out: List[BluetoothAdapter] = []
    try:
        h_find = find(C.byref(params), C.byref(h_radio))
        if not h_find:
            return out
        while True:
            info = BLUETOOTH_RADIO_INFO()
            info.dwSize = C.sizeof(BLUETOOTH_RADIO_INFO)
            if get_info(h_radio, C.byref(info)) == 0:
                addr = ":".join(f"{b:02x}" for b in info.address)
                out.append(BluetoothAdapter(
                    name=info.szName or "Bluetooth radio",
                    address=addr,
                    is_ble=True,
                ))
            C.windll.kernel32.CloseHandle(h_radio)
            if not bth.BluetoothFindNextRadio(h_find, C.byref(h_radio)):
                break
        bth.BluetoothFindRadioClose(h_find)
    except Exception:
        pass
    return out


async def ble_scan(timeout: float = 5.0):
    """Scan for BLE devices using Bleak if available. Returns list of dicts.

    Defers the import so the absence of Bleak is non-fatal.
    """
    try:
        from bleak import BleakScanner  # type: ignore
    except ImportError:
        return []
    devices = await BleakScanner.discover(timeout=timeout)
    return [{"address": d.address, "name": d.name or "", "rssi": d.rssi}
            for d in devices]
