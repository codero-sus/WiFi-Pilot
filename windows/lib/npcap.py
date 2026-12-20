# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""ctypes wrapper for Npcap (the Windows packet capture library).

Npcap is the Windows port of libpcap that supports 802.11 monitor-mode
captures (when the installed driver supports it). With it we can:

* open an adapter in ``DLT_IEEE802_11_RADIO`` (radiotap) mode and receive
  raw 802.11 frames including beacons, probes, EAPOL, and data frames;
* inject raw frames back onto the air (``pcap_sendpacket``), enabling
  deauth/disassoc floods and auth/assoc/EAPOL-Start pokes for PMKID and
  handshake grabs.

Frame builders are reused from :mod:`wifipilot.native.ieee80211` so
Linux and Windows attacks share the exact same on-the-wire code.
"""
from __future__ import annotations

import ctypes as C
import ctypes.util
import threading
from dataclasses import dataclass
from typing import Callable, List, Optional

from wifipilot.native import radiotap


# --------------------------------------------------------------------------- #
# Load Npcap / WinPcap. Npcap ships as wpcap.dll.
# --------------------------------------------------------------------------- #

_err_buf = C.create_string_buffer(256)
_pcap = None


def _load():
    global _pcap
    if _pcap is not None:
        return _pcap
    for name in ("wpcap", "npcap", "Packet"):
        path = ctypes.util.find_library(name)
        if path:
            try:
                _pcap = C.CDLL(path)
                break
            except OSError:
                continue
    if _pcap is None:
        # Fall back to the default system Npcap install path.
        for cand in (r"C:\Windows\System32\Npcap\wpcap.dll",):
            try:
                _pcap = C.CDLL(cand)
                break
            except OSError:
                continue
    if _pcap is None:
        raise OSError("Npcap is not installed. Download from https://nmap.org/npcap/")
    return _pcap


def is_available() -> bool:
    try:
        _load()
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# ctypes prototypes
# --------------------------------------------------------------------------- #


PCAP_ERRBUF_SIZE = 256


def _setup_protos() -> None:
    lib = _load()
    lib.pcap_open_live.argtypes = [C.c_char_p, C.c_int, C.c_int, C.c_int, C.c_char_p]
    lib.pcap_open_live.restype = C.c_void_p
    lib.pcap_findalldevs.argtypes = [C.POINTER(C.c_void_p), C.c_char_p]
    lib.pcap_findalldevs.restype = C.c_int
    lib.pcap_freealldevs.argtypes = [C.c_void_p]
    lib.pcap_next_ex.argtypes = [C.c_void_p, C.POINTER(C.POINTER(C.c_ubyte)),
                                 C.POINTER(C.POINTER(C.c_char_p))]
    lib.pcap_next_ex.restype = C.c_int
    lib.pcap_sendpacket.argtypes = [C.c_void_p, C.c_char_p, C.c_int]
    lib.pcap_sendpacket.restype = C.c_int
    lib.pcap_close.argtypes = [C.c_void_p]
    lib.pcap_set_datalink.argtypes = [C.c_void_p, C.c_int]
    lib.pcap_set_datalink.restype = C.c_int
    lib.pcap_datalink.argtypes = [C.c_void_p]
    lib.pcap_datalink.restype = C.c_int
    lib.pcap_set_rfmon.argtypes = [C.c_void_p, C.c_int]
    lib.pcap_set_rfmon.restype = C.c_int
    lib.pcap_activate.argtypes = [C.c_void_p]
    lib.pcap_activate.restype = C.c_int
    lib.pcap_create.argtypes = [C.c_char_p, C.c_char_p]
    lib.pcap_create.restype = C.c_void_p
    lib.pcap_set_timeout.argtypes = [C.c_void_p, C.c_int]
    lib.pcap_set_promisc.argtypes = [C.c_void_p, C.c_int]
    lib.pcap_set_snaplen.argtypes = [C.c_void_p, C.c_int]


_setup_protos()


DLT_EN10MB = 1      # Ethernet
DLT_IEEE802_11 = 105
DLT_IEEE802_11_RADIO = 127


@dataclass
class Device:
    name: str
    description: str
    guid: str = ""
    supports_monitor: bool = False
    supports_injection: bool = True


def list_devices() -> List[Device]:
    lib = _load()
    alldevs = C.c_void_p()
    err = C.create_string_buffer(PCAP_ERRBUF_SIZE)
    rc = lib.pcap_findalldevs(C.byref(alldevs), err)
    if rc != 0:
        return []
    out: List[Device] = []
    try:
        cur = alldevs
        while cur:
            dev = C.cast(cur, C.POINTER(_PCAP_IF_T))
            d = dev.contents
            name = d.name.decode("mbcs", errors="replace") if d.name else ""
            desc = d.description.decode("mbcs", errors="replace") if d.description else ""
            guid = ""
            if "{" in name:
                guid = name[name.index("{"):name.index("}") + 1] if "}" in name else ""
            # Flags bit 5 = PCAP_IF_CONNECTION_STATUS; Npcap devices that support
            # monitor mode generally open ok when we try set_datalink(RADIO); we
            # mark monitor support optimistically and refine in open().
            out.append(Device(
                name=name, description=desc, guid=guid,
                supports_monitor=True, supports_injection=True))
            cur = d.next
    finally:
        lib.pcap_freealldevs(alldevs)
    return out


# Forward decl filled in after struct definition
class _PCAP_IF_T(C.Structure):
    pass


_PCAP_IF_T._fields_ = [
    ("next", C.POINTER(_PCAP_IF_T)),
    ("name", C.c_char_p),
    ("description", C.c_char_p),
    ("flags", C.c_uint),
]


# --------------------------------------------------------------------------- #
# Capture/send handle
# --------------------------------------------------------------------------- #


@dataclass
class Packet:
    ts: float
    hdr: bytes         # radiotap header
    frame: bytes       # 802.11 frame (after radiotap)


class NpcapHandle:
    """Open a device for capture/injection in monitor mode when possible."""

    def __init__(self, device_name: str, snaplen: int = 2048, timeout_ms: int = 250):
        lib = _load()
        self._lib = lib
        err = C.create_string_buffer(PCAP_ERRBUF_SIZE)
        self._handle = lib.pcap_create(device_name.encode("mbcs"), err)
        if not self._handle:
            raise OSError(f"pcap_create failed: {err.value!r}")
        lib.pcap_set_snaplen(self._handle, snaplen)
        lib.pcap_set_promisc(self._handle, 1)
        lib.pcap_set_timeout(self._handle, timeout_ms)
        self._monitor_enabled = False
        self._closed = False
        self._recv_thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._handlers: List[Callable[[Packet], None]] = []
        self._lock = threading.Lock()

    # -- monitor / activate -----------------------------------------------
    def set_monitor(self, enable: bool = True) -> bool:
        rc = self._lib.pcap_set_rfmon(self._handle, 1 if enable else 0)
        if rc == 0:
            self._monitor_enabled = enable
        return rc == 0

    def activate(self) -> None:
        rc = self._lib.pcap_activate(self._handle)
        if rc < 0:
            # Activation can return warnings (>0) but we take strict on errors.
            raise OSError(f"pcap_activate failed with code {rc}")
        # Try switching to radiotap DLT after activation.
        if self._monitor_enabled:
            if self._lib.pcap_set_datalink(self._handle, DLT_IEEE802_11_RADIO) != 0:
                self._lib.pcap_set_datalink(self._handle, DLT_IEEE802_11)

    def close(self) -> None:
        self._stop.set()
        if self._recv_thread and self._recv_thread.is_alive():
            self._recv_thread.join(timeout=1.0)
        if self._handle and not self._closed:
            self._lib.pcap_close(self._handle)
            self._closed = True

    # -- injection --------------------------------------------------------
    def send(self, frame: bytes, rate_mbps: float = 2.0, channel: int = 1) -> None:
        """Inject a raw 802.11 frame wrapped in a minimal radiotap header."""
        rt = radiotap.with_header(frame, rate_mbps=rate_mbps, channel=channel)
        if self._lib.pcap_sendpacket(self._handle, rt, len(rt)) != 0:
            raise OSError("pcap_sendpacket failed")

    # -- capture ---------------------------------------------------------
    def on_packet(self, handler: Callable[[Packet], None]) -> None:
        with self._lock:
            self._handlers.append(handler)

    def start(self) -> None:
        if self._recv_thread is not None:
            return
        self._stop.clear()
        self._recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._recv_thread.start()

    def _recv_loop(self) -> None:
        data_p = C.POINTER(C.c_char_p)()
        pkt_hdr_p = C.POINTER(_PCAP_PKTHDR)()
        while not self._stop.is_set():
            rc = self._lib.pcap_next_ex(self._handle, C.byref(pkt_hdr_p), C.byref(data_p))
            if rc != 1:
                continue
            hdr = pkt_hdr_p.contents
            buf = C.string_at(data_p, hdr.caplen)
            dlt = self._lib.pcap_datalink(self._handle)
            rt_hdr = b""
            frame = buf
            if dlt == DLT_IEEE802_11_RADIO:
                rt_len = buf[2]
                rt_hdr = buf[:rt_len]
                frame = buf[rt_len:]
            pkt = Packet(ts=hdr.ts.tv_sec + hdr.ts.tv_usec / 1_000_000.0,
                        hdr=rt_hdr, frame=frame)
            with self._lock:
                for h in list(self._handlers):
                    try:
                        h(pkt)
                    except Exception:
                        pass


# pcap_pkthdr (struct pcap_pkthdr { timeval ts; bpf_u_int32 caplen; bpf_u_int32 len; })
class _TIMEVAL(C.Structure):
    _fields_ = [("tv_sec", C.c_long), ("tv_usec", C.c_long)]


class _PCAP_PKTHDR(C.Structure):
    _fields_ = [
        ("ts", _TIMEVAL),
        ("caplen", C.c_uint32),
        ("len", C.c_uint32),
    ]
