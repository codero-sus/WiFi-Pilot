# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""wifipilot native desktop GUI (Linux + Windows).

Built on CustomTkinter where available, falling back to plain tkinter so the
bundle still launches on minimal Python installs. The GUI drives the engine
directly through :mod:`wifipilot.api` — no web server, no browser, no uvicorn.

Entry points:

* ``python -m wifipilot.gui``
* ``wifipilot-gui`` (installed console_script; see pyproject.toml)
* ``wifipilot --gui`` (CLI flag, wired in cli.py)

On Linux, live radio attacks use nl80211 / AF_PACKET / monitor mode (root).
On Windows, live attacks (scan/deauth/handshake/PMKID) use wlanapi + Npcap via
the :mod:`windows` package; if Npcap is not installed the GUI falls back to
offline mode (pcap analysis + offline cracking + wordlist tools) and clearly
labels live buttons as unavailable.
"""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

# GUI toolkit is imported lazily inside main() so that simply importing
# wifipilot.gui on a headless server (no tkinter, no display) does not fail.
_ctk = None
_tk = None
_ttk = None
_messagebox = None
_filedialog = None
_scrolledtext = None
_HAVE_CTK = False


def _import_tk():
    """Import the GUI toolkit; raise a friendly ImportError on failure."""
    global _ctk, _tk, _ttk, _messagebox, _filedialog, _scrolledtext, _HAVE_CTK
    if _tk is not None:
        return
    try:
        import customtkinter as ctk_mod  # type: ignore
        _ctk = ctk_mod
        _HAVE_CTK = True
    except Exception:
        _HAVE_CTK = False
    try:
        import tkinter as tk_mod
        from tkinter import ttk as ttk_mod, messagebox as mb, filedialog as fd
        _tk = tk_mod
        _ttk = ttk_mod
        _messagebox = mb
        _filedialog = fd
        try:
            from tkinter import scrolledtext as st
            _scrolledtext = st
        except Exception:
            _scrolledtext = None
    except Exception as e:
        raise ImportError(
            "tkinter is not available in this Python build. Install python3-tk "
            "(Debian/Ubuntu: apt install python3-tk) or run the headless CLI."
        ) from e


ctk = None        # set by _import_tk() -> PilotGui.__init__
tk = None
ttk = None
messagebox = None
filedialog = None
scrolledtext = None

import wifipilot as wp
from ..events import EK

# Platform flags ------------------------------------------------------------
IS_LINUX = sys.platform.startswith("linux")
IS_WINDOWS = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"

# LIVE_SUPPORTED is resolved at runtime in PilotGui.__init__ after wp is
# imported (we need wifipilot.deps.capabilities() to decide on Windows).
LIVE_SUPPORTED = IS_LINUX  # conservative default; updated below if Windows native
WIN_SELECTED_ADAPTER = None  # set by adapter picker on Windows


def _platform_label() -> str:
    if LIVE_SUPPORTED:
        return "Windows (live attacks — Npcap)" if IS_WINDOWS else "Linux (live attacks)"
    return "Windows (offline mode)" if IS_WINDOWS else "Linux (root required)"


def _ctk_set(mode: str = "dark", theme: str = "blue") -> None:
    if _HAVE_CTK and _ctk is not None:
        _ctk.set_appearance_mode(mode)
        _ctk.set_default_color_theme(theme)


# --------------------------------------------------------------------------- #
# Event bridge: engine bus -> tk queue
# --------------------------------------------------------------------------- #


class EventBridge:
    """Drains the engine's EventBus (pull-based Subscription) and posts
    serialised events to a thread-safe queue the Tk main loop polls."""

    def __init__(self) -> None:
        self.q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self._sub: Any = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def attach(self, bus: Any) -> None:
        if self._sub is not None:
            return
        kinds = (EK.AP, EK.CLIENT, EK.LOG, EK.PROGRESS, EK.CAPTURE,
                 EK.PASSWORD, EK.INTERFACE, EK.STATUS, EK.ATTACK_END,
                 EK.ATTACK_START, EK.ADVISOR)
        self._sub = bus.subscribe(list(kinds))
        self._stop.clear()
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        while not self._stop.is_set():
            try:
                ev = self._sub.get(timeout=0.2)
            except Exception:
                continue
            if ev is None:
                continue
            try:
                self.q.put({
                    "kind": str(getattr(ev, "kind", "?")),
                    "data": _jsonable(getattr(ev, "data", {})),
                    "ts": getattr(ev, "ts", time.time()),
                })
            except Exception:
                pass

    def detach(self) -> None:
        self._stop.set()
        if self._sub is not None:
            try:
                self._sub.close()
            except Exception:
                pass
            self._sub = None

    def drain(self, max_items: int = 64) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for _ in range(max_items):
            try:
                out.append(self.q.get_nowait())
            except queue.Empty:
                break
        return out


def _jsonable(obj: Any) -> Any:
    """Best-effort conversion so events survive the queue into Tk."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in list(obj.items())[:64]}
    if isinstance(obj, (list, tuple, set)):
        return [_jsonable(x) for x in list(obj)[:64]]
    # Models / dataclasses
    d = getattr(obj, "__dict__", None)
    if d is not None:
        return {k: _jsonable(v) for k, v in list(d.items())[:32]
                if not k.startswith("_")}
    return str(obj)[:200]


# --------------------------------------------------------------------------- #
# Main window
# --------------------------------------------------------------------------- #


class PilotGui:
    TITLE = "wifipilot"
    POLL_MS = 120

    def __init__(self, argv: Optional[List[str]] = None) -> None:
        _import_tk()
        # Promote the imported modules to the module's global namespace so all
        # the helper methods (which were written against bare ctk/tk names) work.
        global ctk, tk, ttk, messagebox, filedialog, scrolledtext
        import sys as _sys
        g = _sys.modules[__name__].__dict__
        if _HAVE_CTK:
            g["ctk"] = _ctk
        else:
            g["ctk"] = None
        g["tk"] = _tk
        g["ttk"] = _ttk
        g["messagebox"] = _messagebox
        g["filedialog"] = _filedialog
        g["scrolledtext"] = _scrolledtext

        _ctk_set("dark")
        if _HAVE_CTK:
            self.root = ctk.CTk()
        else:  # pragma: no cover
            self.root = tk.Tk()
        self.root.title(self.TITLE)
        self.root.geometry("1200x760")
        self.root.minsize(960, 600)

        self.argv = argv or []
        self.demo_mode = "--demo" in self.argv or os.environ.get("WIFIPILOT_DEMO") == "1"
        self.engine: Any = None
        self.cfg: Any = None
        self.run: Any = None
        self.bridge = EventBridge()
        self._polling = False

        # Resolve LIVE_SUPPORTED now that wp has been imported (module level).
        global LIVE_SUPPORTED, WIN_SELECTED_ADAPTER
        if IS_WINDOWS:
            try:
                caps = wp.deps.registry.capabilities()
                if caps.get("windows_native"):
                    # Pop the adapter picker. If the user cancels, fall back to offline.
                    from windows.gui.adapter_dialog import pick_adapter
                    # Build a minimal main window first so Toplevel has a parent;
                    # we call _build() afterwards to populate it. We hide root until built.
                    self.root.withdraw()
                    WIN_SELECTED_ADAPTER = pick_adapter(parent=None, ctk=ctk if _HAVE_CTK else None)
                    self.root.deiconify()
                    LIVE_SUPPORTED = WIN_SELECTED_ADAPTER is not None
            except Exception:
                LIVE_SUPPORTED = False

        self._build()
        self._boot()

    # -- layout --------------------------------------------------------------
    def _build(self) -> None:
        _build_widgets()
        # Top bar
        if _HAVE_CTK:
            top = ctk.CTkFrame(self.root, corner_radius=0, fg_color="#1a1d24")
            top.pack(side="top", fill="x")
            self.title_lbl = ctk.CTkLabel(top, text="  wifipilot",
                                          font=ctk.CTkFont(size=18, weight="bold"),
                                          text_color="#58a6ff")
            self.title_lbl.pack(side="left", padx=10, pady=8)
            self.status_lbl = ctk.CTkLabel(top, text="initialising…",
                                           text_color="#9aa0a6")
            self.status_lbl.pack(side="left", padx=12)
            self.demo_switch = ctk.CTkSwitch(top, text="Demo mode",
                                             command=self._toggle_demo)
            self.demo_switch.pack(side="right", padx=10)
            self.demo_switch.select() if self.demo_mode else self.demo_switch.deselect()

            self.start_btn = ctk.CTkButton(top, text="Start campaign",
                                           width=140, command=self._on_start,
                                           fg_color="#238636", hover_color="#2ea043")
            self.start_btn.pack(side="right", padx=6)
            self.stop_btn = ctk.CTkButton(top, text="Stop",
                                          width=80, command=self._on_stop,
                                          fg_color="#b62324", hover_color="#da3633",
                                          state="disabled")
            self.stop_btn.pack(side="right", padx=6)
            self.scan_btn = ctk.CTkButton(top, text="Scan only",
                                          width=100, command=self._on_scan)
            self.scan_btn.pack(side="right", padx=6)
        else:  # pragma: no cover - plain tk fallback
            top = tk.Frame(self.root, bg="#1a1d24", height=40)
            top.pack(side="top", fill="x")
            self.title_lbl = tk.Label(top, text="  wifipilot", bg="#1a1d24",
                                      fg="#58a6ff", font=("TkDefaultFont", 14, "bold"))
            self.title_lbl.pack(side="left", padx=10, pady=6)
            self.status_lbl = tk.Label(top, text="initialising…", bg="#1a1d24", fg="#9aa0a6")
            self.status_lbl.pack(side="left", padx=12)
            self.start_btn = tk.Button(top, text="Start campaign",
                                       command=self._on_start, bg="#238636", fg="white")
            self.start_btn.pack(side="right", padx=6)
            self.stop_btn = tk.Button(top, text="Stop", command=self._on_stop,
                                      bg="#b62324", fg="white", state="disabled")
            self.stop_btn.pack(side="right", padx=6)
            self.scan_btn = tk.Button(top, text="Scan only", command=self._on_scan)
            self.scan_btn.pack(side="right", padx=6)

        # Tab container
        if _HAVE_CTK:
            self.tabs = ctk.CTkTabview(self.root)
            self.tabs.pack(fill="both", expand=True, padx=8, pady=(6, 8))
            self._make_dashboard_tab(self.tabs.add("Dashboard"))
            self._make_networks_tab(self.tabs.add("Networks"))
            self._make_captures_tab(self.tabs.add("Captures & Crack"))
            self._make_advisor_tab(self.tabs.add("Advisor"))
            self._make_logs_tab(self.tabs.add("Logs"))
            self._make_tools_tab(self.tabs.add("Tools"))
        else:  # pragma: no cover
            self.tabs = ttk.Notebook(self.root)
            self.tabs.pack(fill="both", expand=True)
            for name in ("Dashboard", "Networks", "Captures & Crack", "Advisor", "Logs", "Tools"):
                f = tk.Frame(self.tabs)
                self.tabs.add(f, text=name)
            self._make_dashboard_tab(self.tabs.children[list(self.tabs.children)[0]])

        # Status bar
        if _HAVE_CTK:
            self.footer = ctk.CTkLabel(self.root, text=f"v{wp.__version__} · {_platform_label()} · AI optional",
                                       text_color="#6e7681", anchor="w")
        else:  # pragma: no cover
            self.footer = tk.Label(self.root, text="ready", anchor="w", bg="#111", fg="#888")
        self.footer.pack(side="bottom", fill="x")

    # ---- Dashboard ---------------------------------------------------------
    def _make_dashboard_tab(self, parent) -> None:
        if _HAVE_CTK:
            parent.grid_columnconfigure(0, weight=1)
            parent.grid_columnconfigure(1, weight=1)
            parent.grid_rowconfigure(0, weight=1)
            left = ctk.CTkFrame(parent)
            left.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
            right = ctk.CTkFrame(parent)
            right.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)

            ctk.CTkLabel(left, text="Interface",
                         font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(10, 4))
            self.iface_lbl = ctk.CTkLabel(left, text="(not started)", justify="left",
                                          text_color="#9aa0a6", anchor="w")
            self.iface_lbl.pack(anchor="w", padx=10)

            ctk.CTkLabel(left, text="Stats",
                         font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(16, 4))
            self.stats_lbl = ctk.CTkLabel(left, text="—", justify="left", anchor="w")
            self.stats_lbl.pack(anchor="w", padx=10)

            ctk.CTkLabel(left, text="Preset",
                         font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(16, 4))
            self.preset_menu = ctk.CTkOptionMenu(left, values=["blitz", "deep", "stealth", "audit"])
            self.preset_menu.set("blitz")
            self.preset_menu.pack(anchor="w", padx=10)

            ctk.CTkLabel(right, text="Phase",
                         font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(10, 4))
            self.phase_lbl = ctk.CTkLabel(right, text="idle", font=ctk.CTkFont(size=14))
            self.phase_lbl.pack(anchor="w", padx=10)

            ctk.CTkLabel(right, text="Latest activity",
                         font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=10, pady=(16, 4))
            self.activity_lbl = ctk.CTkLabel(right, text="—", justify="left", anchor="w",
                                             wraplength=500)
            self.activity_lbl.pack(anchor="w", padx=10)
        else:  # pragma: no cover
            tk.Label(parent, text="Dashboard").pack()

    # ---- Networks ----------------------------------------------------------
    def _make_networks_tab(self, parent) -> None:
        if _HAVE_CTK:
            top = ctk.CTkFrame(parent)
            top.pack(fill="x", padx=4, pady=4)
            ctk.CTkLabel(top, text="Access Points").pack(side="left", padx=8)
            self.ap_count_lbl = ctk.CTkLabel(top, text="0 APs")
            self.ap_count_lbl.pack(side="left", padx=8)
            columns = ("bssid", "essid", "ch", "power", "enc", "clients", "wps", "vendor")
            self.ap_tree = _Treeview(parent, columns=columns, height=20)
            for c, w in zip(columns, (150, 200, 40, 60, 80, 60, 50, 140)):
                self.ap_tree.heading(c, text=c.capitalize())
                self.ap_tree.column(c, width=w, minwidth=40)
            self.ap_tree.pack(fill="both", expand=True, padx=4, pady=4)
        else:  # pragma: no cover
            tk.Label(parent, text="Networks").pack()

    # ---- Captures & crack --------------------------------------------------
    def _make_captures_tab(self, parent) -> None:
        if _HAVE_CTK:
            top = ctk.CTkFrame(parent)
            top.pack(fill="x", padx=4, pady=4)
            ctk.CTkButton(top, text="Open capture…", width=130,
                          command=self._on_open_capture).pack(side="left", padx=4)
            ctk.CTkButton(top, text="Crack with wordlist…", width=160,
                          command=self._on_crack_dialog).pack(side="left", padx=4)
            self.crack_wordlist = ctk.CTkEntry(top, placeholder_text="/path/to/wordlist.txt",
                                               width=360)
            self.crack_wordlist.pack(side="left", padx=8, fill="x", expand=True)

            cols = ("kind", "bssid", "essid", "path", "tool", "valid")
            self.cap_tree = _Treeview(parent, columns=cols, height=12)
            for c, w in zip(cols, (70, 150, 180, 320, 120, 60)):
                self.cap_tree.heading(c, text=c.capitalize())
                self.cap_tree.column(c, width=w)
            self.cap_tree.pack(fill="both", expand=True, padx=4, pady=4)

            ctk.CTkLabel(parent, text="Crack output",
                         font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=8)
            self.crack_log = _LogBox(parent, height=8)
            self.crack_log.pack(fill="x", padx=4, pady=4)
        else:  # pragma: no cover
            tk.Label(parent, text="Captures").pack()

    # ---- Advisor -----------------------------------------------------------
    def _make_advisor_tab(self, parent) -> None:
        if _HAVE_CTK:
            top = ctk.CTkFrame(parent)
            top.pack(fill="x", padx=4, pady=4)
            ctk.CTkLabel(top, text="AI advisor").pack(side="left", padx=8)
            self.ai_status = ctk.CTkLabel(top, text="(disabled — no provider configured)")
            self.ai_status.pack(side="left", padx=8)
            ctk.CTkButton(top, text="Disable AI", width=100,
                          command=self._toggle_ai).pack(side="right", padx=4)
            self.advice_box = _LogBox(parent, height=20)
            self.advice_box.pack(fill="both", expand=True, padx=4, pady=4)
        else:  # pragma: no cover
            tk.Label(parent, text="Advisor").pack()

    # ---- Logs --------------------------------------------------------------
    def _make_logs_tab(self, parent) -> None:
        if _HAVE_CTK:
            self.log_box = _LogBox(parent, height=24)
            self.log_box.pack(fill="both", expand=True, padx=4, pady=4)
        else:  # pragma: no cover
            tk.Label(parent, text="Logs").pack()

    # ---- Tools -------------------------------------------------------------
    def _make_tools_tab(self, parent) -> None:
        if _HAVE_CTK:
            ctk.CTkLabel(parent, text="Toolkit",
                         font=ctk.CTkFont(weight="bold", size=14)).pack(anchor="w", padx=10, pady=8)
            rows = [
                ("Analyze capture", "Open a .cap/.pcap/.pcapng and show BSSIDs, handshakes, PMKIDs",
                 self._on_analyze),
                ("Export to hashcat 22000", "Convert a capture to a hashcat-mode 22000 hash file",
                 self._on_export),
                ("Install external tools", "Install aircrack-ng, hcxtools, reaver, etc.",
                 self._on_install_tools),
                ("Optimizations catalogue", "Open the 480-entry optimizations doc",
                 self._on_show_opts),
                ("About / platform info", "Show platform, version, capabilities",
                 self._on_about),
            ]
            for title, desc, cmd in rows:
                f = ctk.CTkFrame(parent)
                f.pack(fill="x", padx=8, pady=4)
                ctk.CTkLabel(f, text=title, font=ctk.CTkFont(weight="bold")).pack(side="left",
                                                                                  padx=10, pady=6)
                ctk.CTkLabel(f, text=desc, text_color="#9aa0a6").pack(side="left", padx=6)
                ctk.CTkButton(f, text="Run", width=80, command=cmd).pack(side="right", padx=8)
            if not LIVE_SUPPORTED:
                msg = (
                    "NOTE: On Linux, live attacks (scan/deauth/handshake/PMKID/WPS) require root "
                    "and a monitor-mode adapter. On Windows, install Npcap (WinPcap-compatible "
                    "mode) and restart the GUI to enable live attacks via wlanapi + Npcap. "
                    "Offline features (pcap analysis, hashcat cracking) always work."
                    if IS_LINUX else
                    "NOTE: Windows live attacks require Npcap (install in WinPcap API-compatible "
                    "mode) and a WiFi adapter visible to both Native Wifi and Npcap. Restart the "
                    "GUI after installing Npcap to pick an adapter. Offline features always work."
                )
                warn = ctk.CTkLabel(parent, text=msg, text_color="#f0b429",
                                    wraplength=1050, justify="left")
                warn.pack(anchor="w", padx=10, pady=(12, 4))
        else:  # pragma: no cover
            tk.Label(parent, text="Tools").pack()

    # -- boot ---------------------------------------------------------------
    def _boot(self) -> None:
        threading.Thread(target=self._boot_worker, daemon=True).start()

    def _boot_worker(self) -> None:
        try:
            wp.demo(self.demo_mode)
            wp.authorize("GUI usage", confirmed=True)
            self.cfg = wp.config()
            self._after(0, self._set_status, "ready · press 'Start campaign' to begin")
            self._after(0, self._start_polling)
        except Exception as e:
            self._after(0, self._set_status, f"boot failed: {e}")

    def _after(self, ms: int, fn: Callable[..., None], *args: Any) -> None:
        """Thread-safe after() wrapper."""
        try:
            self.root.after(ms, fn, *args)
        except Exception:
            pass

    def _set_status(self, text: str, level: str = "info") -> None:
        color = {"info": "#9aa0a6", "success": "#3fb950",
                 "warn": "#f0b429", "error": "#f85149"}.get(level, "#9aa0a6")
        try:
            self.status_lbl.configure(text=text, text_color=color)
            self.footer.configure(text=f"v{wp.__version__} · {_platform_label()}"
                                  f" · phase={getattr(self, '_phase', 'idle')}")
        except Exception:
            pass

    # -- polling ------------------------------------------------------------
    def _start_polling(self) -> None:
        if self._polling:
            return
        self._polling = True
        self.root.after(self.POLL_MS, self._tick)

    def _tick(self) -> None:
        try:
            events = self.bridge.drain()
            for ev in events:
                self._handle_event(ev)
        finally:
            if self._polling:
                self.root.after(self.POLL_MS, self._tick)

    def _handle_event(self, ev: Dict[str, Any]) -> None:
        kind = ev.get("kind", "")
        data = ev.get("data", {})
        if kind.endswith("log"):
            lvl = data.get("level", "info")
            msg = data.get("message") or data.get("msg") or str(data)[:160]
            self.log_box.append(f"[{lvl}] {msg}")
            if lvl in ("success", "warn", "error"):
                self._set_status(msg, lvl)
        elif kind.endswith("ap"):
            self._upsert_ap(data)
        elif kind.endswith("progress"):
            pct = data.get("percent", 0)
            detail = data.get("detail", "")
            self._set_status(f"{detail}  ({int(pct)}%)")
        elif kind.endswith("capture"):
            self._upsert_capture(data)
        elif kind.endswith("password"):
            psk = data.get("psk") or data.get("password") or ""
            bssid = data.get("bssid", "")
            self.crack_log.append(f"[+] cracked {bssid}: {psk}")
        elif kind.endswith("interface"):
            self.iface_lbl.configure(text="\n".join(f"{k}: {v}" for k, v in data.items()))
        elif kind.endswith("status"):
            self._phase = data.get("phase", "")
            self.phase_lbl.configure(text=self._phase)

    # -- data views ---------------------------------------------------------
    _ap_index: Dict[str, str] = {}

    def _upsert_ap(self, data: Dict[str, Any]) -> None:
        bssid = (data.get("bssid") or "").lower()
        if not bssid:
            return
        essid = data.get("essid") or "<hidden>"
        ch = data.get("channel", "")
        pwr = data.get("power") or data.get("rssi") or ""
        enc = data.get("encryption") or ""
        clients = str(len(data.get("clients", {}) or {}))
        wps = "WPS" if data.get("wps") else ""
        vendor = (data.get("vendor") or "")[:22]
        values = (bssid, essid, ch, pwr, enc, clients, wps, vendor)
        if bssid in self._ap_index:
            try:
                self.ap_tree.item(self._ap_index[bssid], values=values)
            except Exception:
                pass
        else:
            iid = self.ap_tree.insert("", "end", values=values)
            self._ap_index[bssid] = iid
            self.ap_count_lbl.configure(text=f"{len(self._ap_index)} APs")

    _cap_index: Dict[str, str] = {}

    def _upsert_capture(self, data: Dict[str, Any]) -> None:
        path = data.get("path", "")
        if not path:
            return
        values = (
            data.get("kind", ""), data.get("bssid", ""),
            data.get("essid", ""), str(path),
            data.get("tool", ""), "✓" if data.get("valid") else "",
        )
        if path in self._cap_index:
            try:
                self.cap_tree.item(self._cap_index[path], values=values)
            except Exception:
                pass
        else:
            iid = self.cap_tree.insert("", "end", values=values)
            self._cap_index[path] = iid
            self.crack_log.append(f"[+] capture saved: {path}")

    # -- button handlers ----------------------------------------------------
    def _toggle_demo(self) -> None:
        self.demo_mode = bool(self.demo_switch.get())
        wp.demo(self.demo_mode)
        self._set_status(f"demo mode {'on' if self.demo_mode else 'off'}", "info")

    def _toggle_ai(self) -> None:
        try:
            st = wp.ai(disable=True)
            self.ai_status.configure(text=f"disabled ({st.get('provider', 'none')})")
        except Exception as e:
            self._set_status(f"AI toggle failed: {e}", "error")

    def _on_scan(self) -> None:
        if not LIVE_SUPPORTED and not self.demo_mode:
            msg = ("live scanning requires root/Linux or Windows + Npcap (use Demo mode to preview)"
                   if IS_WINDOWS else
                   "live scanning requires root and a monitor-mode adapter (use Demo mode to preview)")
            self._set_status(msg, "warn")
            return
        if IS_WINDOWS and LIVE_SUPPORTED and WIN_SELECTED_ADAPTER is not None:
            self._set_status("scanning (Windows Native Wifi + Npcap)…", "info")
            threading.Thread(target=self._win_scan_worker, daemon=True).start()
            return
        self._set_status("scanning…", "info")
        preset = self.preset_menu.get() if _HAVE_CTK else "blitz"
        threading.Thread(target=self._scan_worker, args=(preset,), daemon=True).start()

    def _scan_worker(self, preset: str) -> None:
        try:
            wp.configure(preset=preset)
            wp.scan(target="all", duration=15.0, demo=self.demo_mode)
            self._after(0, self._set_status, "scan complete", "success")
        except Exception as e:
            self._after(0, self._set_status, f"scan failed: {e}", "error")

    def _win_scan_worker(self) -> None:
        try:
            from windows.attacks.native import WinScanner
            scanner = WinScanner(WIN_SELECTED_ADAPTER, duration=8.0,
                                 on_event=lambda et, data: self._after(0, self._set_status,
                                                                       f"win: {et} {len(data) if isinstance(data, list) else ''}",
                                                                       "info"))
            aps = scanner.scan()
            self._after(0, self._set_status, f"scan complete: {len(aps)} APs", "success")
            # Merge discovered APs into the GUI network tree if a tree-view exists.
            self._after(0, self._populate_win_aps, aps)
        except Exception as e:
            self._after(0, self._set_status, f"scan failed: {e}", "error")

    def _populate_win_aps(self, aps: list) -> None:
        """Best-effort population of the networks tree/list with Windows scan results."""
        try:
            # The GUI builds net_tree in _build(); locate it by name if present.
            tree = getattr(self, "net_tree", None)
            if tree is None:
                return
            # Clear existing children
            for item in tree.get_children() if hasattr(tree, "get_children") else []:
                tree.delete(item)
            for ap in aps:
                vals = (getattr(ap, "ssid", "") or "(hidden)",
                        getattr(ap, "bssid", ""),
                        str(getattr(ap, "channel", "")),
                        f"{getattr(ap, 'rssi', 0)} dBm",
                        getattr(ap, "encryption", "OPEN"))
                try:
                    tree.insert("", "end", values=vals)
                except Exception:
                    pass
        except Exception:
            pass

    def _on_start(self) -> None:
        if not LIVE_SUPPORTED and not self.demo_mode:
            msg = ("live campaigns require root/Linux or Windows + Npcap (enable Demo mode to preview)"
                   if IS_WINDOWS else
                   "live campaigns require root and a monitor-mode adapter (enable Demo mode to preview)")
            self._set_status(msg, "warn")
            return
        if IS_WINDOWS and LIVE_SUPPORTED and WIN_SELECTED_ADAPTER is not None:
            self._set_status("starting Windows-native deauth + handshake/PMKID capture…", "info")
            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")
            threading.Thread(target=self._win_attack_worker, daemon=True).start()
            return
        self._set_status("starting campaign…", "info")
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        preset = self.preset_menu.get() if _HAVE_CTK else "blitz"
        threading.Thread(target=self._start_worker, args=(preset,), daemon=True).start()

    def _start_worker(self, preset: str) -> None:
        try:
            wp.configure(preset=preset)
            self.run = wp.attack(target="all", preset=preset, demo=self.demo_mode, background=True)
            # Wait briefly for the engine to be registered on the API context,
            # then attach our event bridge to its bus.
            for _ in range(40):
                eng = wp.engine()
                if eng is not None and getattr(eng, "bus", None) is not None:
                    self.bridge.attach(eng.bus)
                    self.engine = eng
                    break
                time.sleep(0.1)
            self.run.wait(timeout=3600)
            self._after(0, self._set_status,
                         f"campaign finished: {len(getattr(self.run,'passwords',[]))} passwords",
                         "success")
        except Exception as e:
            self._after(0, self._set_status, f"campaign failed: {e}", "error")
        finally:
            self._after(0, self.start_btn.configure, {"state": "normal"})
            self._after(0, self.stop_btn.configure, {"state": "disabled"})

    # Windows-native attack worker (deauth + handshake/PMKID capture)
    _win_handshake: Any = None

    def _win_attack_worker(self) -> None:
        try:
            from windows.attacks.native import WinScanner, WinHandshake
            # First scan to pick the strongest AP if the user hasn't selected one.
            scanner = WinScanner(WIN_SELECTED_ADAPTER, duration=5.0)
            aps = scanner.scan()
            if not aps:
                self._after(0, self._set_status, "no APs seen — try again", "warn")
                return
            # Pick strongest AP by RSSI
            target = max(aps, key=lambda a: getattr(a, "rssi", -999))
            self._after(0, self._set_status,
                         f"targeting {target.ssid or '(hidden)'} ({target.bssid} ch {target.channel}) — sending deauths…",
                         "info")
            cap = WinHandshake(WIN_SELECTED_ADAPTER, bssid=target.bssid, channel=target.channel,
                               on_event=lambda et, d: self._after(0, self._set_status, f"win: {et}", "info"))
            self._win_handshake = cap
            result = cap.start(duration=60.0)
            self._after(0, self._set_status,
                         f"capture done: {len(result['frames'])} EAPOL frames"
                         f"{' + PMKID' if result['pmkid'] else ''} (complete={result['complete']})",
                         "success" if result["complete"] or result["pmkid"] else "warn")
        except Exception as e:
            self._after(0, self._set_status, f"Windows attack failed: {e}", "error")
        finally:
            self._after(0, self.start_btn.configure, {"state": "normal"})
            self._after(0, self.stop_btn.configure, {"state": "disabled"})

    def _on_stop(self) -> None:
        try:
            if IS_WINDOWS and self._win_handshake is not None:
                try:
                    self._win_handshake.stop()
                except Exception:
                    pass
                self._set_status("stop requested (Windows)", "warn")
                return
            if self.run is not None:
                self.run.stop()
            self._set_status("stop requested", "warn")
        except Exception as e:
            self._set_status(f"stop failed: {e}", "error")
        try:
            if self.run is not None:
                self.run.stop()
            self._set_status("stop requested", "warn")
        except Exception as e:
            self._set_status(f"stop failed: {e}", "error")

    def _on_open_capture(self) -> None:
        if _HAVE_CTK:
            path = ctk.filedialog.askopenfilename(
                title="Open capture",
                filetypes=[("Captures", "*.pcap *.pcapng *.cap"), ("All", "*.*")],
            )
        else:  # pragma: no cover
            path = tk.filedialog.askopenfilename()
        if not path:
            return
        threading.Thread(target=self._analyze_worker, args=(path,), daemon=True).start()

    def _analyze_worker(self, path: str) -> None:
        try:
            info = wp.analyze(path)
            self._after(0, self.crack_log.append, f"[=] {path}: {info}")
        except Exception as e:
            self._after(0, self.crack_log.append, f"[!] analyze failed: {e}")

    def _on_crack_dialog(self) -> None:
        wl = self.crack_wordlist.get().strip()
        if not wl:
            if _HAVE_CTK:
                wl = ctk.filedialog.askopenfilename(title="Wordlist")
            else:  # pragma: no cover
                wl = tk.filedialog.askopenfilename()
            if wl:
                self.crack_wordlist.delete(0, "end")
                self.crack_wordlist.insert(0, wl)
        sel = self.cap_tree.selection()
        cap_path = ""
        if sel:
            vals = self.cap_tree.item(sel[0], "values")
            if vals:
                cap_path = vals[3]
        if not cap_path:
            self._set_status("select a capture first", "warn")
            return
        self._set_status(f"cracking {cap_path} …", "info")
        threading.Thread(target=self._crack_worker, args=(cap_path, wl), daemon=True).start()

    def _crack_worker(self, cap_path: str, wordlist: str) -> None:
        try:
            result = wp.crack(cap_path, wordlist=wordlist)
            psk = result.get("password", "") if isinstance(result, dict) else ""
            self._after(0, self.crack_log.append,
                        f"[+] cracked: {psk!r}" if psk else "[-] no password found")
        except Exception as e:
            self._after(0, self.crack_log.append, f"[!] crack failed: {e}")

    def _on_analyze(self) -> None:
        self._on_open_capture()

    def _on_export(self) -> None:
        if _HAVE_CTK:
            path = ctk.filedialog.askopenfilename(title="Capture to export")
            if not path:
                return
            out = ctk.filedialog.asksaveasfilename(title="Save 22000 as", defaultextension=".22000")
        else:  # pragma: no cover
            path = tk.filedialog.askopenfilename()
            out = tk.filedialog.asksaveasfilename()
        if path and out:
            try:
                wp.export(path, out, fmt="22000")
                self.crack_log.append(f"[+] exported to {out}")
            except Exception as e:
                self.crack_log.append(f"[!] export failed: {e}")

    def _on_install_tools(self) -> None:
        threading.Thread(target=self._install_tools_worker, daemon=True).start()

    def _install_tools_worker(self) -> None:
        try:
            self._after(0, self.crack_log.append, "[*] installing tools (may need sudo)…")
            r = wp.install_tools()
            self._after(0, self.crack_log.append, f"[+] {r}")
        except Exception as e:
            self._after(0, self.crack_log.append, f"[!] {e}")

    def _on_show_opts(self) -> None:
        try:
            from ..util import bundle_resource
            p = bundle_resource("..") / "docs" / "OPTIMIZATIONS.md"
            if p.exists():
                _open_path(str(p))
        except Exception as e:
            self._set_status(f"could not open docs: {e}", "warn")

    def _on_about(self) -> None:
        adapter_line = ""
        if IS_WINDOWS and WIN_SELECTED_ADAPTER is not None:
            adapter_line = f"WiFi adapter: {WIN_SELECTED_ADAPTER.name}\n"
        info = (f"wifipilot v{wp.__version__}\n\n"
                f"Platform: {sys.platform}\n"
                f"Live attacks: {_platform_label()}\n"
                f"{adapter_line}"
                f"Demo mode: {'on' if self.demo_mode else 'off'}\n"
                f"Engine: wifipilot.api\n"
                f"GUI toolkit: {'CustomTkinter' if _HAVE_CTK else 'tkinter (fallback)'}")
        if _HAVE_CTK:
            dialog = ctk.CTkToplevel(self.root)
            dialog.title("About wifipilot")
            dialog.geometry("480x320")
            ctk.CTkLabel(dialog, text=info, justify="left").pack(padx=20, pady=20)
            ctk.CTkButton(dialog, text="OK", command=dialog.destroy).pack(pady=10)
        else:  # pragma: no cover
            try:
                tk.messagebox.showinfo("About wifipilot", info)
            except Exception:
                print(info)

    # -- run -----------------------------------------------------------------
    def run(self) -> None:
        if _HAVE_CTK:
            self.root.mainloop()
        else:  # pragma: no cover
            self.root.mainloop()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _open_path(path: str) -> None:
    """Open a file/folder with the OS default viewer (best-effort)."""
    import webbrowser
    webbrowser.open(Path(path).as_uri())


# _Treeview / _LogBox are built lazily by _build_widgets() below (after
# _import_tk() has populated the ctk/tk globals), so that ``import wifipilot.gui``
# works on a headless machine without tkinter installed.
_Treeview = None
_LogBox = None


def _build_widgets() -> None:
    """Define _Treeview and _LogBox against the now-imported toolkit."""
    global _Treeview, _LogBox
    if _Treeview is not None:
        return
    if _HAVE_CTK:
        class TreeviewCTK(ctk.CTkScrollableFrame):
            """A scrollable Treeview on top of CTkScrollableFrame with dark theme."""
            def __init__(self, master, columns, height: int = 15):
                super().__init__(master)
                style = ttk.Style()
                try:
                    style.theme_use("clam")
                    style.configure("Dark.Treeview",
                                    background="#1f2430", foreground="#e6edf3",
                                    fieldbackground="#1f2430", borderwidth=0,
                                    rowheight=22)
                    style.map("Dark.Treeview", background=[("selected", "#234")])
                except Exception:
                    pass
                self._tv = ttk.Treeview(self, columns=columns, show="headings",
                                        height=height, style="Dark.Treeview")
                self._tv.pack(fill="both", expand=True)
                for attr in ("heading", "column", "insert", "item", "selection",
                             "delete", "get_children", "see", "bind", "configure",
                             "yview", "xview"):
                    setattr(self, attr, getattr(self._tv, attr))

        class LogBoxCTK(ctk.CTkTextbox):
            def __init__(self, master, height: int = 12):
                super().__init__(master, height=height * 18, wrap="word",
                                 state="disabled",
                                 font=ctk.CTkFont(family="monospace", size=12))

            def append(self, text: str) -> None:
                try:
                    self.configure(state="normal")
                    self.insert("end", str(text) + "\n")
                    self.see("end")
                    self.configure(state="disabled")
                except Exception:
                    pass
        _Treeview = TreeviewCTK
        _LogBox = LogBoxCTK
    else:  # pragma: no cover - plain tk fallback
        class TreeviewTk(tk.Frame):
            def __init__(self, master, columns, height: int = 15):
                super().__init__(master)
                self._tv = ttk.Treeview(self, columns=columns, show="headings",
                                        height=height)
                self._tv.pack(fill="both", expand=True)
                for attr in ("heading", "column", "insert", "item", "selection",
                             "delete", "get_children", "see", "bind", "configure"):
                    setattr(self, attr, getattr(self._tv, attr))

        class LogBoxTk(tk.Frame):
            def __init__(self, master, height: int = 12):
                super().__init__(master)
                from tkinter import scrolledtext as _st
                self._txt = _st.ScrolledText(self, height=height, wrap="word")
                self._txt.pack(fill="both", expand=True)
                self._txt.configure(state="disabled")

            def append(self, text: str) -> None:
                try:
                    self._txt.configure(state="normal")
                    self._txt.insert("end", str(text) + "\n")
                    self._txt.see("end")
                    self._txt.configure(state="disabled")
                except Exception:
                    pass
        _Treeview = TreeviewTk
        _LogBox = LogBoxTk


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--help" in argv or "-h" in argv:
        print("wifipilot native GUI\n\n"
              "Usage: wifipilot gui [--demo]\n\n"
              "  --demo    run against a simulated neighbourhood (no radio)\n"
              "  --help    show this help and exit\n")
        return 0
    if "--version" in argv:
        print(f"wifipilot {wp.__version__}")
        return 0
    app = PilotGui(argv)
    app.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
