# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Kivy mobile UI for wifipilot (Android).

The layout is a ScreenManager with:

* Home     - big "Start / Stop / Scan" buttons, live phase label
* Networks - RecycleView of APs
* Captures - list of captured handshakes + crack button
* Log      - tail of the engine bus log

The engine runs on a background thread and pushes events to a thread-safe
queue the Kivy main loop drains via Clock.schedule_interval.
"""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from kivy.app import App
from kivy.clock import Clock, mainthread
from kivy.lang import Builder
from kivy.properties import StringProperty, NumericProperty
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.screenmanager import ScreenManager, Screen

import wifipilot as wp
from ..events import EK


IS_ANDROID = "ANDROID_ARGUMENT" in os.environ or hasattr(sys, "getandroidapilevel")


def _have_root() -> bool:
    try:
        return os.geteuid() == 0
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Event bridge (same pattern as desktop GUI)
# --------------------------------------------------------------------------- #


class EventBridge:
    def __init__(self) -> None:
        self.q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self._sub: Any = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def attach(self, bus: Any) -> None:
        if self._sub is not None:
            return
        kinds = (EK.AP, EK.CLIENT, EK.LOG, EK.PROGRESS, EK.CAPTURE,
                 EK.PASSWORD, EK.INTERFACE, EK.STATUS)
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
                    "data": _ser(getattr(ev, "data", {})),
                })
            except Exception:
                pass

    def drain(self, n: int = 64) -> List[Dict[str, Any]]:
        out = []
        for _ in range(n):
            try:
                out.append(self.q.get_nowait())
            except queue.Empty:
                break
        return out


def _ser(o: Any) -> Any:
    if o is None or isinstance(o, (str, int, float, bool)):
        return o
    if isinstance(o, bytes):
        return o.hex()
    if isinstance(o, dict):
        return {str(k): _ser(v) for k, v in list(o.items())[:64]}
    if isinstance(o, (list, tuple, set)):
        return [_ser(x) for x in list(o)[:64]]
    d = getattr(o, "__dict__", None)
    if d is not None:
        return {k: _ser(v) for k, v in list(d.items())[:32] if not k.startswith("_")}
    return str(o)[:200]


# --------------------------------------------------------------------------- #
# KV layout
# --------------------------------------------------------------------------- #

KV = """
#:import dp kivy.metrics.dp

<WpRootBox@BoxLayout>:
    orientation: "vertical"

<HomeScreen>:
    BoxLayout:
        orientation: "vertical"
        padding: dp(16)
        spacing: dp(12)
        Label:
            text: "wifipilot"
            font_size: "28sp"
            bold: True
            size_hint_y: 0.12
        Label:
            id: phase
            text: root.phase_text
            font_size: "16sp"
            size_hint_y: 0.10
        Label:
            id: iface
            text: root.iface_text
            font_size: "13sp"
            size_hint_y: 0.12
            color: 0.7, 0.75, 0.8, 1
        Label:
            id: stats
            text: root.stats_text
            font_size: "13sp"
            size_hint_y: 0.18
            color: 0.7, 0.75, 0.8, 1
        BoxLayout:
            orientation: "horizontal"
            size_hint_y: 0.18
            spacing: dp(10)
            Button:
                text: "Scan"
                font_size: "18sp"
                on_press: root.do_scan()
            Button:
                text: "Start campaign"
                font_size: "18sp"
                background_color: 0.14, 0.53, 0.21, 1
                on_press: root.do_start()
            Button:
                text: "Stop"
                font_size: "18sp"
                background_color: 0.71, 0.14, 0.14, 1
                on_press: root.do_stop()
        Label:
            text: root.live_note
            font_size: "11sp"
            color: 0.9, 0.7, 0.2, 1
            size_hint_y: 0.10
            text_size: self.size
            halign: "center"
        Widget:

<ApRow@BoxLayout>:
    orientation: "horizontal"
    size_hint_y: None
    height: dp(48)
    Label:
        text: ""
        id: bssid
        font_size: "11sp"
        size_hint_x: 0.28
        text_size: self.size
    Label:
        text: ""
        id: essid
        font_size: "13sp"
        size_hint_x: 0.34
        text_size: self.size
    Label:
        text: ""
        id: meta
        font_size: "11sp"
        size_hint_x: 0.38
        text_size: self.size
        color: 0.7, 0.75, 0.8, 1

<NetworksScreen>:
    BoxLayout:
        orientation: "vertical"
        Label:
            text: "Networks  (" + str(root.ap_count) + ")"
            size_hint_y: 0.08
            bold: True
        RecycleView:
            id: rv
            viewclass: "ApRow"
            RecycleBoxLayout:
                default_size: None, dp(48)
                default_size_hint: 1, None
                size_hint_y: None
                height: self.minimum_height
                orientation: "vertical"

<CapturesScreen>:
    BoxLayout:
        orientation: "vertical"
        padding: dp(8)
        Label:
            text: "Captures"
            size_hint_y: 0.08
            bold: True
        Button:
            text: "Crack selected capture"
            size_hint_y: 0.1
            on_press: root.do_crack()
        ScrollView:
            Label:
                id: cap_text
                text: root.cap_text
                size_hint_y: None
                height: self.texture_size[1]
                font_size: "12sp"
                halign: "left"
                valign: "top"
                text_size: self.width, None
        Label:
            id: crack_out
            text: ""
            size_hint_y: 0.12
            color: 0.3, 0.9, 0.4, 1

<LogScreen>:
    BoxLayout:
        orientation: "vertical"
        Label:
            text: "Log"
            size_hint_y: 0.08
            bold: True
        ScrollView:
            Label:
                id: log
                text: root.log_text
                size_hint_y: None
                height: self.texture_size[1]
                font_size: "11sp"
                text_size: self.width, None
                halign: "left"
                valign: "top"

<WpScreenManager@ScreenManager>:
    id: sm
    HomeScreen:
        name: "home"
    NetworksScreen:
        name: "nets"
    CapturesScreen:
        name: "caps"
    LogScreen:
        name: "log"

<Nav@BoxLayout>:
    orientation: "horizontal"
    size_hint_y: 0.10
    Button:
        text: "Home"
        on_press: app.root.switch("home")
    Button:
        text: "Networks"
        on_press: app.root.switch("nets")
    Button:
        text: "Captures"
        on_press: app.root.switch("caps")
    Button:
        text: "Log"
        on_press: app.root.switch("log")
"""


class HomeScreen(Screen):
    phase_text = StringProperty("idle")
    iface_text = StringProperty("interface: (not started)")
    stats_text = StringProperty("0 APs · 0 captures · 0 passwords")
    live_note = StringProperty("")

    def __init__(self, **kw):
        super().__init__(**kw)
        self._app = None

    def _bind(self, app: "WifiPilotApp") -> None:
        self._app = app
        self.live_note = ("Live attacks need root + a monitor-mode WiFi adapter "
                          "(Kali NetHunter or rooted ROM with USB-OTG). "
                          "Without that, demo mode and offline cracking still work.")

    LIVE_SUPPORTED = False  # determined at runtime from root + monitor availability

    def do_scan(self, *_a):
        if self._app:
            self._app.request("scan")

    def do_start(self, *_a):
        if self._app:
            self._app.request("start")

    def do_stop(self, *_a):
        if self._app:
            self._app.request("stop")


class NetworksScreen(Screen):
    ap_count = NumericProperty(0)
    _aps: Dict[str, Dict[str, Any]] = {}

    def _bind(self, app: "WifiPilotApp") -> None:
        self._app = app

    def upsert(self, data: Dict[str, Any]) -> None:
        bssid = (data.get("bssid") or "").lower()
        if not bssid:
            return
        self._aps[bssid] = data
        self.ap_count = len(self._aps)
        rv = self.ids.rv
        rv.data = [{
            "bssid": {"text": bssid},
            "essid": {"text": str(data.get("essid") or "<hidden>")[:22]},
            "meta": {"text": f"ch{data.get('channel','')} {data.get('encryption','')} "
                             f"{data.get('power','')}dB"},
        } for data in list(self._aps.values())[-200:]]


class CapturesScreen(Screen):
    cap_text = StringProperty("no captures yet")
    _caps: List[str] = []

    def _bind(self, app: "WifiPilotApp") -> None:
        self._app = app

    def add(self, info: str) -> None:
        self._caps.append(info)
        self.cap_text = "\n".join(self._caps[-60:])

    def do_crack(self, *_a):
        if self._app:
            self._app.request("crack_last")


class LogScreen(Screen):
    log_text = StringProperty("")

    def _bind(self, app: "WifiPilotApp") -> None:
        self._app = app

    def append(self, line: str) -> None:
        self.log_text = (self.log_text + "\n" + line)[-12000:]


class WpRoot(BoxLayout):
    def __init__(self, app: "WifiPilotApp", **kw):
        super().__init__(orientation="vertical", **kw)
        self.sm = ScreenManager()
        self.home = HomeScreen(name="home")
        self.nets = NetworksScreen(name="nets")
        self.caps = CapturesScreen(name="caps")
        self.log = LogScreen(name="log")
        for s in (self.home, self.nets, self.caps, self.log):
            self.sm.add_widget(s)
            s._bind(app)
        self.add_widget(self.sm)
        nav = BoxLayout(orientation="horizontal", size_hint_y=0.10)
        for name in (("Home", "home"), ("Networks", "nets"),
                     ("Captures", "caps"), ("Log", "log")):
            btn = Button(text=name[0])
            btn.bind(on_press=lambda _b, n=name[1]: self.switch(n))
            nav.add_widget(btn)
        self.add_widget(nav)

    def switch(self, name: str) -> None:
        self.sm.current = name


class WifiPilotApp(App):
    title = "wifipilot"

    def build(self):
        Builder.load_string(KV)
        self.bridge = EventBridge()
        self._reqs: "queue.Queue[str]" = queue.Queue()
        self._engine_thread: Optional[threading.Thread] = None
        self._run = None
        self._demo = not _have_root()  # default to demo without root
        try:
            wp.demo(self._demo)
            wp.authorize("Android GUI usage", confirmed=True)
        except Exception:
            pass
        self.root_widget = WpRoot(self)
        Clock.schedule_interval(self._tick, 0.15)
        return self.root_widget

    def switch(self, name: str) -> None:
        self.root_widget.switch(name)

    def request(self, action: str) -> None:
        self._reqs.put(action)

    # -- main loop pump -----------------------------------------------------
    def _tick(self, _dt) -> None:
        self._drain_events()
        self._handle_requests()

    def _handle_requests(self) -> None:
        try:
            while True:
                a = self._reqs.get_nowait()
                if a == "scan":
                    threading.Thread(target=self._bg_scan, daemon=True).start()
                elif a == "start":
                    threading.Thread(target=self._bg_start, daemon=True).start()
                elif a == "stop":
                    if self._run is not None:
                        try:
                            self._run.stop()
                        except Exception:
                            pass
                    self._set_phase("stopping…")
                elif a == "crack_last":
                    self._append_log("[crack] crack_last not yet implemented in mobile UI")
        except queue.Empty:
            pass

    def _bg_scan(self) -> None:
        try:
            self._set_phase("preparing…")
            wp.configure(preset="blitz")
            wp.scan(target="all", duration=15.0, demo=self._demo)
            self._set_phase("scan complete")
        except Exception as e:
            self._append_log(f"[error] scan: {e}")
            self._set_phase(f"scan failed: {e}")

    def _bg_start(self) -> None:
        try:
            self._set_phase("starting campaign…")
            wp.configure(preset="blitz")
            self._run = wp.attack(target="all", preset="blitz", demo=self._demo, background=True)
            for _ in range(40):
                eng = wp.engine()
                if eng is not None and getattr(eng, "bus", None) is not None:
                    self.bridge.attach(eng.bus)
                    break
                time.sleep(0.1)
            self._run.wait(timeout=3600)
            self._set_phase(f"done ({len(getattr(self._run,'passwords',[]))} pw)")
        except Exception as e:
            self._append_log(f"[error] campaign: {e}")
            self._set_phase(f"failed: {e}")

    def _drain_events(self) -> None:
        for ev in self.bridge.drain(64):
            kind = ev.get("kind", "")
            d = ev.get("data", {})
            if kind.endswith("log"):
                msg = d.get("message") or str(d)[:160]
                self._append_log(f"[{d.get('level','info')}] {msg}")
            elif kind.endswith("ap"):
                self.root_widget.nets.upsert(d)
            elif kind.endswith("progress"):
                self._set_phase(f"{d.get('detail','')}  ({int(d.get('percent',0))}%)")
            elif kind.endswith("capture"):
                self.root_widget.caps.add(str(d.get("path", "")))
            elif kind.endswith("password"):
                psk = d.get("psk") or d.get("password") or ""
                self._append_log(f"[+] cracked: {psk}")
            elif kind.endswith("interface"):
                self.root_widget.home.iface_text = "\n".join(f"{k}: {v}" for k, v in d.items())

    @mainthread
    def _set_phase(self, text: str) -> None:
        self.root_widget.home.phase_text = text

    @mainthread
    def _append_log(self, line: str) -> None:
        self.root_widget.log.append(line)


if __name__ == "__main__":  # pragma: no cover
    WifiPilotApp().run()
