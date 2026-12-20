# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Windows adapter picker dialog.

Shown at GUI startup when the Windows native radio is available (Npcap
installed). Lists every WiFi adapter (cross-referenced between wlanapi and
Npcap) plus every Bluetooth radio, and lets the user pick which pair to use
for this session. "Rescan" refreshes the list.
"""
from __future__ import annotations

import sys
from typing import List, Optional

if not sys.platform.startswith("win"):  # pragma: no cover - import guard
    raise ImportError("windows.gui is Windows-only")

from ..lib import adapters as _adapters


def pick_adapter(parent=None, ctk=None, tk=None):
    """Modal dialog: returns selected ``WifiAdapter`` (or ``None`` if cancelled).

    Accepts either a CustomTkinter root (``ctk`` set) or a plain tkinter root.
    """
    # Lazy import toolkit
    if ctk is None:
        import customtkinter as _ctk  # type: ignore
        ctk = _ctk
    if tk is None:
        import tkinter as _tk
        tk = _tk

    result: List[Optional[_adapters.WifiAdapter]] = [None]
    win = ctk.CTkToplevel(parent) if parent else ctk.CTk()
    win.title("WiFi-Pilot — Select Adapter")
    win.geometry("520x360")
    win.grab_set()
    win.resizable(False, False)

    header = ctk.CTkLabel(
        win,
        text="Choose the WiFi adapter to use for live attacks",
        font=ctk.CTkFont(size=14, weight="bold"),
    )
    header.pack(pady=(16, 4))
    hint = ctk.CTkLabel(
        win,
        text="Only adapters visible to both Windows Native Wifi and Npcap are listed.\n"
             "If your adapter is missing, install Npcap in WinPcap API-compatible mode.",
        font=ctk.CTkFont(size=11),
        text_color="gray",
        justify="left",
    )
    hint.pack(pady=(0, 8))

    list_frame = ctk.CTkFrame(win)
    list_frame.pack(fill="both", expand=True, padx=16, pady=8)

    scrollbar = ctk.CTkScrollableFrame(list_frame, width=470, height=200)
    scrollbar.pack(fill="both", expand=True)

    selected_var = ctk.StringVar(value="")
    radio_buttons = []
    adapters: List[_adapters.WifiAdapter] = []

    def refresh():
        nonlocal adapters
        adapters = _adapters.enumerate_adapters().wifi
        for w in list(scrollbar.winfo_children()):
            w.destroy()
        radio_buttons.clear()
        if not adapters:
            lbl = ctk.CTkLabel(
                scrollbar,
                text="No WiFi adapters found.\nInstall Npcap and ensure the adapter is enabled.",
                text_color="red",
                justify="center",
            )
            lbl.pack(pady=40)
            selected_var.set("")
            return
        for i, a in enumerate(adapters):
            npcap = " (Npcap)" if a.npcap_name else " (no Npcap — scan only)"
            text = f"{a.name}{npcap}\n    GUID: {a.guid}"
            rb = ctk.CTkRadioButton(
                scrollbar,
                text=text,
                variable=selected_var,
                value=str(i),
                anchor="w",
                justify="left",
            )
            rb.pack(fill="x", padx=8, pady=4)
            radio_buttons.append(rb)
        selected_var.set("0" if adapters and adapters[0].npcap_name else "")

    btn_frame = ctk.CTkFrame(win, fg_color="transparent")
    btn_frame.pack(fill="x", padx=16, pady=(0, 12))

    def on_ok():
        if not selected_var.get():
            return
        idx = int(selected_var.get())
        if 0 <= idx < len(adapters):
            result[0] = adapters[idx]
        win.destroy()

    def on_cancel():
        result[0] = None
        win.destroy()

    rescan_btn = ctk.CTkButton(btn_frame, text="Rescan", width=90, command=refresh)
    rescan_btn.pack(side="left", padx=4)
    cancel_btn = ctk.CTkButton(btn_frame, text="Cancel", width=90, fg_color="gray", command=on_cancel)
    cancel_btn.pack(side="right", padx=4)
    ok_btn = ctk.CTkButton(btn_frame, text="Use selected", width=120, command=on_ok)
    ok_btn.pack(side="right", padx=4)

    refresh()
    win.wait_window()
    return result[0]
