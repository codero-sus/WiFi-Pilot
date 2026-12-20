# SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause
"""Windows-native attack implementations.

These drive the hardware through :mod:`windows.lib.npcap` and
:mod:`windows.lib.wifi` but reuse the Linux engines' frame builders,
crypto verifiers, and cracker (which is pure Python).
"""
