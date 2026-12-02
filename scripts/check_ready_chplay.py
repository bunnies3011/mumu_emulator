"""Check Google Play Store, GMS, and stealth readiness on VM 1 (QA_Stealth_Clean)."""

from __future__ import annotations

import json
import subprocess
import time

from emulator_qa.adb_client import AdbClient

MM = r"C:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe"
info = json.loads(subprocess.run([MM, "info", "-v", "all"], capture_output=True, text=True).stdout)
for k, v in info.items():
    print(f"VM {k}: name={v.get('name')} started={v.get('is_android_started')} port={v.get('adb_port')}")

adb = AdbClient()
ep = "127.0.0.1:16416"
if not info.get("1", {}).get("is_android_started"):
    print("VM 1 not started, launching...")
    subprocess.run([MM, "control", "-v", "1", "launch"], check=False)
    for _ in range(35):
        time.sleep(3)
        j = json.loads(subprocess.run([MM, "info", "-v", "1"], capture_output=True, text=True).stdout)
        if j.get("is_android_started"):
            ep = f"127.0.0.1:{j.get('adb_port', 16416)}"
            break
    time.sleep(6)

adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(1)
adb.connect(ep)

print("\n=== GMS, CH PLAY & STEALTH APPS ===")
pkgs = adb.shell("pm list packages", ep).stdout.splitlines()
keywords = ("vending", "gms", "gsf", "google", "hma", "hidemyandroid", "privacykit", "kernelsu", "lsposed", "reveny")
for line in sorted(pkgs):
    low = line.lower()
    if any(k in low for k in keywords):
        print(" ", line.strip())

print("\n=== KEY PROPS ===")
for prop in (
    "ro.product.model",
    "ro.product.device",
    "ro.build.fingerprint",
    "persist.sys.timezone",
    "persist.sys.locale",
    "gsm.operator.alpha",
    "gsm.operator.iso-country",
    "net.hostname",
):
    print(f"  {prop} = {adb.shell(f'getprop {prop}', ep).stdout.strip()}")

print("\n=== KSU MODULES ===")
mods = json.loads(adb.shell("/system/xbin/dusk module list", ep).stdout or "[]")
for m in mods:
    print(f"  - {m.get('id')} ({m.get('version')}) enabled={m.get('enabled')} | {m.get('description', '')[:85]}")
