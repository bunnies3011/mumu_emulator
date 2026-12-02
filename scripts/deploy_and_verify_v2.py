"""Deploy mumu_aurora_stealth v2.0.0 + HideMyAndroid 1.8.2 + PrivacyKit 3.7.1 and verify live."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from emulator_qa.adb_client import AdbClient

MM = r"C:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe"
ep = "127.0.0.1:16416"
adb = AdbClient()

print("=== 1. BUILD mumu_aurora_stealth v2.0.0 ===")
subprocess.run(
    [
        r"C:\Users\hochi\AppData\Local\Programs\Python\Python311\python.exe",
        r"c:\emulator_check\scripts\build_aurora_stealth_module.py",
    ],
    check=True,
)

adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(2)
adb.connect(ep)

print("=== 2. INSTALL mumu_aurora_stealth v2.0.0 ===")
res_mod = adb.install_ksu_module(Path(r"c:\emulator_check\modules\custom\mumu_aurora_stealth.zip"), ep)
print("install_ksu_module ok:", res_mod.ok)
print(res_mod.stdout[-400:])

print("=== 3. INSTALL LSPosed Sensor/Telephony APKs (HideMyAndroid 1.8.2 + PrivacyKit 3.7.1) ===")
for apk in [
    Path(r"c:\emulator_check\modules\L4_deep_stealth\release-1.8.2.apk"),
    Path(r"c:\emulator_check\modules\L4_deep_stealth\PrivacyKit-3.7.1.apk"),
]:
    if apk.is_file():
        r = adb.install_apk(apk, ep)
        print(f"  {apk.name}: ok={r.ok} out={r.stdout.strip()} err={r.stderr.strip()}")

print("=== 4. RESTART VM 1 ===")
subprocess.run([MM, "control", "-v", "1", "restart"], check=False)
time.sleep(16)
for _ in range(35):
    out = subprocess.run([MM, "info", "-v", "1"], capture_output=True, text=True).stdout
    try:
        info = json.loads(out)
        if info.get("is_android_started"):
            print("VM 1 booted, port:", info.get("adb_port"))
            break
    except json.JSONDecodeError:
        pass
    time.sleep(3)
time.sleep(10)

adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(2)
adb.connect(ep)

print("=== 5. VERIFY STEALTH LOG + TELEPHONY + WATCHDOG ===")
print(adb.shell("cat /data/adb/modules/mumu_aurora_stealth/stealth.log", ep).stdout)
print("--- Telephony props ---")
print(adb.shell("getprop | grep -iE 'gsm\\.operator|gsm\\.sim\\.operator|gsm\\.version\\.|gsm\\.network\\.type'", ep).stdout)
print("--- /system/etc/mumu-configs perms ---")
print(adb.shell("ls -ld /system/etc/mumu-configs", ep).stdout)
print("--- Quiet-ADB Watchdog PID ---")
print(adb.shell("cat /dev/.sys_hw_cache/quiet_adb.pid 2>&1; ps -p $(cat /dev/.sys_hw_cache/quiet_adb.pid 2>/dev/null) 2>&1 || true", ep).stdout)

print("=== 6. LIVE TEST QUIET-ADB WATCHDOG (5s stop adbd -> verify 0 port 5555 -> auto-restart) ===")
adb.shell('printf "5|io.github.vvb2060.keyattestation/.home.HomeActivity\n" > /data/local/tmp/.qa_quiet_adb_trigger', ep)
time.sleep(10)
reconnected = False
for _ in range(10):
    adb.connect(ep)
    if adb.shell("echo ALIVE", ep, timeout=5).stdout.strip() == "ALIVE":
        reconnected = True
        break
    time.sleep(2)
print("Quiet-ADB auto-reconnect:", reconnected)
if reconnected:
    adb.ensure_adb_root(ep)
    time.sleep(1)
    adb.connect(ep)
    tcp_proof = adb.shell("cat /data/local/tmp/.qa_quiet_adb_tcp.txt 2>&1; rm -f /data/local/tmp/.qa_quiet_adb_tcp.txt", ep).stdout
    print("Port 5555 (:15B3) present during quiet-ADB test?:", ":15B3" in tcp_proof.upper())
    print("Raw TCP proof during quiet-ADB:\n" + tcp_proof)
