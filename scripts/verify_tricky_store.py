"""Verify Tricky Store daemon injection into keystore2 and test KeyAttestation with `!` generate mode."""

from __future__ import annotations

import time
from pathlib import Path

from emulator_qa.adb_client import AdbClient

adb = AdbClient()
ep = "127.0.0.1:16416"
adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(1)
adb.connect(ep)

print("=== DAEMON SCRIPT ===")
print(adb.shell("cat /data/adb/modules/tricky_store/daemon", ep).stdout)

print("=== KEYSTORE PS ===")
print(adb.shell("ps -A | grep keystore", ep).stdout)

ks_pid = adb.shell("pidof keystore2", ep).stdout.strip()
print("keystore2 pid:", ks_pid)
if ks_pid:
    maps = adb.shell(f"grep -i tricky /proc/{ks_pid}/maps", ep).stdout.strip()
    print("tricky in keystore2 maps:", maps or "(NONE)")

print("=== WRITE target.txt with ! (generate cert mode) ===")
tmp_local = Path(r"c:\emulator_check\tools\_target.txt")
tmp_local.write_text(
    "com.google.android.gms!\ncom.android.vending!\nio.github.vvb2060.keyattestation!\n",
    encoding="utf-8",
    newline="\n",
)
adb.push(tmp_local, "/data/adb/tricky_store/target.txt", ep)
tmp_local.unlink(missing_ok=True)
adb.shell("chmod 644 /data/adb/tricky_store/target.txt", ep)
print(adb.shell("cat /data/adb/tricky_store/target.txt", ep).stdout)

adb.shell("am force-stop io.github.vvb2060.keyattestation", ep)
time.sleep(1)
adb.shell("am start -W -n io.github.vvb2060.keyattestation/.home.HomeActivity", ep)
time.sleep(5)

out = Path(r"c:\emulator_check\evidence\live_mumu15_qa\keyattestation_T2_tricky_bang.png")
print("screencap ok:", adb.screencap(out, ep))
