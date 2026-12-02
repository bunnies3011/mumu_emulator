"""Clean probe after VM1 restart: applets, sensor HAL, and safe pushed-script adbd quiet-mode test."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from emulator_qa.adb_client import AdbClient

MM = r"C:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe"
ep = "127.0.0.1:16416"

print("Restarting VM 1...")
subprocess.run([MM, "control", "-v", "1", "restart"], check=False)
time.sleep(15)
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
time.sleep(6)

adb = AdbClient()
adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(2)
adb.connect(ep)

print("=== TOYBOX APPLETS ===")
print(adb.shell("toybox", ep).stdout.strip())

print("\n=== BUSYBOX APPLETS ===")
print(adb.shell("/system/xbin/busybox --list | tr '\\n' ' '", ep).stdout.strip())

print("\n=== SENSOR HAL & SOCKETS ===")
print(adb.shell("ps -A | grep -i sensor", ep).stdout.strip())
print(adb.shell("ls -la /dev/socket/", ep).stdout.strip())

print("\n=== TEST SAFE QUIET-ADBD SCRIPT ===")
quiet_sh = Path(r"c:\emulator_check\tools\_test_quiet_adb.sh")
quiet_sh.write_text(
    "#!/system/bin/sh\n"
    "sleep 1\n"
    "stop adbd\n"
    "sleep 4\n"
    "cat /proc/net/tcp /proc/net/tcp6 > /data/local/tmp/_quiet_tcp.txt 2>&1\n"
    "start adbd\n",
    encoding="utf-8",
    newline="\n",
)
adb.push(quiet_sh, "/data/local/tmp/_test_quiet_adb.sh", ep)
quiet_sh.unlink(missing_ok=True)
adb.shell("chmod 755 /data/local/tmp/_test_quiet_adb.sh", ep)
adb.shell("nohup /system/bin/sh /data/local/tmp/_test_quiet_adb.sh </dev/null >/dev/null 2>&1 &", ep)
time.sleep(8)
adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(1)
adb.connect(ep)
print("TCP during stop adbd:")
print(adb.shell("cat /data/local/tmp/_quiet_tcp.txt; rm -f /data/local/tmp/_quiet_tcp.txt /data/local/tmp/_test_quiet_adb.sh", ep).stdout)
