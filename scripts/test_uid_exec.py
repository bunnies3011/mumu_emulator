"""Restart VM 1 cleanly and test uid_exec_x86_64 (App-UID 10059 + untrusted_app SELinux)."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from emulator_qa.adb_client import AdbClient

MM = r"C:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe"
ep = "127.0.0.1:16416"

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

adb.push(Path(r"c:\emulator_check\tools\uid_exec_x86_64"), "/data/local/tmp/_uid_exec", ep)
adb.shell("chmod 755 /data/local/tmp/_uid_exec", ep)

probe = Path(r"c:\emulator_check\tools\_app_test.sh")
probe.write_text(
    "#!/system/bin/sh\n"
    "echo ID=$(id)\n"
    "echo GETENFORCE=$(getenforce 2>&1)\n"
    "echo SELINUX_CAT=$(cat /sys/fs/selinux/enforce 2>&1)\n"
    "for p in /data/adb/ksu /data/adb/modules /system/xbin/dusk /system/etc/mumu-configs "
    "/system/lib64/libhoudini.so /system/bin/houdini64 /sys/class/dmi/id/sys_vendor /proc/cpuinfo; do\n"
    '  if [ -r "$p" ]; then echo "READABLE:$p"\n'
    '  elif [ -e "$p" ]; then echo "STAT_ONLY:$p"\n'
    '  else echo "HIDDEN:$p"\n'
    "  fi\n"
    "done\n"
    "echo TCP_5555_HITS=$(grep -c ':15B3' /proc/net/tcp /proc/net/tcp6 2>&1 | tr '\\n' ' ')\n"
    "echo CPU_FIRST=$(head -n 1 /proc/cpuinfo 2>&1)\n",
    encoding="utf-8",
    newline="\n",
)
adb.push(probe, "/data/local/tmp/_app_test.sh", ep)
probe.unlink(missing_ok=True)
adb.shell("chmod 755 /data/local/tmp/_app_test.sh", ep)

print("=== 1. DIRECT UID_EXEC (UID 10059) ===")
r0 = adb.shell("/data/local/tmp/_uid_exec 10059 /data/local/tmp/_app_test.sh 2>&1", ep)
print("RC:", r0.returncode, "ERR:", r0.stderr)
print(r0.stdout)

print("=== 2. RUNCON + UID_EXEC (UID 10059 + untrusted_app) ===")
r1 = adb.shell(
    "runcon u:r:untrusted_app:s0:c59,c256,c512,c768 /data/local/tmp/_uid_exec 10059 /data/local/tmp/_app_test.sh 2>&1",
    ep,
)
print("RC:", r1.returncode, "ERR:", r1.stderr)
print(r1.stdout)
adb.shell("rm -f /data/local/tmp/_app_test.sh", ep)
