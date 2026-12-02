"""Clean Python probe for App-UID visibility, Telephony, Sensor injection, and adbd toggle on VM 1."""

from __future__ import annotations

import time
from emulator_qa.adb_client import AdbClient

adb = AdbClient()
ep = "127.0.0.1:16416"
adb.connect(ep)
adb.ensure_adb_root(ep)
time.sleep(1)
adb.connect(ep)

print("=== 1. UID-DROP TOOL CHECK ===")
for cmd in [
    "su 10059 id 2>&1",
    "/system/xbin/busybox --list | grep -E '^(su|setuidgid|envuidgid|chpst)$'",
    "toybox --help 2>&1 | head -n 5",
    "which run-as su setuidgid 2>&1",
]:
    r = adb.shell(cmd, ep)
    print(f"$ {cmd}\n  rc={r.returncode} out={r.stdout.strip()} err={r.stderr.strip()}")

print("\n=== 2. REAL APP-UID (10059) VISIBILITY ===")
app_cmd = (
    "su 10059 sh -c '"
    "echo ID=$(id); "
    "echo GETENFORCE=$(getenforce 2>&1); "
    "echo SELINUX_FILE=$(cat /sys/fs/selinux/enforce 2>&1); "
    "for p in /data/adb/ksu /data/adb/modules /system/xbin/dusk /system/etc/mumu-configs "
    "/system/lib64/libhoudini.so /system/bin/houdini64 /sys/class/dmi/id/sys_vendor /proc/cpuinfo; do "
    "[ -r \"$p\" ] && echo READABLE:$p || ([ -e \"$p\" ] && echo EXISTS_NO_READ:$p || echo HIDDEN:$p); "
    "done; "
    "echo TCP_HEAD=$(cat /proc/net/tcp 2>&1 | head -n 6 | tr \"\\n\" \"|\"); "
    "echo MOUNTS_SUS=$(grep -iE \"ksu|magisk|overlay|/data/adb|zygisk|mumu|nemu|vbox\" /proc/mounts 2>&1 | head -n 5 | tr \"\\n\" \"|\"); "
    "echo CPUINFO_HEAD=$(head -n 3 /proc/cpuinfo 2>&1 | tr \"\\n\" \"|\")"
    "'"
)
print(adb.shell(app_cmd, ep).stdout)

print("=== 3. TELEPHONY STATE ===")
print(adb.shell("getprop | grep -iE 'gsm\\.|telephony|ril\\.|sim\\.' | head -n 30", ep).stdout)
print(adb.shell("dumpsys telephony.registry | grep -iE 'mServiceState|mCallState|mDataConnectionState|mSignalStrength|PhoneType|SimState' | head -n 25", ep).stdout)

print("=== 4. SENSOR SERVICE COMMANDS ===")
print(adb.shell("cmd sensorservice --help 2>&1 || dumpsys sensorservice --help 2>&1", ep).stdout[:1000])
print(adb.shell("ls -la /dev/*sensor* /sys/class/*sensor* /data/vendor/sensors 2>&1 | head -n 20", ep).stdout)

print("=== 5. PROC/NET/TCP RAW ===")
print(adb.shell("cat /proc/net/tcp /proc/net/tcp6 2>&1", ep).stdout)
