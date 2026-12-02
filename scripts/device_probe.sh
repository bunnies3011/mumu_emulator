#!/system/bin/sh
# Lightweight device probe executed over adb shell (works both non-root and root).
# Outputs sectioned markers for reliable parsing by emulator_qa/snapshot.py.

echo "===SECTION:UNAME==="
uname -a 2>/dev/null || true

echo "===SECTION:UNAME_M==="
uname -m 2>/dev/null || true

echo "===SECTION:GETENFORCE==="
getenforce 2>&1 || true

echo "===SECTION:ID==="
id 2>/dev/null || true

echo "===SECTION:PROC_VERSION==="
cat /proc/version 2>/dev/null || true

echo "===SECTION:CPUINFO==="
cat /proc/cpuinfo 2>/dev/null | head -n 80 || true

echo "===SECTION:MOUNTS==="
cat /proc/mounts 2>/dev/null | grep -iE "ksu|magisk|overlay|/data/adb|zygisk|nemu|mumu|vbox|susfs" || true

echo "===SECTION:DMI==="
for f in /sys/class/dmi/id/product_name /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/board_vendor /sys/class/dmi/id/bios_vendor; do
  if [ -r "$f" ]; then
    echo "$f=$(cat "$f" 2>/dev/null)"
  fi
done

echo "===SECTION:THERMAL==="
for z in /sys/class/thermal/thermal_zone*; do
  if [ -d "$z" ]; then
    t=$(cat "$z/type" 2>/dev/null || echo "?")
    v=$(cat "$z/temp" 2>/dev/null || echo "?")
    echo "$(basename "$z"):$t=$v"
  fi
done | head -n 20

echo "===SECTION:IP_ADDR==="
ip addr 2>/dev/null || ifconfig 2>/dev/null || true

echo "===SECTION:PROC_NET_TCP==="
cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | head -n 120 || true

echo "===SECTION:MAPS_SELF==="
cat /proc/self/maps 2>/dev/null | grep -iE "houdini|nb|qemu|mumu|nemu|frida|zygisk|lsposed" | head -n 40 || true

echo "===SECTION:END==="
