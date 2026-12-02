"""Build reproducible KernelSU module `mumu_aurora_stealth.zip` (v2.0.0) for MuMu 6.8.15 (Android 15)."""

from __future__ import annotations

import zipfile
from pathlib import Path

OUT_ZIP = Path(__file__).resolve().parent.parent / "modules" / "custom" / "mumu_aurora_stealth.zip"

MODULE_PROP = """id=mumu_aurora_stealth
name=MuMu Aurora Hardware & Deep Stealth
version=v2.1.0
versionCode=210
author=emulator_qa_harness
description=Hardens MuMu Android 15 (6.1.90-perf+) to Xiaomi 14 Ultra (aurora / SM8650): KernelSU selinux_hide + kernel_umount, vbox/nemux/x64/hardware/fingerprint/telephony/baseband resetprop, Snapdragon 8 Gen 3 /proc/cpuinfo bind-mount, /sys/class/dmi/id mask, randomized net.hostname, natural battery, and quiet-ADB watchdog (hides TCP 5555 during QA tests).
"""

FAKE_CPUINFO = """Processor\t: AArch64 Processor rev 1 (aarch64)
processor\t: 0
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd80
CPU revision\t: 1

processor\t: 1
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd81
CPU revision\t: 0

processor\t: 2
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd81
CPU revision\t: 0

processor\t: 3
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd81
CPU revision\t: 0

processor\t: 4
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd81
CPU revision\t: 0

processor\t: 5
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd81
CPU revision\t: 0

processor\t: 6
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd82
CPU revision\t: 0

processor\t: 7
BogoMIPS\t: 38.40
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 sve asimdfhm dit uscat ilrcpc flagm sb paca pacg dcpodp sve2 sveaes svepmull svebitperm svesha3 svesm4 flagm2 frint svei8mm svebf16 i8mm bf16 dgh bti
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x0
CPU part\t: 0xd82
CPU revision\t: 0

Hardware\t: Qualcomm Technologies, Inc SM8650
"""

POST_FS_DATA_SH = r"""#!/system/bin/sh
MODDIR=${0%/*}
LOG="$MODDIR/stealth.log"
echo "[post-fs-data v2.0] $(date)" > "$LOG"

KSU_BIN="/system/xbin/dusk"
[ -x "$KSU_BIN" ] || KSU_BIN="/data/adb/ksud"
[ -x "$KSU_BIN" ] || KSU_BIN="ksud"

# 1. Enable KernelSU built-in kernel stealth features
"$KSU_BIN" feature set kernel_umount 1 >> "$LOG" 2>&1 || true
"$KSU_BIN" feature set selinux_hide 1 >> "$LOG" 2>&1 || true
"$KSU_BIN" feature save >> "$LOG" 2>&1 || true

# 2. Delete hypervisor / emulator indicator props
for p in \
  ro.build.hv.platform \
  ro.build.version.nemux \
  ro.build.version.x64 \
  qemu.hw.mainkeys \
  ro.kernel.qemu \
  ro.boot.qemu \
  ro.boot.qemu.avd_name \
  ro.boot.qemu.gltransport \
  ro.boot.qemu.gles \
  ro.hardware.virtual_device; do
  "$KSU_BIN" resetprop --delete "$p" >> "$LOG" 2>&1 || true
done

set_prop() {
  "$KSU_BIN" resetprop -n "$1" "$2" >> "$LOG" 2>&1 || true
}

# 3. Align hardware & build props to Xiaomi 14 Ultra (aurora / SM8650 / pineapple)
set_prop ro.product.brand Xiaomi
set_prop ro.product.manufacturer Xiaomi
set_prop ro.product.device aurora
set_prop ro.product.name aurora
set_prop ro.product.model 24030PN60G
set_prop ro.product.system.brand Xiaomi
set_prop ro.product.system.manufacturer Xiaomi
set_prop ro.product.system.device aurora
set_prop ro.product.system.name aurora
set_prop ro.product.system.model 24030PN60G
set_prop ro.product.vendor.brand Xiaomi
set_prop ro.product.vendor.manufacturer Xiaomi
set_prop ro.product.vendor.device aurora
set_prop ro.product.vendor.name aurora
set_prop ro.product.vendor.model 24030PN60G
set_prop ro.product.odm.brand Xiaomi
set_prop ro.product.odm.device aurora
set_prop ro.product.product.brand Xiaomi
set_prop ro.product.product.device aurora
set_prop ro.build.product aurora
set_prop ro.board.platform pineapple
set_prop ro.hardware qcom
set_prop ro.hardware.chipname SM8650
set_prop ro.soc.manufacturer QTI
set_prop ro.soc.model SM8650
set_prop ro.boot.hardware qcom
set_prop ro.boot.verifiedbootstate green
set_prop ro.boot.flash.locked 1
set_prop ro.boot.vbmeta.device_state locked
set_prop ro.debuggable 0
set_prop ro.secure 1
set_prop ro.build.type user
set_prop ro.build.tags release-keys

# 4. Bind-mount fake Snapdragon 8 Gen 3 /proc/cpuinfo from neutral tmpfs path
STAGE="/dev/.sys_hw_cache"
mkdir -p "$STAGE"
mount -t tmpfs -o mode=0755,size=32M tmpfs "$STAGE" >> "$LOG" 2>&1 || true
cp -f "$MODDIR/fake_cpuinfo" "$STAGE/cpuinfo"
chmod 0444 "$STAGE/cpuinfo"
mount -o bind "$STAGE/cpuinfo" /proc/cpuinfo >> "$LOG" 2>&1 || true

# 5. Mask /sys/class/dmi/id (hides NiohBox / innotek GmbH / VirtualBox DMI strings)
if [ -d /sys/class/dmi/id ]; then
  mount -t tmpfs -o ro,mode=0555,size=64k tmpfs /sys/class/dmi/id >> "$LOG" 2>&1 || true
fi

# 6. Randomize net.hostname on every boot
RAND_HEX=$(od -An -tx1 -N 8 /dev/urandom 2>/dev/null | tr -d ' \n')
[ -n "$RAND_HEX" ] || RAND_HEX="7a4e91c0b2d3f816"
set_prop net.hostname "android-${RAND_HEX}"

echo "[post-fs-data v2.0] done hostname=android-${RAND_HEX}" >> "$LOG"
"""

SERVICE_SH = r"""#!/system/bin/sh
MODDIR=${0%/*}
LOG="$MODDIR/stealth.log"

KSU_BIN="/system/xbin/dusk"
[ -x "$KSU_BIN" ] || KSU_BIN="/data/adb/ksud"
[ -x "$KSU_BIN" ] || KSU_BIN="ksud"

# Wait for Android boot completed before late-stage props, telephony, lockdown & watchdog
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 60 ]; do
  sleep 2
  i=$((i + 1))
done

set_prop() {
  "$KSU_BIN" resetprop -n "$1" "$2" >> "$LOG" 2>&1 || true
}

# Re-assert key hardware, fingerprint & ABI props that MuMu init services may overwrite
for p in ro.build.hv.platform ro.build.version.nemux ro.build.version.x64 qemu.hw.mainkeys; do
  "$KSU_BIN" resetprop --delete "$p" >> "$LOG" 2>&1 || true
done
AURORA_FP="Xiaomi/aurora_global/aurora:15/AQ3A.240627.003/OS2.0.102.0.VNAMIXM:user/release-keys"
set_prop ro.build.fingerprint "$AURORA_FP"
set_prop ro.product.build.fingerprint "$AURORA_FP"
set_prop ro.system.build.fingerprint "$AURORA_FP"
set_prop ro.vendor.build.fingerprint "$AURORA_FP"
set_prop ro.product.device aurora
set_prop ro.product.name aurora
set_prop ro.board.platform pineapple
set_prop ro.hardware qcom
set_prop ro.product.cpu.abilist arm64-v8a,armeabi-v7a,armeabi
set_prop ro.product.cpu.abilist64 arm64-v8a
set_prop ro.product.cpu.abilist32 armeabi-v7a,armeabi

# Load regional consistency config (timezone, locale, carrier, MCC/MNC)
TARGET_TZ="Asia/Singapore"
TARGET_LOCALE="en-SG"
CARRIER_ALPHA="Singtel"
CARRIER_ISO="sg"
CARRIER_NUMERIC="52501"
if [ -f "$MODDIR/consistency.conf" ]; then
  . "$MODDIR/consistency.conf"
fi

[ -n "$TARGET_TZ" ] && setprop persist.sys.timezone "$TARGET_TZ"
[ -n "$TARGET_LOCALE" ] && setprop persist.sys.locale "$TARGET_LOCALE"

# Fix Telephony / Carrier / Baseband / RIL leaks (removes CHINA MOBILE + reference-ril 1.0 + 1.0.0.0)
set_prop gsm.operator.alpha "$CARRIER_ALPHA"
set_prop gsm.operator.iso-country "$CARRIER_ISO"
set_prop gsm.operator.numeric "$CARRIER_NUMERIC"
set_prop gsm.sim.operator.alpha "$CARRIER_ALPHA"
set_prop gsm.sim.operator.iso-country "$CARRIER_ISO"
set_prop gsm.sim.operator.numeric "$CARRIER_NUMERIC"
set_prop gsm.network.type "LTE"
set_prop gsm.version.baseband "MPSS.DE.5.0-01247-PINEAPPLE_GEN_PACK-1"
set_prop gsm.version.ril-impl "Qualcomm RIL 1.0"

# NOTE: Do NOT bind-mount /system/etc/mumu-configs because doing so injects a visible
# `tmpfs /system/etc/mumu-configs` entry into /proc/mounts. Handle app-level path hiding
# via LSPosed (HideMyAndroid / PrivacyKit) while keeping /proc/mounts completely clean.

# Re-assert randomized hostname if overwritten
HN=$(getprop net.hostname)
case "$HN" in
  ""|*mumu*|*nemu*|*DESKTOP*|*localhost*)
    RAND_HEX=$(od -An -tx1 -N 8 /dev/urandom 2>/dev/null | tr -d ' \n')
    [ -n "$RAND_HEX" ] || RAND_HEX="7a4e91c0b2d3f816"
    set_prop net.hostname "android-${RAND_HEX}"
    ;;
esac

# Natural discharging battery state (avoid static 100% AC heuristic)
dumpsys battery set ac 0 >> "$LOG" 2>&1 || true
dumpsys battery set usb 0 >> "$LOG" 2>&1 || true
dumpsys battery set level 71 >> "$LOG" 2>&1 || true
dumpsys battery set temp 318 >> "$LOG" 2>&1 || true

# Start quiet-ADB watchdog in KernelSU's cgroup (OUTSIDE adbd cgroup so it survives `stop adbd`).
# Trigger file format: "<seconds>|<optional_component_to_start>"
# Example: "15|com.shopee.vn/.ui.MainActivity"
WATCHDOG_PIDFILE="/dev/.sys_hw_cache/quiet_adb.pid"
if [ -f "$WATCHDOG_PIDFILE" ]; then
  OLD_PID=$(cat "$WATCHDOG_PIDFILE" 2>/dev/null)
  [ -n "$OLD_PID" ] && kill "$OLD_PID" 2>/dev/null || true
fi

(
  echo $$ > "$WATCHDOG_PIDFILE"
  TRIGGER="/data/local/tmp/.qa_quiet_adb_trigger"
  PROOF="/data/local/tmp/.qa_quiet_adb_tcp.txt"
  while true; do
    if [ -f "$TRIGGER" ]; then
      SPEC=$(cat "$TRIGGER" 2>/dev/null)
      rm -f "$TRIGGER"
      SECS=$(echo "$SPEC" | cut -d'|' -f1)
      COMP=$(echo "$SPEC" | cut -d'|' -f2)
      case "$SECS" in
        ''|*[!0-9]*) SECS=12 ;;
      esac
      echo "[quiet-adb] $(date) stopping adbd for ${SECS}s comp=${COMP}" >> "$LOG"
      stop adbd
      sleep 1
      cat /proc/net/tcp /proc/net/tcp6 > "$PROOF" 2>&1 || true
      if [ -n "$COMP" ] && [ "$COMP" != "$SECS" ]; then
        am start -W -n "$COMP" >> "$LOG" 2>&1 || true
      fi
      sleep "$SECS"
      start adbd
      echo "[quiet-adb] $(date) restarted adbd" >> "$LOG"
    fi
    sleep 1
  done
) </dev/null >/dev/null 2>&1 &

echo "[service v2.0] $(date) completed" >> "$LOG"
"""

CONSISTENCY_CONF = """TARGET_TZ=Asia/Singapore
TARGET_LOCALE=en-SG
CARRIER_ALPHA=Singtel
CARRIER_ISO=sg
CARRIER_NUMERIC=52501
"""


def build() -> Path:
    OUT_ZIP.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("module.prop", MODULE_PROP.replace("\r\n", "\n"))
        zf.writestr("fake_cpuinfo", FAKE_CPUINFO.replace("\r\n", "\n"))
        zf.writestr("post-fs-data.sh", POST_FS_DATA_SH.replace("\r\n", "\n"))
        zf.writestr("service.sh", SERVICE_SH.replace("\r\n", "\n"))
        zf.writestr("consistency.conf", CONSISTENCY_CONF.replace("\r\n", "\n"))
    return OUT_ZIP


if __name__ == "__main__":
    p = build()
    print(f"Built {p} ({p.stat().st_size} bytes)")
