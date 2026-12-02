"""Phase 6 Automated Troubleshooter (Doctor) for MuMu Android 15 + KernelSU Next + SUSFS."""

from __future__ import annotations

from typing import Any

from .adb_client import AdbClient
from .provisioner import Provisioner
from .snapshot import SnapshotCollector


class Doctor:
    """Runs Phase 6 diagnostics against a connected MuMu instance."""

    def __init__(self, adb: AdbClient) -> None:
        self.adb = adb
        self.provisioner = Provisioner(adb)
        self.snapshotter = SnapshotCollector(adb)

    def diagnose(self, serial: str) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []

        # 1. Root & dusk/ksud check
        ksu_bin = self.adb.detect_ksu_binary(serial=serial)
        checks.append(
            {
                "id": "ksu_binary",
                "status": "OK" if ksu_bin else "FAIL",
                "detail": f"Phat hien {ksu_bin}" if ksu_bin else "Khong tim thay /system/xbin/dusk hoac ksud",
                "fix": "Bat Root permission trong MuMu Settings va reboot." if not ksu_bin else "",
            }
        )

        # 2. SUSFS or KernelSU native kernel-stealth (kernel_umount + selinux_hide) verification
        susfs_ver = self.provisioner.verify_layer(serial, "L1_susfs")
        feat_out = ""
        if ksu_bin:
            feat_out = self.adb.shell_as_root(f'"{ksu_bin}" feature list 2>&1', serial=serial).stdout
        has_native_stealth = ("kernel_umount" in feat_out and "[ENABLED" in feat_out and "selinux_hide" in feat_out)
        selinux_hide_on = any("selinux_hide" in ln and "ENABLED" in ln for ln in feat_out.splitlines())
        umount_on = any("kernel_umount" in ln and "ENABLED" in ln for ln in feat_out.splitlines())

        if susfs_ver.get("passed"):
            checks.append(
                {
                    "id": "kernel_stealth",
                    "status": "OK",
                    "detail": f"SUSFS LKM active: version='{susfs_ver.get('susfs_version', '')}', support='{susfs_ver.get('susfs_support', '')}'",
                    "fix": "",
                }
            )
        elif has_native_stealth and umount_on and selinux_hide_on:
            checks.append(
                {
                    "id": "kernel_stealth",
                    "status": "OK",
                    "detail": "KernelSU native stealth active: kernel_umount=ENABLED, selinux_hide=ENABLED (MuMu 6.1.90-perf+ khong tuong thich GKI susfs_lkm_x64).",
                    "fix": "",
                }
            )
        else:
            checks.append(
                {
                    "id": "kernel_stealth",
                    "status": "FAIL",
                    "detail": f"SUSFS chua nap va KernelSU native stealth chua bat du (umount={umount_on}, selinux_hide={selinux_hide_on}).",
                    "fix": "Bat 'dusk feature set kernel_umount 1 && dusk feature set selinux_hide 1 && dusk feature save' hoac cai susfs_lkm_x64 dung KMI.",
                }
            )

        # 3. Blocked / conflicting modules (ZygiskAssistant -> Houdini crash; TrickyStoreOSS -> unlocked BL)
        blocked = self.provisioner.check_blocked_modules(serial)
        checks.append(
            {
                "id": "blocked_modules",
                "status": "FAIL" if blocked else "OK",
                "detail": f"Phat hien module nguy hiem: {blocked}" if blocked else "Khong phat hien ZygiskAssistant / TrickyStoreOSS",
                "fix": (
                    "Vo hieu hoa ngay (touch /data/adb/modules/<id>/disable) hoac go module bi xung dot va reboot."
                    if blocked
                    else ""
                ),
            }
        )

        # 4. SUSFS + Shamiko overlap check
        mods_out = self.adb.shell_as_root("ls -1 /data/adb/modules 2>/dev/null || true", serial=serial).stdout.lower()
        has_shamiko = "shamiko" in mods_out
        if has_shamiko and susfs_ver.get("passed"):
            checks.append(
                {
                    "id": "susfs_shamiko_overlap",
                    "status": "WARN",
                    "detail": "Dang chay dong thoi ca SUSFS va Shamiko.",
                    "fix": "Can nhac tat Shamiko neu gap xung dot umount/denylist; SUSFS da an mount/path o tang kernel.",
                }
            )
        else:
            checks.append(
                {
                    "id": "susfs_shamiko_overlap",
                    "status": "OK",
                    "detail": "Khong co chong cheo SUSFS + Shamiko.",
                    "fix": "",
                }
            )

        # 5. Houdini / ARM64 translation library presence
        houdini_check = self.adb.shell(
            '[ -f /system/lib64/libhoudini.so -o -f /system/lib64/arm64/nb/libhoudini.so ] && echo OK || echo MISSING',
            serial=serial,
        ).stdout.strip()
        checks.append(
            {
                "id": "houdini_arm64",
                "status": "OK" if houdini_check == "OK" else "WARN",
                "detail": "Lop dich ARM64 (libhoudini) san sang" if houdini_check == "OK" else "Khong thay libhoudini.so — app arm64-only co the crash EM_AARCH64",
                "fix": "Kiem tra xem ZygiskAssistant hoac module nao da va libnativebridge.so hay khong." if houdini_check != "OK" else "",
            }
        )

        # 6. LSPosed-Irena & HMA-OSS check
        hma_ver = self.provisioner.verify_layer(serial, "L3_hma_lsposed")
        checks.append(
            {
                "id": "lsposed_hma",
                "status": "OK" if hma_ver.get("passed") else "WARN",
                "detail": f"lsposed={hma_ver.get('lsposed_module_present')}, hma={hma_ver.get('hma_package') or 'none'}",
                "fix": "Cai LSPosed-Irena + HMA-OSS va bat scope System Framework neu HMA bao system service not running." if not hma_ver.get("passed") else "",
            }
        )

        # 7. Tricky Store & Keybox check
        ts_ver = self.provisioner.verify_layer(serial, "L5_play_integrity")
        checks.append(
            {
                "id": "tricky_store",
                "status": "OK" if (ts_ver.get("tricky_store_installed") and ts_ver.get("keybox_present")) else "WARN",
                "detail": f"installed={ts_ver.get('tricky_store_installed')}, keybox={ts_ver.get('keybox_present')}",
                "fix": "Dung Tricky Store goc (5ec1cff) + dat keybox.xml hop le tai /data/adb/tricky_store/keybox.xml neu can DEVICE/STRONG integrity." if not ts_ver.get("keybox_present") else "",
            }
        )

        # 8. Snapshot leak summary (uname, GPU, sensors, network consistency)
        snap = self.snapshotter.collect(serial=serial, label="doctor_probe")
        audit = snap.get("audit", {})
        checks.append(
            {
                "id": "stealth_audit",
                "status": "OK" if audit.get("stealth_score", 0) >= 80 else "WARN",
                "detail": (
                    f"Stealth Score = {audit.get('stealth_score')}/100 "
                    f"(CRITICAL={audit.get('severity_counts', {}).get('CRITICAL', 0)}, "
                    f"HIGH={audit.get('severity_counts', {}).get('HIGH', 0)})"
                ),
                "fix": "Chay '.\\run.cmd snapshot' de xem chi tiet tung tin hieu dang ro ri." if audit.get("stealth_score", 0) < 80 else "",
            }
        )

        return {
            "serial": serial,
            "checks": checks,
            "summary": {
                "ok": sum(1 for c in checks if c["status"] == "OK"),
                "warn": sum(1 for c in checks if c["status"] == "WARN"),
                "fail": sum(1 for c in checks if c["status"] == "FAIL"),
            },
        }
