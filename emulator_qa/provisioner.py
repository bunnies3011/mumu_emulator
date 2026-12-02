"""Layered provisioning & verification for Phases 1-4 on MuMu Android 15."""

from __future__ import annotations

import glob
import random
import string
from pathlib import Path
from typing import Any

from .adb_client import AdbClient
from .downloader import locate_module_artifact
from .models import (
    ROOT_DIR,
    load_qa_config,
    load_stack_manifest,
)

LAYER_ORDER = [
    "L1_susfs",
    "L2_zygisk",
    "L3_hma_lsposed",
    "L4_deep_stealth",
    "L5_play_integrity",
    "L6_consistency",
]


def _random_android_hostname(prefix: str = "android-") -> str:
    suffix = "".join(random.choices("0123456789abcdef", k=16))
    return f"{prefix}{suffix}"


class Provisioner:
    """Installs and verifies hardening layers on a MuMu Stealth Clean instance."""

    def __init__(self, adb: AdbClient) -> None:
        self.adb = adb
        self.manifest = load_stack_manifest()
        self.qa_config = load_qa_config()

    def check_blocked_modules(self, serial: str) -> list[dict[str, str]]:
        """Detect dangerous/incompatible modules (ZygiskAssistant, TrickyStoreOSS)."""
        res = self.adb.shell_as_root("ls -1 /data/adb/modules 2>/dev/null || true", serial=serial)
        installed = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        hits: list[dict[str, str]] = []
        for mod_dir in installed:
            prop = self.adb.shell_as_root(
                f"cat /data/adb/modules/{mod_dir}/module.prop 2>/dev/null || true",
                serial=serial,
            ).stdout
            combined = f"{mod_dir}\n{prop}".lower()
            for rule in self.manifest.get("blocked_or_dangerous_modules", []):
                if rule["pattern"].lower() in combined:
                    hits.append(
                        {
                            "module_dir": mod_dir,
                            "matched_pattern": rule["pattern"],
                            "reason": rule["reason"],
                        }
                    )
        return hits

    def install_layer(
        self,
        serial: str,
        layer: str,
        include_optional: bool = False,
        auto_reboot: bool = True,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Provision a single layer (L1_susfs .. L6_consistency) and run layer verification."""
        if layer not in LAYER_ORDER:
            raise ValueError(f"Layer khong hop le: {layer}. Chon trong {LAYER_ORDER}")

        report: dict[str, Any] = {
            "layer": layer,
            "serial": serial,
            "dry_run": dry_run,
            "actions": [],
            "warnings": [],
            "errors": [],
            "verification": {},
        }

        if layer == "L6_consistency":
            return self._apply_consistency_layer(serial, report, dry_run=dry_run)

        needs_reboot = False
        modules = [m for m in self.manifest.get("modules", []) if m.get("layer") == layer]

        for mod in modules:
            mod_id = mod["id"]
            if not mod.get("enabled_by_default", True) and not include_optional:
                report["actions"].append(
                    {"module": mod_id, "status": "skipped_optional", "notes": mod.get("notes", "")}
                )
                continue

            if mod.get("conflicts_with"):
                report["warnings"].append(
                    f"Module '{mod_id}' co canh bao xung dot voi {mod['conflicts_with']}: {mod.get('notes', '')}"
                )

            if mod.get("source_type") == "custom_dropin":
                matched_files: list[Path] = []
                for pattern in mod.get("dropin_globs", []):
                    for match in sorted(glob.glob(str(ROOT_DIR / pattern))):
                        matched_files.append(Path(match))
                if not matched_files:
                    report["actions"].append(
                        {"module": mod_id, "status": "no_custom_files_found"}
                    )
                    continue
                for custom_zip in matched_files:
                    if dry_run:
                        report["actions"].append(
                            {"module": custom_zip.name, "status": "dry_run_install_ksu"}
                        )
                    else:
                        res = self.adb.install_ksu_module(custom_zip, serial=serial)
                        report["actions"].append(
                            {
                                "module": custom_zip.name,
                                "status": "installed" if res.ok else "failed",
                                "stdout": res.stdout.strip(),
                                "stderr": res.stderr.strip(),
                            }
                        )
                        if not res.ok:
                            report["errors"].append(f"Loi cai {custom_zip.name}: {res.stderr.strip()}")
                        elif mod.get("reboot_after"):
                            needs_reboot = True
                continue

            artifact = locate_module_artifact(mod_id)
            if not artifact:
                msg = f"Chua tai artifact cho '{mod_id}'. Hay chay: .\\run.cmd download"
                if mod.get("required"):
                    report["errors"].append(msg)
                else:
                    report["warnings"].append(msg)
                report["actions"].append({"module": mod_id, "status": "missing_artifact"})
                continue

            install_method = mod.get("install_method", "ksu_module")
            if dry_run:
                report["actions"].append(
                    {
                        "module": mod_id,
                        "artifact": str(artifact.name),
                        "status": f"dry_run_{install_method}",
                    }
                )
                continue

            if install_method == "auto_apk_or_ksu":
                if artifact.suffix.lower() == ".apk":
                    res = self.adb.install_apk(artifact, serial=serial)
                else:
                    res = self.adb.install_ksu_module(artifact, serial=serial)
            else:
                res = self.adb.install_ksu_module(artifact, serial=serial)

            report["actions"].append(
                {
                    "module": mod_id,
                    "artifact": str(artifact.name),
                    "status": "installed" if res.ok else "failed",
                    "stdout": res.stdout.strip(),
                    "stderr": res.stderr.strip(),
                }
            )
            if not res.ok:
                report["errors"].append(f"Loi cai {mod_id}: {res.stderr.strip() or res.stdout.strip()}")
            elif mod.get("reboot_after"):
                needs_reboot = True

        # Layer-specific post-install configs (before reboot where applicable)
        if not dry_run:
            if layer == "L4_deep_stealth":
                self._configure_susfs_rules(serial, report)
            elif layer == "L5_play_integrity":
                self._configure_tricky_store_and_pif(serial, report)

            if needs_reboot and auto_reboot and not report["errors"]:
                report["actions"].append({"action": "reboot", "status": "rebooting"})
                self.adb.reboot(serial=serial)
                booted = self.adb.wait_for_boot(serial=serial, timeout_sec=180)
                report["actions"].append({"action": "wait_for_boot", "booted": booted})
                if not booted:
                    report["errors"].append("Qua thoi gian cho emulator khoi dong lai sau khi cai module.")

            report["verification"] = self.verify_layer(serial, layer)

        return report

    def _configure_susfs_rules(self, serial: str, report: dict[str, Any]) -> None:
        """Apply SUSFS hide paths and optional uname spoof from qa_config.json."""
        susfs_cfg = self.qa_config.get("susfs_config", {})
        ksu_bin = self.adb.detect_ksu_binary(serial=serial) or "ksud"

        # Check if ksu_susfs helper or `ksud susfs` exists
        probe = self.adb.shell_as_root(
            f'if command -v ksu_susfs >/dev/null 2>&1; then echo "ksu_susfs"; '
            f'elif "{ksu_bin}" susfs version >/dev/null 2>&1; then echo "{ksu_bin} susfs"; '
            f'else echo "NONE"; fi',
            serial=serial,
        ).stdout.strip()

        if probe == "NONE" or not probe:
            report["warnings"].append(
                "Khong tim thay lenh ksu_susfs hoac ksud susfs; bo qua cau hinh rule SUSFS bo sung."
            )
            return

        for path in susfs_cfg.get("extra_sus_paths", []):
            res = self.adb.shell_as_root(f'{probe} add_sus_path "{path}"', serial=serial)
            report["actions"].append(
                {"action": f"susfs_add_path:{path}", "ok": res.ok, "out": res.stdout.strip()}
            )

        if susfs_cfg.get("spoof_uname_enabled", False):
            sysname = susfs_cfg.get("uname_sysname", "Linux")
            nodename = susfs_cfg.get("uname_nodename", "localhost")
            rel = susfs_cfg.get("uname_release", "default")
            ver = susfs_cfg.get("uname_version", "default")
            mach = susfs_cfg.get("uname_machine", "aarch64")
            cmd = f'{probe} set_uname "{sysname}" "{nodename}" "{rel}" "{ver}" "{mach}"'
            res = self.adb.shell_as_root(cmd, serial=serial)
            report["actions"].append(
                {"action": "susfs_set_uname", "ok": res.ok, "cmd": cmd, "out": res.stdout.strip()}
            )
        else:
            report["actions"].append(
                {
                    "action": "susfs_set_uname",
                    "status": "disabled_by_default",
                    "notes": "Bat susfs_config.spoof_uname_enabled=true trong qa_config.json cho mốc ablation T2c.",
                }
            )

    def _configure_tricky_store_and_pif(self, serial: str, report: dict[str, Any]) -> None:
        """Push target.txt (GMS + Play Store + target clone app) and optional keybox.xml."""
        ts_cfg = self.qa_config.get("tricky_store", {})
        target_pkgs = list(ts_cfg.get("target_packages", ["com.google.android.gms", "com.android.vending"]))
        app_pkg = self.qa_config.get("target_app", {}).get("package_name")
        if app_pkg and app_pkg != "com.example.yourcloneapp" and app_pkg not in target_pkgs:
            target_pkgs.append(app_pkg)

        self.adb.shell_as_root("mkdir -p /data/adb/tricky_store", serial=serial)
        # Append '!' (generate-cert mode) so Tricky Store spoofs locked bootloader + TrustedEnvironment on MuMu
        formatted_pkgs = [p if p.endswith("!") else f"{p}!" for p in target_pkgs]
        target_content = "\\n".join(formatted_pkgs)
        res = self.adb.shell_as_root(
            f'printf "{target_content}\\n" > /data/adb/tricky_store/target.txt',
            serial=serial,
        )
        report["actions"].append(
            {"action": "tricky_store_target_txt", "packages": target_pkgs, "ok": res.ok}
        )

        kb_rel = ts_cfg.get("keybox_local_path", "modules/custom/keybox.xml")
        kb_local = ROOT_DIR / kb_rel
        if kb_local.is_file():
            push_res = self.adb.push(kb_local, "/data/local/tmp/_keybox.xml", serial=serial)
            if push_res.ok:
                mv_res = self.adb.shell_as_root(
                    "mv /data/local/tmp/_keybox.xml /data/adb/tricky_store/keybox.xml && "
                    "chmod 600 /data/adb/tricky_store/keybox.xml",
                    serial=serial,
                )
                report["actions"].append({"action": "push_keybox_xml", "ok": mv_res.ok})
        else:
            report["warnings"].append(
                f"Khong tim thay {kb_rel}. Khong co keybox.xml hop le, Play Integrity tren emulator "
                "thuong chi dat BASIC hoac fail DEVICE/STRONG."
            )

    def _apply_consistency_layer(
        self,
        serial: str,
        report: dict[str, Any],
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Phase 4: Align timezone, locale, hostname, and optional HTTP proxy with proxy region."""
        cfg = self.qa_config.get("consistency_target", {})
        tz = cfg.get("expected_timezone", "Asia/Singapore")
        locale = cfg.get("expected_locale", "en-SG")
        hostname = _random_android_hostname(cfg.get("hostname_prefix", "android-"))
        proxy_host = cfg.get("proxy_host", "").strip()
        proxy_port = int(cfg.get("proxy_port", 0) or 0)

        commands = [
            ("set_timezone", f'setprop persist.sys.timezone "{tz}"'),
            ("set_locale", f'setprop persist.sys.locale "{locale}"'),
            ("set_hostname", f'setprop net.hostname "{hostname}"'),
        ]
        if proxy_host and proxy_port > 0:
            commands.append(
                (
                    "set_global_proxy",
                    f'settings put global http_proxy "{proxy_host}:{proxy_port}"',
                )
            )

        for name, cmd in commands:
            if dry_run:
                report["actions"].append({"action": name, "cmd": cmd, "status": "dry_run"})
            else:
                res = self.adb.shell_as_root(cmd, serial=serial)
                report["actions"].append(
                    {"action": name, "cmd": cmd, "ok": res.ok, "stderr": res.stderr.strip()}
                )

        if not dry_run:
            report["verification"] = self.verify_layer(serial, "L6_consistency")
        return report

    def verify_layer(self, serial: str, layer: str) -> dict[str, Any]:
        """Run concrete post-install verification probes for the given layer."""
        ksu_bin = self.adb.detect_ksu_binary(serial=serial)

        if layer == "L1_susfs":
            if not ksu_bin:
                return {"passed": False, "reason": "Khong tim thay dusk/ksud"}
            ver = self.adb.shell_as_root(f'"{ksu_bin}" susfs version 2>&1', serial=serial).stdout.strip()
            sup = self.adb.shell_as_root(f'"{ksu_bin}" susfs support 2>&1', serial=serial).stdout.strip()
            passed = ("supported" in sup.lower()) or bool(ver and "v" in ver.lower() and "error" not in ver.lower())
            return {
                "passed": passed,
                "ksu_binary": ksu_bin,
                "susfs_version": ver,
                "susfs_support": sup,
            }

        if layer == "L2_zygisk":
            mods = self.adb.shell_as_root("ls -1 /data/adb/modules 2>/dev/null", serial=serial).stdout
            has_zn = "zygisksu" in mods.lower() or "zygisknext" in mods.lower()
            no_mount = self.adb.shell_as_root(
                "[ -e /data/adb/zygisksu/no_mount_znctl ] && echo YES || echo NO",
                serial=serial,
            ).stdout.strip()
            return {
                "passed": has_zn,
                "zygisk_next_detected": has_zn,
                "no_mount_znctl_flag": no_mount == "YES",
                "note": "no_mount_znctl la co cua ZygiskNext (khong phai bang chung duy nhat cua Shamiko).",
            }

        if layer == "L3_hma_lsposed":
            mods = self.adb.shell_as_root("ls -1 /data/adb/modules 2>/dev/null", serial=serial).stdout
            has_lsp = "lsposed" in mods.lower()
            hma_pkg = self.adb.shell("pm list packages | grep -iE 'hma|hidemyapplist'", serial=serial).stdout.strip()
            return {
                "passed": has_lsp and bool(hma_pkg),
                "lsposed_module_present": has_lsp,
                "hma_package": hma_pkg,
                "manual_action_required": (
                    "Mo LSPosed Manager -> Modules -> kich hoat HMA-OSS voi scope 'System Framework', "
                    "sau do tao template blacklist an cac app root/module doi voi app clone."
                ),
            }

        if layer == "L4_deep_stealth":
            blocked = self.check_blocked_modules(serial)
            uname_a = self.adb.shell("uname -a", serial=serial).stdout.strip()
            hostname = self.adb.shell("getprop net.hostname", serial=serial).stdout.strip()
            return {
                "passed": len(blocked) == 0,
                "blocked_modules_found": blocked,
                "uname": uname_a,
                "net_hostname": hostname,
            }

        if layer == "L5_play_integrity":
            blocked = self.check_blocked_modules(serial)
            has_ts = self.adb.shell_as_root(
                "[ -d /data/adb/modules/tricky_store ] && echo YES || echo NO",
                serial=serial,
            ).stdout.strip()
            has_kb = self.adb.shell_as_root(
                "[ -f /data/adb/tricky_store/keybox.xml ] && echo YES || echo NO",
                serial=serial,
            ).stdout.strip()
            return {
                "passed": (has_ts == "YES") and len(blocked) == 0,
                "tricky_store_installed": has_ts == "YES",
                "keybox_present": has_kb == "YES",
                "blocked_modules_found": blocked,
            }

        if layer == "L6_consistency":
            cfg = self.qa_config.get("consistency_target", {})
            tz = self.adb.shell("getprop persist.sys.timezone", serial=serial).stdout.strip()
            loc = self.adb.shell("getprop persist.sys.locale", serial=serial).stdout.strip()
            hn = self.adb.shell("getprop net.hostname", serial=serial).stdout.strip()
            passed = (tz == cfg.get("expected_timezone")) and bool(hn)
            return {
                "passed": passed,
                "timezone": tz,
                "expected_timezone": cfg.get("expected_timezone"),
                "locale": loc,
                "expected_locale": cfg.get("expected_locale"),
                "hostname": hn,
            }

        return {"passed": False, "reason": f"Unknown layer {layer}"}
