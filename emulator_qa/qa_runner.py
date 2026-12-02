"""Phase 5 QA Matrix Runner (T1 Dirty, T2/T2a/T2b Clean, T3 Real Device, T4 Frida)."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adb_client import AdbClient
from .downloader import locate_module_artifact
from .models import (
    EVIDENCE_DIR,
    ROOT_DIR,
    ScenarioResult,
    load_qa_config,
    save_json,
)
from .snapshot import SnapshotCollector


class QARunner:
    """Executes repeatable QA scenarios and bundles full evidence (snapshot + logcat + screenshot)."""

    def __init__(self, adb: AdbClient, sleep_fn=time.sleep) -> None:
        self.adb = adb
        self.qa_config = load_qa_config()
        self.snapshotter = SnapshotCollector(adb)
        self._sleep = sleep_fn

    def resolve_serial(self, scenario_id: str, explicit_serial: str | None = None) -> str:
        if explicit_serial:
            return explicit_serial
        scenario = self.qa_config["scenarios"][scenario_id]
        inst_key = scenario["instance_key"]
        inst = self.qa_config["mumu_instances"].get(inst_key, {})
        serial = inst.get("adb_serial", "").strip()
        if serial:
            return serial
        # Auto-pick first non-localhost device for T3 real_device
        if inst_key == "real_device":
            for dev in self.adb.devices():
                if dev.get("state") == "device" and not dev["serial"].startswith("127.0.0.1:"):
                    return dev["serial"]
        raise RuntimeError(
            f"Chua cau hinh adb_serial cho kich ban '{scenario_id}' (instance '{inst_key}'). "
            "Hay cap nhat configs/qa_config.json hoac truyen --serial <serial>."
        )

    def _start_frida_server(self, serial: str) -> tuple[bool, str]:
        frida_bin = locate_module_artifact("frida_server_x86_64")
        if not frida_bin:
            return False, "Chua tai frida-server x86_64. Hay chay: .\\run.cmd download"
        remote = "/data/local/tmp/frida-server"
        push_res = self.adb.push(frida_bin, remote, serial=serial)
        if not push_res.ok:
            return False, f"Push frida-server that bai: {push_res.stderr}"
        self.adb.shell_as_root(f"chmod 755 {remote}", serial=serial)
        self.adb.shell_as_root("pkill -f frida-server 2>/dev/null || true", serial=serial)
        self.adb.shell_as_root(
            f"nohup {remote} -D </dev/null >/data/local/tmp/frida.log 2>&1 &",
            serial=serial,
            timeout=15,
        )
        self._sleep(2)
        ps_out = self.adb.shell_as_root("pidof frida-server || pgrep -f frida-server", serial=serial).stdout.strip()
        return bool(ps_out), f"frida-server pid={ps_out}" if ps_out else "Khong thay process frida-server"

    def _stop_frida_server(self, serial: str) -> None:
        self.adb.shell_as_root("pkill -f frida-server 2>/dev/null || true", serial=serial)

    def run_scenario(
        self,
        scenario_id: str,
        run_dir: Path,
        explicit_serial: str | None = None,
        observe_seconds: int | None = None,
        skip_app_launch: bool = False,
        quiet_adb: bool = False,
    ) -> ScenarioResult:
        if scenario_id not in self.qa_config["scenarios"]:
            raise ValueError(f"Kich ban khong ton tai: {scenario_id}")

        scenario = self.qa_config["scenarios"][scenario_id]
        app_cfg = self.qa_config["target_app"]
        serial = self.resolve_serial(scenario_id, explicit_serial=explicit_serial)

        if ":" in serial:
            self.adb.connect(serial)

        scen_dir = run_dir / scenario["name"]
        scen_dir.mkdir(parents=True, exist_ok=True)
        started_at = datetime.now(timezone.utc).isoformat()

        # Record `adb devices -l` evidence
        dev_list = self.adb.devices()
        save_json(scen_dir / "adb_devices.json", dev_list)

        notes: list[str] = []
        frida_started = False
        if scenario.get("attach_frida", False):
            ok, msg = self._start_frida_server(serial)
            frida_started = ok
            notes.append(f"Frida: {msg}")

        # Step 1: Pre-test Consistency Snapshot
        snapshot = self.snapshotter.collect(serial=serial, output_dir=scen_dir, label=scenario["name"])
        audit = snapshot.get("audit", {})

        # Step 2: Optional APK install / clear data / launch
        pkg = app_cfg.get("package_name", "")
        activity = app_cfg.get("main_activity", "")
        apk_rel = app_cfg.get("apk_path", "")
        apk_path = ROOT_DIR / apk_rel if apk_rel else None

        self.adb.clear_logcat(serial=serial)

        if not skip_app_launch and pkg and pkg != "com.example.yourcloneapp":
            if app_cfg.get("reinstall_before_test") and apk_path and apk_path.is_file():
                inst_res = self.adb.install_apk(apk_path, serial=serial)
                notes.append(f"Install APK: {'OK' if inst_res.ok else inst_res.stderr.strip()}")
            if app_cfg.get("clear_data_before_test"):
                self.adb.shell(f"pm clear {pkg}", serial=serial, timeout=20)
            component = f"{pkg}/{activity}" if activity else pkg
            wait_sec = observe_seconds if observe_seconds is not None else int(app_cfg.get("observe_seconds", 15))
            if quiet_adb and self.adb.is_shell_root(serial=serial):
                # Trigger KernelSU quiet-ADB watchdog (runs outside adbd cgroup):
                # stops adbd (removes port 5555 from /proc/net/tcp6), launches app, waits, restarts adbd.
                trigger_val = f"{max(wait_sec, 5)}|{component if activity else ''}"
                self.adb.shell(
                    f'printf "{trigger_val}\\n" > /data/local/tmp/.qa_quiet_adb_trigger',
                    serial=serial,
                    timeout=15,
                )
                self._sleep(max(wait_sec, 5) + 5)
                if ":" in serial:
                    for _ in range(10):
                        if self.adb.connect(serial).ok and self.adb.shell("echo OK", serial=serial, timeout=5).ok:
                            break
                        self._sleep(2)
                proof = self.adb.shell(
                    "cat /data/local/tmp/.qa_quiet_adb_tcp.txt 2>/dev/null; rm -f /data/local/tmp/.qa_quiet_adb_tcp.txt",
                    serial=serial,
                    timeout=15,
                ).stdout
                (scen_dir / "quiet_adb_tcp_proof.txt").write_text(proof, encoding="utf-8")
                port_5555_leaked = any(
                    (":15B3" in ln.upper() and len(ln.split()) >= 4 and ln.split()[3].upper() in ("0A", "01"))
                    for ln in proof.splitlines()
                )
                notes.append(
                    f"Quiet-ADB Launch {component}: port_5555_listen_during_test={'LEAKED' if port_5555_leaked else 'HIDDEN_0_LISTEN'}"
                )
            else:
                if activity:
                    launch_res = self.adb.shell(f"am start -W -n {component}", serial=serial, timeout=30)
                else:
                    launch_res = self.adb.shell(
                        f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1",
                        serial=serial,
                        timeout=30,
                    )
                notes.append(f"Launch {component}: {'OK' if launch_res.ok else launch_res.stderr.strip()}")
                if wait_sec > 0:
                    self._sleep(wait_sec)
        else:
            notes.append(
                "Bo qua buoc mo app clone (chua cau hinh target_app.package_name hoac --skip-app-launch). "
                "Chi thu thap Consistency Snapshot + Logcat + Screenshot."
            )

        # Step 3: Collect logcat & screenshot
        logcat_text = self.adb.dump_logcat(serial=serial)
        logcat_path = scen_dir / "logcat.txt"
        logcat_path.write_text(logcat_text, encoding="utf-8")

        screenshot_path = scen_dir / "screenshot.png"
        got_shot = self.adb.screencap(screenshot_path, serial=serial)

        if frida_started:
            self._stop_frida_server(serial)

        # Step 4: Match detector & crash signals
        det_regex = re.compile(app_cfg.get("detector_log_regex", "EmulatorDetector"), re.IGNORECASE)
        crash_regex = re.compile(app_cfg.get("crash_log_regex", "FATAL EXCEPTION|EM_AARCH64"), re.IGNORECASE)

        detector_matches = [line.strip() for line in logcat_text.splitlines() if det_regex.search(line)]
        crash_matches = [line.strip() for line in logcat_text.splitlines() if crash_regex.search(line)]

        (scen_dir / "detector_matches.txt").write_text("\n".join(detector_matches), encoding="utf-8")

        detected = len(detector_matches) > 0
        crashed = len(crash_matches) > 0
        expected = bool(scenario.get("expected_detection", False))

        if skip_app_launch or pkg == "com.example.yourcloneapp":
            verdict = "INCONCLUSIVE"
        elif crashed:
            verdict = "CRASH"
        elif detected == expected:
            verdict = "PASS"
        else:
            verdict = "FAIL"

        finished_at = datetime.now(timezone.utc).isoformat()
        result = ScenarioResult(
            scenario_id=scenario_id,
            scenario_name=scenario["name"],
            serial=serial,
            started_at=started_at,
            finished_at=finished_at,
            expected_detection=expected,
            detected=detected,
            crashed=crashed,
            verdict=verdict,
            detector_matches=detector_matches[:50],
            crash_matches=crash_matches[:25],
            stealth_score=int(audit.get("stealth_score", 0)),
            critical_leaks=int(audit.get("severity_counts", {}).get("CRITICAL", 0)),
            high_leaks=int(audit.get("severity_counts", {}).get("HIGH", 0)),
            evidence_dir=str(scen_dir),
            screenshot_path=str(screenshot_path) if got_shot else "",
            snapshot_path=str(scen_dir / "snapshot.json"),
            logcat_path=str(logcat_path),
            notes=" | ".join(notes),
        )
        save_json(scen_dir / "result.json", result.to_dict())
        return result

    def run_matrix(
        self,
        scenario_ids: list[str],
        run_id: str | None = None,
        serial_overrides: dict[str, str] | None = None,
        observe_seconds: int | None = None,
        skip_app_launch: bool = False,
        quiet_adb: bool = False,
    ) -> tuple[Path, list[ScenarioResult]]:
        run_id = run_id or datetime.now().strftime("run_%Y%m%d_%H%M%S")
        run_dir = EVIDENCE_DIR / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        serial_overrides = serial_overrides or {}

        results: list[ScenarioResult] = []
        for sid in scenario_ids:
            res = self.run_scenario(
                scenario_id=sid,
                run_dir=run_dir,
                explicit_serial=serial_overrides.get(sid),
                observe_seconds=observe_seconds,
                skip_app_launch=skip_app_launch,
                quiet_adb=quiet_adb,
            )
            results.append(res)

        save_json(
            run_dir / "summary.json",
            {
                "run_id": run_id,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "scenarios": [r.to_dict() for r in results],
            },
        )
        return run_dir, results
