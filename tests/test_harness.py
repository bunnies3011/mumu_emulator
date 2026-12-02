"""Comprehensive unit & mock E2E tests for the MuMu Anti-Emulator QA Harness."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from emulator_qa.adb_client import AdbClient
from emulator_qa.doctor import Doctor
from emulator_qa.models import CommandResult
from emulator_qa.mumu_manager import MuMuManager
from emulator_qa.provisioner import Provisioner
from emulator_qa.qa_runner import QARunner
from emulator_qa.reporter import generate_report
from emulator_qa.snapshot import SnapshotCollector, analyze_snapshot

PNG_HEADER = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


class MockAdbRouter:
    """Simulates Dirty MuMu (16384), Clean MuMu (16416), and Real Device (R58M12345)."""

    def __init__(self, inject_blocked_module: bool = False, include_shamiko: bool = False) -> None:
        self.inject_blocked_module = inject_blocked_module
        self.include_shamiko = include_shamiko
        self.frida_running = False
        self.commands: list[list[str]] = []

    def __call__(self, cmd: list[str], timeout: int = 60, binary: bool = False):
        self.commands.append(cmd)
        if binary:
            return 0, PNG_HEADER, b""

        serial = ""
        args = cmd[1:]
        if len(args) >= 2 and args[0] == "-s":
            serial = args[1]
            args = args[2:]

        if args[:2] == ["devices", "-l"]:
            return CommandResult(
                cmd,
                0,
                (
                    "List of devices attached\n"
                    "127.0.0.1:16384        device product:mumu model:MuMu_12 transport_id:1\n"
                    "127.0.0.1:16416        device product:aurora model:24030PN60G transport_id:2\n"
                    "R58M12345              device product:aurora model:24030PN60G transport_id:3\n"
                ),
                "",
            )
        if args[:1] == ["version"]:
            return CommandResult(cmd, 0, "Android Debug Bridge version 1.0.41", "")
        if args[:1] in (["connect"], ["root"], ["push"], ["pull"], ["install"], ["reboot"]):
            return CommandResult(cmd, 0, "OK", "")
        if args[:2] == ["logcat", "-c"]:
            return CommandResult(cmd, 0, "", "")
        if args[:2] == ["logcat", "-d"]:
            if serial == "127.0.0.1:16384":
                return CommandResult(
                    cmd,
                    0,
                    '01-01 10:00:01.100  1234  1234 W EmulatorDetector: detected reason="ro.kernel.qemu=1,gpu=MuMu"\n',
                    "",
                )
            if serial == "127.0.0.1:16416" and self.frida_running:
                return CommandResult(
                    cmd,
                    0,
                    '01-01 10:00:02.100  2234  2234 W FridaCheck: detected reason="port_27042_open"\n',
                    "",
                )
            return CommandResult(
                cmd,
                0,
                "01-01 10:00:03.000  3234  3234 I MainActivity: App initialized normally\n",
                "",
            )

        if args[:1] == ["shell"]:
            sh = args[1] if len(args) > 1 else ""
            return self._handle_shell(cmd, serial, sh)

        return CommandResult(cmd, 0, "", "")

    def _handle_shell(self, cmd: list[str], serial: str, sh: str) -> CommandResult:
        is_dirty = serial == "127.0.0.1:16384"
        is_real = serial == "R58M12345"

        if sh.strip() == "id -u":
            return CommandResult(cmd, 0, "0\n", "")
        if "FOUND:" in sh:
            return CommandResult(cmd, 0, "" if is_dirty else "FOUND:/system/xbin/dusk\n", "")
        if "susfs version" in sh:
            return CommandResult(cmd, 0, "v2.3.0\n", "")
        if "susfs support" in sh:
            return CommandResult(cmd, 0, "Supported\n", "")
        if "ls -1 /data/adb/modules" in sh:
            mods = ["susfs_lkm", "zygisksu", "zygisk_lsposed", "tricky_store"]
            if self.include_shamiko:
                mods.append("zygisk_shamiko")
            if self.inject_blocked_module:
                mods.append("zygisk_assistant")
            return CommandResult(cmd, 0, "\n".join(mods) + "\n", "")
        if "module.prop" in sh:
            if "zygisk_assistant" in sh:
                return CommandResult(cmd, 0, "id=zygisk_assistant\nname=ZygiskAssistant\n", "")
            return CommandResult(cmd, 0, "id=ok\nname=NormalModule\n", "")
        if "no_mount_znctl" in sh:
            return CommandResult(cmd, 0, "YES\n", "")
        if "tricky_store/keybox.xml" in sh:
            return CommandResult(cmd, 0, "NO\n", "")
        if "[ -d /data/adb/modules/tricky_store ]" in sh:
            return CommandResult(cmd, 0, "YES\n", "")
        if "libhoudini.so" in sh and "echo OK" in sh:
            return CommandResult(cmd, 0, "OK\n", "")
        if "frida-server -D" in sh:
            self.frida_running = True
            return CommandResult(cmd, 0, "", "")
        if "pkill -f frida-server" in sh:
            self.frida_running = False
            return CommandResult(cmd, 0, "", "")
        if "pidof frida-server" in sh:
            return CommandResult(cmd, 0, "4321\n" if self.frida_running else "", "")

        if sh.strip() == "getprop":
            if is_dirty:
                return CommandResult(
                    cmd,
                    0,
                    "\n".join(
                        [
                            "[ro.product.brand]: [MuMu]",
                            "[ro.product.manufacturer]: [Netease]",
                            "[ro.product.device]: [mumu]",
                            "[ro.product.name]: [mumu_x86_64]",
                            "[ro.board.platform]: [ranchu]",
                            "[ro.hardware]: [ranchu]",
                            "[ro.kernel.qemu]: [1]",
                            "[ro.product.cpu.abilist]: [x86_64,x86,arm64-v8a]",
                            "[ro.boot.verifiedbootstate]: [orange]",
                            "[ro.boot.flash.locked]: [0]",
                            "[ro.debuggable]: [1]",
                            "[ro.build.type]: [userdebug]",
                            "[ro.build.tags]: [test-keys]",
                            "[net.hostname]: [MuMu-DESKTOP-WIN11]",
                            "[persist.sys.timezone]: [Asia/Ho_Chi_Minh]",
                            "[persist.sys.locale]: [en-US]",
                        ]
                    ),
                    "",
                )
            return CommandResult(
                cmd,
                0,
                "\n".join(
                    [
                        "[ro.product.brand]: [Xiaomi]",
                        "[ro.product.manufacturer]: [Xiaomi]",
                        "[ro.product.device]: [aurora]",
                        "[ro.product.name]: [aurora]",
                        "[ro.board.platform]: [pineapple]",
                        "[ro.hardware]: [qcom]",
                        "[ro.product.cpu.abilist]: [arm64-v8a,armeabi-v7a,armeabi]",
                        "[ro.boot.verifiedbootstate]: [green]",
                        "[ro.boot.flash.locked]: [1]",
                        "[ro.boot.vbmeta.device_state]: [locked]",
                        "[ro.debuggable]: [0]",
                        "[ro.secure]: [1]",
                        "[ro.build.type]: [user]",
                        "[ro.build.tags]: [release-keys]",
                        "[net.hostname]: [android-9a8b7c6d5e4f3a2b]",
                        "[persist.sys.timezone]: [Asia/Singapore]",
                        "[persist.sys.locale]: [en-SG]",
                    ]
                ),
                "",
            )

        if sh.startswith("sh /data/local/tmp/_qa_device_probe.sh"):
            if is_dirty:
                probe = """===SECTION:UNAME===
Linux localhost 6.1.75-mumu #1 SMP x86_64 Android
===SECTION:UNAME_M===
x86_64
===SECTION:GETENFORCE===
Permissive
===SECTION:CPUINFO===
vendor_id : GenuineIntel
model name : Intel(R) Core(TM) i7-13700K
flags : fpu hypervisor
===SECTION:MOUNTS===
overlay /system overlay rw 0 0
===SECTION:DMI===
/sys/class/dmi/id/sys_vendor=QEMU
===SECTION:THERMAL===
===SECTION:IP_ADDR===
2: eth0: <BROADCAST,MULTICAST,UP>
    link/ether 08:00:27:11:22:33 brd ff:ff:ff:ff:ff:ff
===SECTION:PROC_NET_TCP===
  0: 00000000:4000 00000000:0000 0A 00000000:00000000
===SECTION:MAPS_SELF===
7f000000-7f010000 r-xp /system/lib64/libhoudini.so
===SECTION:END===
"""
            else:
                tcp_block = (
                    "  0: 00000000:69A2 00000000:0000 0A 00000000:00000000\n"
                    if self.frida_running
                    else ""
                )
                probe = f"""===SECTION:UNAME===
Linux localhost 6.1.75-android14-11 #1 SMP PREEMPT aarch64 Android
===SECTION:UNAME_M===
aarch64
===SECTION:GETENFORCE===
Enforcing
===SECTION:CPUINFO===
Processor : AArch64 Processor rev 1 (aarch64)
Hardware : Qualcomm Technologies, Inc SM8650
===SECTION:MOUNTS===
===SECTION:DMI===
===SECTION:THERMAL===
thermal_zone0:socd=38500
===SECTION:IP_ADDR===
2: wlan0: <BROADCAST,MULTICAST,UP>
    link/ether 28:e3:1f:aa:bb:cc brd ff:ff:ff:ff:ff:ff
===SECTION:PROC_NET_TCP===
{tcp_block}===SECTION:MAPS_SELF===
===SECTION:END===
"""
            return CommandResult(cmd, 0, probe, "")

        if "[ -e " in sh:
            if is_dirty:
                return CommandResult(cmd, 0, "/dev/qemu_pipe\n/dev/nemuuser\n/system/lib64/libhoudini.so\n", "")
            return CommandResult(cmd, 0, "", "")

        if "SurfaceFlinger" in sh:
            if is_dirty:
                return CommandResult(cmd, 0, "GLES: Netease, MuMu GL Renderer (NVIDIA RTX), OpenGL ES 3.2\n", "")
            return CommandResult(cmd, 0, "GLES: Qualcomm, Adreno (TM) 750, OpenGL ES 3.2\n", "")

        if "sensorservice" in sh:
            if is_dirty:
                return CommandResult(
                    cmd,
                    0,
                    "Goldfish 3-axis Accelerometer\n"
                    "(0.000, 9.810, 0.000)\n(0.000, 9.810, 0.000)\n(0.000, 9.810, 0.000)\n",
                    "",
                )
            return CommandResult(
                cmd,
                0,
                "ICM42631 Accelerometer\nICM42631 Gyroscope\nAK09918 Magnetic Field\n"
                "(0.012, 9.805, 0.031)\n(0.015, 9.811, 0.028)\n(0.009, 9.808, 0.033)\n",
                "",
            )

        if "dumpsys battery" in sh:
            if is_dirty:
                return CommandResult(cmd, 0, "  AC powered: true\n  level: 100\n  temperature: 250\n", "")
            return CommandResult(cmd, 0, "  AC powered: false\n  level: 68\n  temperature: 324\n", "")

        if "pm list packages" in sh:
            if is_dirty:
                return CommandResult(cmd, 0, "package:com.mumu.launcher\npackage:com.example.clone\n", "")
            if "hma" in sh:
                return CommandResult(cmd, 0, "package:com.frknkrc44.hma\n", "")
            return CommandResult(cmd, 0, "package:com.example.clone\n", "")

        if "getprop persist.sys.timezone" in sh:
            return CommandResult(cmd, 0, "Asia/Singapore\n", "")
        if "getprop persist.sys.locale" in sh:
            return CommandResult(cmd, 0, "en-SG\n", "")
        if "getprop net.hostname" in sh:
            return CommandResult(cmd, 0, "android-9a8b7c6d5e4f3a2b\n", "")
        if "uname -a" in sh:
            return CommandResult(cmd, 0, "Linux localhost 6.1.75 aarch64\n", "")

        return CommandResult(cmd, 0, "OK\n", "")


class TestEmulatorQAHarness(unittest.TestCase):
    def test_adb_dusk_detection_and_devices_parse(self) -> None:
        router = MockAdbRouter()
        adb = AdbClient(adb_path="mock_adb", runner=router)
        devs = adb.devices()
        self.assertEqual(len(devs), 3)
        self.assertEqual(devs[0]["serial"], "127.0.0.1:16384")
        self.assertEqual(adb.detect_ksu_binary("127.0.0.1:16416"), "/system/xbin/dusk")
        self.assertIsNone(adb.detect_ksu_binary("127.0.0.1:16384"))

    def test_mumu_manager_endpoint_parsing(self) -> None:
        def fake_mumu(cmd, timeout=120):
            payload = {
                "0": {"name": "QA_Dirty_Baseline", "adb_host_ip": "127.0.0.1", "adb_port": 16384},
                "1": {"name": "QA_Stealth_Clean", "adb_host_ip": "127.0.0.1", "adb_port": 16416},
            }
            return CommandResult(cmd, 0, json.dumps(payload), "")

        mgr = MuMuManager(exe_path="mock_mumu.exe", runner=fake_mumu)
        self.assertTrue(mgr.is_available)
        self.assertEqual(mgr.extract_adb_endpoint(0), "127.0.0.1:16384")
        self.assertEqual(mgr.extract_adb_endpoint(1), "127.0.0.1:16416")

    def test_snapshot_audit_dirty_vs_clean(self) -> None:
        router = MockAdbRouter()
        adb = AdbClient(adb_path="mock_adb", runner=router)
        collector = SnapshotCollector(adb)

        dirty = collector.collect("127.0.0.1:16384", label="dirty")
        clean = collector.collect("127.0.0.1:16416", label="clean")

        self.assertEqual(dirty["audit"]["stealth_score"], 0)
        self.assertGreaterEqual(dirty["audit"]["severity_counts"]["CRITICAL"], 4)
        self.assertEqual(clean["audit"]["stealth_score"], 100)
        self.assertEqual(len(clean["audit"]["findings"]), 0)

    def test_provisioner_dry_run_and_verify_layers(self) -> None:
        router = MockAdbRouter()
        adb = AdbClient(adb_path="mock_adb", runner=router)
        prov = Provisioner(adb)

        dry = prov.install_layer("127.0.0.1:16416", "L6_consistency", dry_run=True)
        self.assertTrue(any(a.get("action") == "set_timezone" for a in dry["actions"]))

        v1 = prov.verify_layer("127.0.0.1:16416", "L1_susfs")
        self.assertTrue(v1["passed"])
        self.assertEqual(v1["susfs_version"], "v2.3.0")

        v2 = prov.verify_layer("127.0.0.1:16416", "L2_zygisk")
        self.assertTrue(v2["passed"])
        self.assertTrue(v2["no_mount_znctl_flag"])

    def test_doctor_detects_blocked_and_overlap(self) -> None:
        router = MockAdbRouter(inject_blocked_module=True, include_shamiko=True)
        adb = AdbClient(adb_path="mock_adb", runner=router)
        doc = Doctor(adb)
        res = doc.diagnose("127.0.0.1:16416")
        checks_by_id = {c["id"]: c for c in res["checks"]}
        self.assertEqual(checks_by_id["blocked_modules"]["status"], "FAIL")
        self.assertEqual(checks_by_id["susfs_shamiko_overlap"]["status"], "WARN")
        self.assertEqual(checks_by_id["tricky_store"]["status"], "WARN")

    def test_full_mock_e2e_qa_matrix_and_report(self) -> None:
        router = MockAdbRouter()
        adb = AdbClient(adb_path="mock_adb", runner=router)
        runner = QARunner(adb, sleep_fn=lambda _: None)
        # Override target package in memory to simulate configured app clone
        runner.qa_config["target_app"]["package_name"] = "com.example.clone"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            run_dir = tmp_path / "evidence" / "mock_e2e_run"
            run_dir.mkdir(parents=True, exist_ok=True)

            results = []
            for sid in ("T1", "T2", "T3"):
                res = runner.run_scenario(sid, run_dir=run_dir, observe_seconds=0)
                results.append(res)
                self.assertEqual(res.verdict, "PASS", f"{sid} failed: {res}")
                self.assertTrue(Path(res.screenshot_path).is_file())

            # Simulate Frida binary presence for T4
            router.frida_running = True
            t4 = runner.run_scenario("T4", run_dir=run_dir, observe_seconds=0)
            results.append(t4)
            self.assertEqual(t4.verdict, "PASS")

            # Write summary and generate Markdown + HTML report
            (run_dir / "summary.json").write_text(
                json.dumps(
                    {"run_id": "mock_e2e_run", "scenarios": [r.to_dict() for r in results]},
                    indent=2,
                ),
                encoding="utf-8",
            )
            md_path, html_path = generate_report(run_dir, out_dir=tmp_path / "reports")
            self.assertTrue(md_path.is_file())
            self.assertTrue(html_path.is_file())

            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("T1_Dirty_Baseline", md_text)
            self.assertIn("T2_Stealth_Clean_Full", md_text)
            self.assertIn("T3_Real_Device", md_text)
            self.assertIn("T4_Stealth_Plus_Frida", md_text)
            self.assertIn("+100", md_text)


if __name__ == "__main__":
    unittest.main()
