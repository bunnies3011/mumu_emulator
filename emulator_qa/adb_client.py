"""ADB wrapper with auto-discovery and MuMu Android 15 (dusk/ksud/adb root) support."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable, Iterable

from .models import CommandResult, TOOLS_DIR

MUMU_ADB_CANDIDATES = [
    Path(r"C:\Program Files\Netease\MuMuPlayer\nx_main\adb.exe"),
    Path(r"C:\Program Files\Netease\MuMu\nx_main\adb.exe"),
    Path(r"C:\Program Files\Netease\MuMuPlayer-12.0\shell\adb.exe"),
    Path(r"C:\Program Files\Netease\MuMu Player 12\shell\adb.exe"),
    Path(r"C:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\adb.exe"),
    Path(r"D:\Program Files\Netease\MuMuPlayer\nx_main\adb.exe"),
    Path(r"D:\Program Files\Netease\MuMuPlayer-12.0\shell\adb.exe"),
    Path(r"D:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\adb.exe"),
]


def discover_adb(explicit_path: str | None = None) -> str | None:
    """Locate adb.exe: prefer MuMu bundled adb to avoid daemon version conflicts, else local tools/ or PATH."""
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return str(p)

    for candidate in MUMU_ADB_CANDIDATES:
        if candidate.is_file():
            return str(candidate)

    local_adb = TOOLS_DIR / "platform-tools" / "adb.exe"
    if local_adb.is_file():
        return str(local_adb)

    in_path = shutil.which("adb") or shutil.which("adb.exe")
    if in_path:
        return in_path

    env_sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if env_sdk:
        sdk_adb = Path(env_sdk) / "platform-tools" / "adb.exe"
        if sdk_adb.is_file():
            return str(sdk_adb)

    return None


def default_subprocess_runner(
    cmd: list[str],
    timeout: int = 60,
    binary: bool = False,
) -> CommandResult | tuple[int, bytes, bytes]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if binary:
        return proc.returncode, proc.stdout, proc.stderr
    return CommandResult(
        cmd=cmd,
        returncode=proc.returncode,
        stdout=proc.stdout.decode("utf-8", errors="replace"),
        stderr=proc.stderr.decode("utf-8", errors="replace"),
    )


class AdbClient:
    """Wrapper around adb CLI supporting serial scoping and MuMu dusk/ksud root."""

    def __init__(
        self,
        adb_path: str | None = None,
        runner: Callable[..., CommandResult | tuple[int, bytes, bytes]] | None = None,
    ) -> None:
        self.adb_path = adb_path or discover_adb() or "adb"
        self._runner = runner or default_subprocess_runner
        self._root_tool_cache: dict[str, str | None] = {}

    def is_available(self) -> bool:
        if self._runner is default_subprocess_runner:
            if Path(self.adb_path).is_file():
                return True
            return shutil.which(self.adb_path) is not None
        return True

    def run(
        self,
        args: Iterable[str],
        serial: str | None = None,
        timeout: int = 60,
    ) -> CommandResult:
        cmd = [self.adb_path]
        if serial:
            cmd.extend(["-s", serial])
        cmd.extend(args)
        res = self._runner(cmd, timeout=timeout, binary=False)
        assert isinstance(res, CommandResult)
        return res

    def run_binary(
        self,
        args: Iterable[str],
        serial: str | None = None,
        timeout: int = 60,
    ) -> tuple[int, bytes, bytes]:
        cmd = [self.adb_path]
        if serial:
            cmd.extend(["-s", serial])
        cmd.extend(args)
        res = self._runner(cmd, timeout=timeout, binary=True)
        assert isinstance(res, tuple)
        return res

    def version(self) -> str:
        res = self.run(["version"], timeout=15)
        return res.stdout.strip() if res.ok else res.stderr.strip()

    def connect(self, endpoint: str) -> CommandResult:
        return self.run(["connect", endpoint], timeout=20)

    def devices(self) -> list[dict[str, str]]:
        """Parse `adb devices -l` into structured list."""
        res = self.run(["devices", "-l"], timeout=15)
        if not res.ok:
            return []
        devices: list[dict[str, str]] = []
        for raw_line in res.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("List of devices") or line.startswith("*"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            entry: dict[str, str] = {"serial": parts[0], "state": parts[1], "raw": line}
            for token in parts[2:]:
                if ":" in token:
                    k, v = token.split(":", 1)
                    entry[k] = v
            devices.append(entry)
        return devices

    def shell(
        self,
        command: str,
        serial: str | None = None,
        timeout: int = 60,
    ) -> CommandResult:
        return self.run(["shell", command], serial=serial, timeout=timeout)

    def ensure_adb_root(self, serial: str | None = None) -> CommandResult:
        """MuMu Android 15 uses `adb root` instead of classic `/system/bin/su`."""
        return self.run(["root"], serial=serial, timeout=20)

    def detect_ksu_binary(self, serial: str | None = None) -> str | None:
        """Detect dusk / ksud binary on device (MuMu 6.8.4 renames ksud -> /system/xbin/dusk)."""
        cache_key = serial or "__default__"
        if cache_key in self._root_tool_cache:
            return self._root_tool_cache[cache_key]

        candidates = [
            "/system/xbin/dusk",
            "/data/adb/ksu/bin/ksud",
            "/system/bin/ksud",
            "/data/adb/ksud",
        ]
        probe_cmd = " ; ".join(
            f'if [ -x "{p}" ]; then echo "FOUND:{p}"; fi' for p in candidates
        ) + ' ; command -v ksud 2>/dev/null | sed "s/^/FOUND:/"'
        res = self.shell(probe_cmd, serial=serial, timeout=20)
        found: str | None = None
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.startswith("FOUND:"):
                cand = line[len("FOUND:") :].strip()
                if cand:
                    found = cand
                    break
        self._root_tool_cache[cache_key] = found
        return found

    def is_shell_root(self, serial: str | None = None) -> bool:
        res = self.shell("id -u", serial=serial, timeout=15)
        return res.ok and res.stdout.strip() == "0"

    def shell_as_root(
        self,
        command: str,
        serial: str | None = None,
        timeout: int = 60,
    ) -> CommandResult:
        """Execute command with root privileges (direct if uid=0, else try adb root / su)."""
        if self.is_shell_root(serial=serial):
            return self.shell(command, serial=serial, timeout=timeout)
        self.ensure_adb_root(serial=serial)
        if self.is_shell_root(serial=serial):
            return self.shell(command, serial=serial, timeout=timeout)
        # Fallback to su -c if available (e.g. non-MuMu rooted device)
        escaped = command.replace('"', '\\"')
        return self.shell(f'su -c "{escaped}"', serial=serial, timeout=timeout)

    def push(self, local_path: Path, remote_path: str, serial: str | None = None) -> CommandResult:
        return self.run(["push", str(local_path), remote_path], serial=serial, timeout=120)

    def pull(self, remote_path: str, local_path: Path, serial: str | None = None) -> CommandResult:
        local_path.parent.mkdir(parents=True, exist_ok=True)
        return self.run(["pull", remote_path, str(local_path)], serial=serial, timeout=120)

    def install_apk(
        self,
        apk_path: Path,
        serial: str | None = None,
        reinstall: bool = True,
        grant_permissions: bool = True,
    ) -> CommandResult:
        args = ["install"]
        if reinstall:
            args.append("-r")
        if grant_permissions:
            args.append("-g")
        args.append(str(apk_path))
        return self.run(args, serial=serial, timeout=180)

    def install_ksu_module(
        self,
        zip_path: Path,
        serial: str | None = None,
    ) -> CommandResult:
        """Install KernelSU/Magisk zip via dusk/ksud (works around Shamiko version error on MuMu)."""
        remote_tmp = f"/data/local/tmp/{zip_path.name}"
        push_res = self.push(zip_path, remote_tmp, serial=serial)
        if not push_res.ok:
            return push_res

        ksu_bin = self.detect_ksu_binary(serial=serial)
        if not ksu_bin:
            return CommandResult(
                cmd=[self.adb_path, "shell", "detect_ksu_binary"],
                returncode=1,
                stdout="",
                stderr=(
                    "Khong tim thay binary dusk (/system/xbin/dusk) hoac ksud tren thiet bi. "
                    "Hay bat Root permission trong MuMu Settings va khoi dong lai emulator truoc."
                ),
            )

        res = self.shell_as_root(f'"{ksu_bin}" module install "{remote_tmp}"', serial=serial, timeout=180)
        self.shell_as_root(f'rm -f "{remote_tmp}"', serial=serial, timeout=15)
        return res

    def getprop_all(self, serial: str | None = None) -> dict[str, str]:
        """Return parsed dictionary of all Android system properties."""
        res = self.shell("getprop", serial=serial, timeout=30)
        props: dict[str, str] = {}
        if not res.ok:
            return props
        pattern = re.compile(r"^\[([^\]]+)\]:\s*\[(.*)\]$")
        for line in res.stdout.splitlines():
            m = pattern.match(line.strip())
            if m:
                props[m.group(1)] = m.group(2)
        return props

    def screencap(self, output_png: Path, serial: str | None = None) -> bool:
        """Capture PNG screenshot via `adb exec-out screencap -p`."""
        output_png.parent.mkdir(parents=True, exist_ok=True)
        rc, stdout_bytes, _ = self.run_binary(["exec-out", "screencap", "-p"], serial=serial, timeout=30)
        if rc == 0 and stdout_bytes.startswith(b"\x89PNG"):
            output_png.write_bytes(stdout_bytes)
            return True
        # Fallback via device tmp file (handles CRLF translation bugs on older adb)
        remote = "/data/local/tmp/_qa_screencap.png"
        cap = self.shell(f"screencap -p {remote}", serial=serial, timeout=30)
        if not cap.ok:
            return False
        pulled = self.pull(remote, output_png, serial=serial)
        self.shell(f"rm -f {remote}", serial=serial, timeout=15)
        return pulled.ok and output_png.is_file()

    def clear_logcat(self, serial: str | None = None) -> CommandResult:
        return self.run(["logcat", "-c"], serial=serial, timeout=15)

    def dump_logcat(self, serial: str | None = None) -> str:
        res = self.run(["logcat", "-d", "-v", "threadtime"], serial=serial, timeout=30)
        return res.stdout if res.ok else f"[LOGCAT_ERROR]\n{res.stderr}"

    def reboot(self, serial: str | None = None) -> CommandResult:
        return self.run(["reboot"], serial=serial, timeout=30)

    def wait_for_boot(
        self,
        serial: str,
        timeout_sec: int = 180,
        poll_interval: float = 4.0,
    ) -> bool:
        """Reconnect ADB if TCP serial and wait until sys.boot_completed == 1."""
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if ":" in serial:
                self.connect(serial)
            res = self.shell("getprop sys.boot_completed", serial=serial, timeout=10)
            if res.ok and res.stdout.strip() == "1":
                return True
            time.sleep(poll_interval)
        return False
