"""Wrapper around NetEase MuMuManager.exe CLI for repeatable multi-instance QA."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from .models import CommandResult

MUMU_MANAGER_CANDIDATES = [
    Path(r"C:\Program Files\Netease\MuMuPlayer-12.0\shell\MuMuManager.exe"),
    Path(r"C:\Program Files\Netease\MuMu Player 12\shell\MuMuManager.exe"),
    Path(r"C:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\MuMuManager.exe"),
    Path(r"C:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe"),
    Path(r"C:\Program Files\Netease\MuMuPlayer\nx_main\MuMuManager.exe"),
    Path(r"D:\Program Files\Netease\MuMuPlayer-12.0\shell\MuMuManager.exe"),
    Path(r"D:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\MuMuManager.exe"),
    Path(r"D:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe"),
]


def discover_mumu_manager(explicit_path: str | None = None) -> str | None:
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return str(p)
    for cand in MUMU_MANAGER_CANDIDATES:
        if cand.is_file():
            return str(cand)
    return shutil.which("MuMuManager.exe") or shutil.which("MuMuManager")


def _default_runner(cmd: list[str], timeout: int = 120) -> CommandResult:
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    return CommandResult(
        cmd=cmd,
        returncode=proc.returncode,
        stdout=proc.stdout.decode("utf-8", errors="replace"),
        stderr=proc.stderr.decode("utf-8", errors="replace"),
    )


class MuMuManager:
    """Manage Dirty Baseline vs Stealth Clean MuMu instances via MuMuManager.exe."""

    def __init__(
        self,
        exe_path: str | None = None,
        runner: Callable[..., CommandResult] | None = None,
    ) -> None:
        self.exe_path = exe_path or discover_mumu_manager()
        self._runner = runner or _default_runner

    @property
    def is_available(self) -> bool:
        if self._runner is not _default_runner:
            return self.exe_path is not None
        return bool(self.exe_path and Path(self.exe_path).is_file())

    def _run(self, args: list[str], timeout: int = 120) -> CommandResult:
        if not self.exe_path:
            return CommandResult(
                cmd=["MuMuManager.exe", *args],
                returncode=1,
                stdout="",
                stderr=(
                    "Khong tim thay MuMuManager.exe. Hay cai dat MuMu Player (Android 15 / v6.8+) "
                    "tu https://www.mumuplayer.com hoac truyen --mumu-manager <duong_dan>."
                ),
            )
        return self._runner([self.exe_path, *args], timeout=timeout)

    def info_all(self) -> tuple[CommandResult, dict[str, Any]]:
        res = self._run(["info", "-v", "all"], timeout=30)
        parsed: dict[str, Any] = {}
        if res.ok and res.stdout.strip():
            try:
                data = json.loads(res.stdout)
                if isinstance(data, dict):
                    parsed = data
            except json.JSONDecodeError:
                parsed = {"raw": res.stdout.strip()}
        return res, parsed

    def create(self, count: int = 1) -> CommandResult:
        args = ["create"]
        if count > 1:
            args.extend(["-n", str(count)])
        return self._run(args, timeout=180)

    def clone(self, vm_index: int) -> CommandResult:
        return self._run(["clone", "-v", str(vm_index)], timeout=300)

    def rename(self, vm_index: int, name: str) -> CommandResult:
        return self._run(["setting", "-v", str(vm_index), "-k", "player_name", "-val", name], timeout=30)

    def set_settings(self, vm_index: int, kv: dict[str, str]) -> CommandResult:
        args = ["setting", "-v", str(vm_index)]
        for k, v in kv.items():
            args.extend(["-k", k, "-val", str(v)])
        return self._run(args, timeout=30)

    def launch(self, vm_index: int) -> CommandResult:
        return self._run(["control", "-v", str(vm_index), "launch"], timeout=60)

    def shutdown(self, vm_index: int) -> CommandResult:
        return self._run(["control", "-v", str(vm_index), "shutdown"], timeout=60)

    def restart(self, vm_index: int) -> CommandResult:
        return self._run(["control", "-v", str(vm_index), "restart"], timeout=60)

    def adb_info(self, vm_index: int) -> CommandResult:
        return self._run(["adb", "-v", str(vm_index)], timeout=30)

    def adb_connect(self, vm_index: int) -> CommandResult:
        return self._run(["adb", "-v", str(vm_index), "connect"], timeout=30)

    def extract_adb_endpoint(self, vm_index: int) -> str | None:
        """Query MuMuManager info for the ADB host:port of a running instance."""
        res, info = self.info_all()
        if not res.ok:
            return None
        entry = info.get(str(vm_index))
        if isinstance(entry, dict):
            host = entry.get("adb_host_ip") or "127.0.0.1"
            port = entry.get("adb_port")
            if port:
                return f"{host}:{port}"
        # Fallback: standard MuMu port formula 16384 + 32 * index
        return f"127.0.0.1:{16384 + 32 * vm_index}"
