"""Shared paths, data models, and configuration loaders."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIGS_DIR = ROOT_DIR / "configs"
MODULES_DIR = ROOT_DIR / "modules"
CUSTOM_MODULES_DIR = MODULES_DIR / "custom"
TOOLS_DIR = ROOT_DIR / "tools"
APKS_DIR = ROOT_DIR / "apks"
EVIDENCE_DIR = ROOT_DIR / "evidence"
REPORTS_DIR = ROOT_DIR / "reports"
SCRIPTS_DIR = ROOT_DIR / "scripts"
DOCS_DIR = ROOT_DIR / "docs"


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def load_stack_manifest() -> dict[str, Any]:
    return load_json(CONFIGS_DIR / "stack_manifest.json")


def load_device_profile(name: str = "device_profile_aurora.json") -> dict[str, Any]:
    return load_json(CONFIGS_DIR / name)


def load_qa_config() -> dict[str, Any]:
    return load_json(CONFIGS_DIR / "qa_config.json")


@dataclass
class CommandResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass
class AuditFinding:
    domain: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    detail: str
    evidence: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScenarioResult:
    scenario_id: str
    scenario_name: str
    serial: str
    started_at: str
    finished_at: str
    expected_detection: bool
    detected: bool
    crashed: bool
    verdict: str  # PASS, FAIL, CRASH, INCONCLUSIVE
    detector_matches: list[str] = field(default_factory=list)
    crash_matches: list[str] = field(default_factory=list)
    stealth_score: int = 0
    critical_leaks: int = 0
    high_leaks: int = 0
    evidence_dir: str = ""
    screenshot_path: str = ""
    snapshot_path: str = ""
    logcat_path: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
