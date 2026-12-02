"""Downloader for Android Platform Tools (ADB), GitHub release modules, and Frida server."""

from __future__ import annotations

import hashlib
import json
import lzma
import re
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import (
    CUSTOM_MODULES_DIR,
    MODULES_DIR,
    ROOT_DIR,
    TOOLS_DIR,
    load_stack_manifest,
    save_json,
)

USER_AGENT = "emulator-qa-harness/1.0 (+https://github.com)"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_get_json(url: str, timeout: int = 30) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_download(url: str, dest: Path, timeout: int = 180) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp_path = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(req, timeout=timeout) as resp, tmp_path.open("wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
    tmp_path.replace(dest)
    return dest


def download_platform_tools(force: bool = False) -> dict[str, Any]:
    """Download and extract official Google Android Platform Tools (adb.exe)."""
    manifest = load_stack_manifest()
    pt = manifest["host_tools"]["platform_tools"]
    adb_path = ROOT_DIR / pt["binary_relpath"]
    if adb_path.is_file() and not force:
        return {
            "status": "cached",
            "path": str(adb_path),
            "sha256": sha256_file(adb_path),
        }

    zip_dest = TOOLS_DIR / "platform-tools-latest-windows.zip"
    _http_download(pt["url"], zip_dest, timeout=180)
    extract_dir = ROOT_DIR / pt["extract_to"]
    extract_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_dest, "r") as zf:
        zf.extractall(extract_dir)
    return {
        "status": "downloaded",
        "path": str(adb_path),
        "zip_sha256": sha256_file(zip_dest),
        "adb_exists": adb_path.is_file(),
    }


def resolve_github_release_asset(
    repo: str,
    asset_regex: str,
    include_prerelease: bool = True,
) -> dict[str, Any] | None:
    """Resolve latest matching asset from GitHub Releases API."""
    pattern = re.compile(asset_regex, re.IGNORECASE)
    releases: list[dict[str, Any]] = []
    try:
        latest = _http_get_json(f"https://api.github.com/repos/{repo}/releases/latest")
        if isinstance(latest, dict) and latest.get("assets"):
            releases.append(latest)
    except urllib.error.HTTPError:
        pass

    if not releases or include_prerelease:
        try:
            all_rel = _http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=10")
            if isinstance(all_rel, list):
                releases.extend(all_rel)
        except urllib.error.HTTPError:
            pass

    seen_ids: set[Any] = set()
    for rel in releases:
        rel_id = rel.get("id")
        if rel_id in seen_ids:
            continue
        seen_ids.add(rel_id)
        for asset in rel.get("assets", []):
            name = asset.get("name", "")
            if pattern.search(name):
                return {
                    "repo": repo,
                    "tag": rel.get("tag_name", "unknown"),
                    "prerelease": bool(rel.get("prerelease", False)),
                    "asset_name": name,
                    "download_url": asset.get("browser_download_url", ""),
                    "size": asset.get("size", 0),
                }
    return None


def download_all_modules(
    include_optional: bool = False,
    force: bool = False,
    only_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Download all GitHub release modules defined in stack_manifest.json and record SHA256."""
    manifest = load_stack_manifest()
    MODULES_DIR.mkdir(parents=True, exist_ok=True)
    CUSTOM_MODULES_DIR.mkdir(parents=True, exist_ok=True)

    lock_path = MODULES_DIR / "checksums.json"
    existing_lock: dict[str, Any] = {}
    if lock_path.is_file():
        try:
            existing_lock = json.loads(lock_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing_lock = {}

    results: dict[str, Any] = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "modules": existing_lock.get("modules", {}),
        "errors": [],
    }

    for mod in manifest.get("modules", []):
        mod_id = mod["id"]
        if only_ids and mod_id not in only_ids:
            continue
        if not mod.get("enabled_by_default", True) and not include_optional and not only_ids:
            results["modules"][mod_id] = {
                "status": "skipped_optional",
                "notes": mod.get("notes", ""),
            }
            continue

        if mod.get("source_type") != "github_release":
            results["modules"][mod_id] = {
                "status": "custom_dropin",
                "globs": mod.get("dropin_globs", []),
            }
            continue

        repo = mod["repo"]
        regex = mod["asset_regex"]
        try:
            asset = resolve_github_release_asset(repo, regex)
            if not asset or not asset.get("download_url"):
                msg = f"[{mod_id}] Khong tim thay asset khop regex '{regex}' trong {repo}"
                results["errors"].append(msg)
                results["modules"][mod_id] = {"status": "not_found", "repo": repo, "error": msg}
                continue

            layer_dir = MODULES_DIR / mod["layer"]
            layer_dir.mkdir(parents=True, exist_ok=True)
            dest_file = layer_dir / asset["asset_name"]

            if dest_file.is_file() and not force:
                status = "cached"
            else:
                _http_download(asset["download_url"], dest_file, timeout=240)
                status = "downloaded"

            entry: dict[str, Any] = {
                "status": status,
                "repo": repo,
                "tag": asset["tag"],
                "asset_name": asset["asset_name"],
                "local_path": str(dest_file.relative_to(ROOT_DIR)),
                "sha256": sha256_file(dest_file),
                "size_bytes": dest_file.stat().st_size,
                "download_url": asset["download_url"],
            }

            # Auto-decompress Frida server .xz so T4 is ready immediately
            if mod.get("install_method") == "frida_binary" and dest_file.suffix == ".xz":
                raw_bin = dest_file.with_suffix("")
                if not raw_bin.is_file() or force:
                    with lzma.open(dest_file, "rb") as src, raw_bin.open("wb") as out:
                        out.write(src.read())
                entry["extracted_binary"] = str(raw_bin.relative_to(ROOT_DIR))
                entry["extracted_sha256"] = sha256_file(raw_bin)

            results["modules"][mod_id] = entry
        except Exception as exc:  # noqa: BLE001
            msg = f"[{mod_id}] Loi tai tu {repo}: {exc}"
            results["errors"].append(msg)
            results["modules"][mod_id] = {"status": "error", "repo": repo, "error": str(exc)}

    save_json(lock_path, results)
    return results


def locate_module_artifact(mod_id: str) -> Path | None:
    """Resolve downloaded local file path for a module ID from checksums.json."""
    lock_path = MODULES_DIR / "checksums.json"
    if not lock_path.is_file():
        return None
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    info = data.get("modules", {}).get(mod_id)
    if not isinstance(info, dict):
        return None
    rel = info.get("extracted_binary") or info.get("local_path")
    if not rel:
        return None
    p = ROOT_DIR / rel
    return p if p.is_file() else None
