"""Evidence Diff & QA Report Generator (Markdown + standalone HTML dashboard)."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import REPORTS_DIR


def _load_run_bundle(run_dir: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    summary_path = run_dir / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {"scenarios": []}

    snapshots: dict[str, dict[str, Any]] = {}
    for scen in summary.get("scenarios", []):
        snap_path = Path(scen.get("snapshot_path", ""))
        if not snap_path.is_file():
            snap_path = run_dir / scen.get("scenario_name", "") / "snapshot.json"
        if snap_path.is_file():
            snapshots[scen["scenario_id"]] = json.loads(snap_path.read_text(encoding="utf-8"))
    return summary, snapshots


def _compute_signal_diff(
    baseline_snap: dict[str, Any] | None,
    clean_snap: dict[str, Any] | None,
) -> dict[str, list[dict[str, Any]]]:
    """Compare Audit Findings between T1 (Dirty) and T2 (Clean)."""
    if not baseline_snap or not clean_snap:
        return {"resolved": [], "still_leaking": [], "new_issues": []}

    b_map = {
        (f["domain"], f["title"]): f
        for f in baseline_snap.get("audit", {}).get("findings", [])
    }
    c_map = {
        (f["domain"], f["title"]): f
        for f in clean_snap.get("audit", {}).get("findings", [])
    }

    resolved = [b_map[k] for k in b_map if k not in c_map]
    still_leaking = [c_map[k] for k in c_map if k in b_map]
    new_issues = [c_map[k] for k in c_map if k not in b_map]
    return {"resolved": resolved, "still_leaking": still_leaking, "new_issues": new_issues}


def generate_report(run_dir: Path, out_dir: Path | None = None) -> tuple[Path, Path]:
    """Generate Markdown and HTML QA reports for a completed run directory."""
    summary, snapshots = _load_run_bundle(run_dir)
    scenarios = summary.get("scenarios", [])
    run_id = summary.get("run_id", run_dir.name)

    target_dir = out_dir or (REPORTS_DIR / run_id)
    target_dir.mkdir(parents=True, exist_ok=True)

    diff = _compute_signal_diff(snapshots.get("T1"), snapshots.get("T2"))

    # --- Build Markdown Report ---
    md_lines: list[str] = [
        f"# Báo cáo QA Anti-Emulator — `{run_id}`",
        "",
        f"- **Thời gian tạo:** {datetime.now(timezone.utc).isoformat()}",
        f"- **Thư mục bằng chứng:** `{run_dir}`",
        f"- **Tổng số kịch bản:** {len(scenarios)}",
        "",
        "## 1. Ma trận Kết quả Kiểm thử (Test Matrix)",
        "",
        "| Kịch bản | Serial | Kỳ vọng phát hiện | Thực tế phát hiện | Crash | Stealth Score | Critical/High Leaks | Kết luận |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for sc in scenarios:
        exp = "Có (Detect)" if sc.get("expected_detection") else "Không (Clean)"
        act = "Có" if sc.get("detected") else "Không"
        crash = "CRASH" if sc.get("crashed") else "Không"
        leaks = f"{sc.get('critical_leaks', 0)} / {sc.get('high_leaks', 0)}"
        md_lines.append(
            f"| **{sc['scenario_id']}** ({sc['scenario_name']}) | `{sc.get('serial', '')}` | {exp} | {act} | {crash} | "
            f"**{sc.get('stealth_score', 0)}/100** | {leaks} | **{sc.get('verdict', '')}** |"
        )

    md_lines.extend(["", "## 2. So sánh Tín hiệu Ẩn mình (Diff: T1 Dirty → T2 Clean)", ""])
    if snapshots.get("T1") and snapshots.get("T2"):
        t1_score = snapshots["T1"].get("audit", {}).get("stealth_score", 0)
        t2_score = snapshots["T2"].get("audit", {}).get("stealth_score", 0)
        md_lines.append(f"- **Điểm ẩn mình (Stealth Score):** T1 `{t1_score}/100` → T2 `{t2_score}/100` (chênh lệch **+{t2_score - t1_score}**)")
        md_lines.append(f"- **Đã che giấu thành công ({len(diff['resolved'])}):**")
        for f in diff["resolved"]:
            md_lines.append(f"  - `[{f['severity']}]` **{f['domain']}** — {f['title']}")
        md_lines.append(f"- **Vẫn còn rò rỉ trên T2 Clean ({len(diff['still_leaking'])}):**")
        for f in diff["still_leaking"]:
            md_lines.append(
                f"  - `[{f['severity']}]` **{f['domain']}** — {f['title']} (`{f.get('evidence', '')[:140]}`)"
            )
        if diff["new_issues"]:
            md_lines.append(f"- **Vấn đề mới phát sinh trên T2 ({len(diff['new_issues'])}):**")
            for f in diff["new_issues"]:
                md_lines.append(f"  - `[{f['severity']}]` **{f['domain']}** — {f['title']}")
    else:
        md_lines.append("_Cần có đủ cả hai kịch bản `T1` và `T2` trong cùng đợt chạy để tạo bảng diff tự động._")

    md_lines.extend(["", "## 3. Chi tiết Detector Signals & Consistency theo từng kịch bản", ""])
    for sc in scenarios:
        sid = sc["scenario_id"]
        md_lines.append(f"### {sid} — {sc['scenario_name']} (`{sc['verdict']}`)")
        md_lines.append(f"- **Ghi chú thực thi:** {sc.get('notes', '')}")
        if sc.get("detector_matches"):
            md_lines.append(f"- **Detector log khớp ({len(sc['detector_matches'])} dòng):**")
            md_lines.append("```text")
            md_lines.extend(sc["detector_matches"][:15])
            md_lines.append("```")
        else:
            md_lines.append("- **Detector log khớp:** Không có dòng nào khớp regex cấu hình.")
        if sc.get("crash_matches"):
            md_lines.append("- **Cảnh báo Crash:**")
            md_lines.append("```text")
            md_lines.extend(sc["crash_matches"][:10])
            md_lines.append("```")
        snap = snapshots.get(sid)
        if snap:
            net = snap.get("network", {})
            gfx = snap.get("graphics", {})
            md_lines.append(
                f"- **Snapshot nhanh:** `uname={snap.get('probe_sections', {}).get('UNAME_M', '?')}` | "
                f"`GLES={gfx.get('gles_line', '?')}` | `TZ={net.get('timezone', '?')}` | "
                f"`Locale={net.get('locale', '?')}` | `Hostname={net.get('hostname', '?')}`"
            )
            findings = snap.get("audit", {}).get("findings", [])
            if findings:
                md_lines.append("- **Audit Findings:**")
                for f in findings:
                    md_lines.append(
                        f"  - `[{f['severity']}]` **{f['domain']}**: {f['title']} → _{f.get('recommendation', '')}_"
                    )
        md_lines.append("")

    md_path = target_dir / "report.md"
    md_path.write_text("\n".join(md_lines), encoding="utf-8")

    # --- Build Standalone HTML Dashboard ---
    rows_html = []
    for sc in scenarios:
        verdict = sc.get("verdict", "")
        badge_cls = {
            "PASS": "badge-pass",
            "FAIL": "badge-fail",
            "CRASH": "badge-crash",
        }.get(verdict, "badge-info")
        rows_html.append(
            f"<tr>"
            f"<td><strong>{html.escape(sc['scenario_id'])}</strong><br><small>{html.escape(sc['scenario_name'])}</small></td>"
            f"<td><code>{html.escape(sc.get('serial', ''))}</code></td>"
            f"<td>{'Detect' if sc.get('expected_detection') else 'Clean'}</td>"
            f"<td>{'Detected' if sc.get('detected') else 'Not Detected'}</td>"
            f"<td><strong>{sc.get('stealth_score', 0)}/100</strong></td>"
            f"<td>{sc.get('critical_leaks', 0)}C / {sc.get('high_leaks', 0)}H</td>"
            f"<td><span class='badge {badge_cls}'>{html.escape(verdict)}</span></td>"
            f"</tr>"
        )

    leaks_html = "".join(
        f"<li><span class='sev sev-{html.escape(f['severity'].lower())}'>{html.escape(f['severity'])}</span> "
        f"<strong>{html.escape(f['domain'])}</strong>: {html.escape(f['title'])} "
        f"<code>{html.escape(f.get('evidence', '')[:160])}</code></li>"
        for f in diff["still_leaking"]
    ) or "<li>Không có tín hiệu rò rỉ chung (hoặc chưa chạy đủ T1 + T2).</li>"

    resolved_html = "".join(
        f"<li><span class='sev sev-ok'>HIDDEN</span> "
        f"<strong>{html.escape(f['domain'])}</strong>: {html.escape(f['title'])}</li>"
        for f in diff["resolved"]
    ) or "<li>Chưa có dữ liệu diff T1 → T2.</li>"

    html_doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<title>QA Anti-Emulator Report — {html.escape(run_id)}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 28px; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  h1, h2 {{ color: #f8fafc; }}
  .meta {{ color: #94a3b8; margin-bottom: 24px; font-size: 14px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #38bdf8; }}
  .badge {{ padding: 4px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; }}
  .badge-pass {{ background: #14532d; color: #86efac; }}
  .badge-fail {{ background: #7f1d1d; color: #fca5a5; }}
  .badge-crash {{ background: #7c2d12; color: #fdba74; }}
  .badge-info {{ background: #334155; color: #cbd5e1; }}
  .sev {{ padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; margin-right: 6px; }}
  .sev-critical {{ background: #991b1b; color: #fecaca; }}
  .sev-high {{ background: #9a3412; color: #fed7aa; }}
  .sev-medium {{ background: #854d0e; color: #fef08a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .sev-ok {{ background: #166534; color: #bbf7d0; }}
  ul {{ line-height: 1.7; }}
</style>
</head>
<body>
<div class="container">
  <h1>Báo cáo QA Anti-Emulator — {html.escape(run_id)}</h1>
  <div class="meta">Evidence: <code>{html.escape(str(run_dir))}</code></div>
  <div class="card">
    <h2>1. Ma trận Kiểm thử (Test Matrix)</h2>
    <table>
      <thead>
        <tr>
          <th>Kịch bản</th><th>Serial</th><th>Kỳ vọng</th><th>Thực tế</th>
          <th>Stealth Score</th><th>Leaks</th><th>Kết luận</th>
        </tr>
      </thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>2. Tín hiệu đã ẩn thành công (T1 → T2)</h2>
    <ul>{resolved_html}</ul>
  </div>
  <div class="card">
    <h2>3. Tín hiệu vẫn còn rò rỉ trên T2 Clean</h2>
    <ul>{leaks_html}</ul>
  </div>
</div>
</body>
</html>
"""
    html_path = target_dir / "report.html"
    html_path.write_text(html_doc, encoding="utf-8")
    return md_path, html_path
