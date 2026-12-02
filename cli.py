"""Unified CLI for the MuMu Anti-Emulator QA Harness (Phases 0-6)."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from emulator_qa.adb_client import AdbClient, discover_adb
from emulator_qa.doctor import Doctor
from emulator_qa.downloader import download_all_modules, download_platform_tools
from emulator_qa.models import EVIDENCE_DIR, load_qa_config
from emulator_qa.mumu_manager import MuMuManager, discover_mumu_manager
from emulator_qa.provisioner import LAYER_ORDER, Provisioner
from emulator_qa.qa_runner import QARunner
from emulator_qa.reporter import generate_report
from emulator_qa.snapshot import SnapshotCollector


def _print_json(obj: object) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def cmd_status(args: argparse.Namespace) -> int:
    adb_path = discover_adb(args.adb)
    mumu_path = discover_mumu_manager(args.mumu_manager)
    adb = AdbClient(adb_path=adb_path)
    mumu = MuMuManager(exe_path=mumu_path)

    info: dict[str, object] = {
        "adb_path": adb_path,
        "adb_available": adb.is_available(),
        "adb_version": adb.version() if adb.is_available() else None,
        "adb_devices": adb.devices() if adb.is_available() else [],
        "mumu_manager_path": mumu_path,
        "mumu_available": mumu.is_available,
    }
    if mumu.is_available:
        _, vms = mumu.info_all()
        info["mumu_instances"] = vms
    _print_json(info)
    return 0


def cmd_download(args: argparse.Namespace) -> int:
    summary: dict[str, object] = {}
    if not args.skip_adb:
        print("[1/2] Dang tai Android Platform Tools (adb.exe)...")
        summary["platform_tools"] = download_platform_tools(force=args.force)
    if not args.skip_modules:
        print("[2/2] Dang tai cac module tu GitHub Releases...")
        only = set(args.only.split(",")) if args.only else None
        summary["modules"] = download_all_modules(
            include_optional=args.include_optional,
            force=args.force,
            only_ids=only,
        )
    _print_json(summary)
    errs = summary.get("modules", {}).get("errors", []) if isinstance(summary.get("modules"), dict) else []
    return 1 if errs else 0


def cmd_vms(args: argparse.Namespace) -> int:
    mumu = MuMuManager(exe_path=args.mumu_manager)
    if not mumu.is_available:
        print(
            "LOI: Khong tim thay MuMuManager.exe. Cai dat MuMu Player (Android 15 / v6.8+) "
            "tu https://www.mumuplayer.com truoc.",
            file=sys.stderr,
        )
        return 1

    action = args.vm_action
    if action == "list":
        res, parsed = mumu.info_all()
        _print_json({"ok": res.ok, "instances": parsed, "stderr": res.stderr})
        return 0 if res.ok else 1

    if action == "init-pair":
        # Ensure index 0 (Dirty Baseline) and clone to index 1 (Stealth Clean)
        _, parsed = mumu.info_all()
        actions = []
        if "0" not in parsed:
            r = mumu.create(1)
            actions.append({"create_0": r.ok, "out": r.stdout.strip(), "err": r.stderr.strip()})
        r_ren0 = mumu.rename(0, "QA_Dirty_Baseline")
        actions.append({"rename_0": r_ren0.ok})
        if "1" not in parsed:
            r_clone = mumu.clone(0)
            actions.append({"clone_0_to_1": r_clone.ok, "out": r_clone.stdout.strip(), "err": r_clone.stderr.strip()})
        r_ren1 = mumu.rename(1, "QA_Stealth_Clean")
        actions.append({"rename_1": r_ren1.ok})
        _print_json({"actions": actions})
        return 0

    vm_idx = args.index
    if action == "launch":
        r = mumu.launch(vm_idx)
    elif action == "shutdown":
        r = mumu.shutdown(vm_idx)
    elif action == "restart":
        r = mumu.restart(vm_idx)
    elif action == "clone":
        r = mumu.clone(vm_idx)
    elif action == "adb":
        r = mumu.adb_connect(vm_idx)
    else:
        print(f"Hanh dong khong ho tro: {action}", file=sys.stderr)
        return 2

    _print_json({"action": action, "vm_index": vm_idx, "ok": r.ok, "stdout": r.stdout.strip(), "stderr": r.stderr.strip()})
    return 0 if r.ok else 1


def cmd_provision(args: argparse.Namespace) -> int:
    adb = AdbClient(adb_path=args.adb)
    if ":" in args.serial and not args.dry_run:
        adb.connect(args.serial)
    prov = Provisioner(adb)

    layers = LAYER_ORDER if args.layer == "all" else [l.strip() for l in args.layer.split(",")]
    results = []
    has_err = False
    for layer in layers:
        res = prov.install_layer(
            serial=args.serial,
            layer=layer,
            include_optional=args.include_optional,
            auto_reboot=not args.no_reboot,
            dry_run=args.dry_run,
        )
        results.append(res)
        if res.get("errors"):
            has_err = True
            if not args.continue_on_error:
                break
    _print_json({"serial": args.serial, "layers": results})
    return 1 if has_err else 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    adb = AdbClient(adb_path=args.adb)
    if ":" in args.serial:
        adb.connect(args.serial)
    snapper = SnapshotCollector(adb)
    out_dir = Path(args.out) if args.out else (EVIDENCE_DIR / f"snapshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    data = snapper.collect(serial=args.serial, output_dir=out_dir, label=args.label)
    _print_json(
        {
            "output_dir": str(out_dir),
            "stealth_score": data["audit"]["stealth_score"],
            "severity_counts": data["audit"]["severity_counts"],
            "findings": data["audit"]["findings"],
        }
    )
    return 0


def cmd_qa(args: argparse.Namespace) -> int:
    adb = AdbClient(adb_path=args.adb)
    runner = QARunner(adb)
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]

    serial_overrides: dict[str, str] = {}
    if args.serial_map:
        for item in args.serial_map.split(","):
            if "=" in item:
                k, v = item.split("=", 1)
                serial_overrides[k.strip()] = v.strip()

    run_dir, results = runner.run_matrix(
        scenario_ids=scenarios,
        run_id=args.run_id,
        serial_overrides=serial_overrides,
        observe_seconds=args.observe,
        skip_app_launch=args.skip_app_launch,
        quiet_adb=args.quiet_adb,
    )
    md_path, html_path = generate_report(run_dir)
    _print_json(
        {
            "run_dir": str(run_dir),
            "report_md": str(md_path),
            "report_html": str(html_path),
            "results": [r.to_dict() for r in results],
        }
    )
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    if not run_dir.is_dir():
        run_dir = EVIDENCE_DIR / args.run_dir
    if not run_dir.is_dir():
        print(f"LOI: Khong tim thay thu muc evidence: {args.run_dir}", file=sys.stderr)
        return 1
    md_path, html_path = generate_report(run_dir)
    _print_json({"report_md": str(md_path), "report_html": str(html_path)})
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    adb = AdbClient(adb_path=args.adb)
    if ":" in args.serial:
        adb.connect(args.serial)
    doc = Doctor(adb)
    result = doc.diagnose(args.serial)
    _print_json(result)
    return 1 if result["summary"]["fail"] > 0 else 0


def build_parser() -> argparse.ArgumentParser:
    cfg = load_qa_config()
    default_clean_serial = cfg["mumu_instances"]["stealth_clean"]["adb_serial"]

    p = argparse.ArgumentParser(
        prog="emulator_qa",
        description="MuMu Player Android 15 Anti-Emulator QA Harness & Automation Suite",
    )
    p.add_argument("--adb", default=None, help="Duong dan adb.exe tuy chon")
    p.add_argument("--mumu-manager", default=None, help="Duong dan MuMuManager.exe tuy chon")

    sub = p.add_subparsers(dest="command", required=True)

    sp_status = sub.add_parser("status", help="Kiem tra ADB, MuMuManager va thiet bi dang ket noi")
    sp_status.set_defaults(func=cmd_status)

    sp_dl = sub.add_parser("download", help="Tai ADB Platform Tools va toan bo module GitHub Releases")
    sp_dl.add_argument("--include-optional", action="store_true", help="Tai them module tuy chon (vi du Shamiko)")
    sp_dl.add_argument("--force", action="store_true", help="Tai lai du da co trong cache")
    sp_dl.add_argument("--skip-adb", action="store_true", help="Bo qua tai Android Platform Tools")
    sp_dl.add_argument("--skip-modules", action="store_true", help="Bo qua tai module GitHub")
    sp_dl.add_argument("--only", default="", help="Chi tai cac module ID ngan cach bang dau phay")
    sp_dl.set_defaults(func=cmd_download)

    sp_vms = sub.add_parser("vms", help="Quan ly instance MuMu (Dirty Baseline vs Stealth Clean)")
    sp_vms.add_argument(
        "vm_action",
        choices=["list", "init-pair", "launch", "shutdown", "restart", "clone", "adb"],
    )
    sp_vms.add_argument("--index", type=int, default=0, help="Chi so VM MuMu (0=Dirty, 1=Clean)")
    sp_vms.set_defaults(func=cmd_vms)

    sp_prov = sub.add_parser("provision", help="Cai dat & xac minh tung lop an minh (L1..L6 hoac all)")
    sp_prov.add_argument("--serial", default=default_clean_serial, help=f"ADB serial (mac dinh: {default_clean_serial})")
    sp_prov.add_argument("--layer", default="all", help=f"Ten layer ({','.join(LAYER_ORDER)} hoac all)")
    sp_prov.add_argument("--include-optional", action="store_true", help="Cai them module tuy chon (co canh bao xung dot)")
    sp_prov.add_argument("--no-reboot", action="store_true", help="Khong tu dong reboot sau moi layer")
    sp_prov.add_argument("--dry-run", action="store_true", help="Mo phong cac lenh se chay ma khong tac dong emulator")
    sp_prov.add_argument("--continue-on-error", action="store_true", help="Tiep tuc layer sau neu co loi")
    sp_prov.set_defaults(func=cmd_provision)

    sp_snap = sub.add_parser("snapshot", help="Chup Consistency Snapshot 10 nhom tin hieu va cham diem Stealth")
    sp_snap.add_argument("--serial", default=default_clean_serial, help="ADB serial")
    sp_snap.add_argument("--label", default="manual_snapshot", help="Nhan snapshot")
    sp_snap.add_argument("--out", default="", help="Thu muc xuat tuy chon")
    sp_snap.set_defaults(func=cmd_snapshot)

    sp_qa = sub.add_parser("qa", help="Chay ma tran test QA (T1,T2,T3,T4 hoac T2a,T2b) va xuat bao cao")
    sp_qa.add_argument("--scenarios", default="T1,T2", help="Danh sach kich ban, vd: T1,T2,T3,T4")
    sp_qa.add_argument("--run-id", default=None, help="Ten dot chay (mac dinh theo timestamp)")
    sp_qa.add_argument("--serial-map", default="", help="Ghi de serial theo dang T1=127.0.0.1:16384,T3=R58M12345")
    sp_qa.add_argument("--observe", type=int, default=None, help="So giay quan sat logcat sau khi mo app")
    sp_qa.add_argument("--skip-app-launch", action="store_true", help="Chi chup snapshot + logcat, khong mo APK")
    sp_qa.add_argument("--quiet-adb", action="store_true", help="Tat tam adbd trong luc mo app (an cong 5555 tren /proc/net/tcp6)")
    sp_qa.set_defaults(func=cmd_qa)

    sp_rep = sub.add_parser("report", help="Tao lai bao cao Markdown + HTML tu thu muc evidence co san")
    sp_rep.add_argument("run_dir", help="Ten run_id trong evidence/ hoac duong dan day du")
    sp_rep.set_defaults(func=cmd_report)

    sp_doc = sub.add_parser("doctor", help="Chay bo chan doan su co Giai doan 6")
    sp_doc.add_argument("--serial", default=default_clean_serial, help="ADB serial")
    sp_doc.set_defaults(func=cmd_doctor)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
