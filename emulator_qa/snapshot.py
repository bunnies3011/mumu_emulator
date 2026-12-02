"""Enhanced 10-Domain Consistency Snapshot Collector & Stealth Leak Analyzer."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adb_client import AdbClient
from .models import (
    AuditFinding,
    SCRIPTS_DIR,
    TOOLS_DIR,
    load_device_profile,
    load_qa_config,
    save_json,
)

PROP_INTEREST_PREFIXES = (
    "ro.product.",
    "ro.build.",
    "ro.hardware",
    "ro.board.",
    "ro.kernel.",
    "ro.boot.",
    "ro.debuggable",
    "ro.secure",
    "ro.dalvik.",
    "ro.vendor.widevine",
    "net.hostname",
    "persist.sys.timezone",
    "persist.sys.locale",
    "persist.sys.language",
    "persist.sys.country",
    "gsm.",
    "init.svc.adbd",
    "service.adb.",
)

# Standard ADB / MuMu TCP ports in uppercase 4-hex /proc/net/tcp format
SUSPICIOUS_TCP_PORTS = {
    "15B3": "5555 (ADB TCP)",
    "4000": "16384 (MuMu default ADB)",
    "4020": "16416 (MuMu instance 1 ADB)",
    "69A2": "27042 (Frida default server)",
    "69A3": "27043 (Frida secondary)",
}


def _parse_probe_sections(raw_text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in raw_text.splitlines():
        m = re.match(r"^===SECTION:([A-Z0-9_]+)===$", line.strip())
        if m:
            current = m.group(1)
            if current == "END":
                break
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def _extract_gles_line(surfaceflinger_dump: str) -> str:
    for line in surfaceflinger_dump.splitlines():
        if "GLES:" in line or "OpenGL ES" in line:
            return line.strip()
    return ""


def _parse_battery(battery_dump: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in battery_dump.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip().lower()] = v.strip()
    return info


def _parse_macs_and_ifaces(ip_addr_text: str) -> tuple[list[str], list[str]]:
    ifaces = re.findall(r"^\d+:\s+([^:@\s]+)", ip_addr_text, flags=re.MULTILINE)
    macs = re.findall(r"link/ether\s+([0-9a-fA-F:]{17})", ip_addr_text)
    return ifaces, [m.lower() for m in macs]


def _parse_listening_ports(proc_net_tcp: str) -> list[str]:
    hits: list[str] = []
    for line in proc_net_tcp.splitlines():
        parts = line.split()
        if len(parts) < 4 or ":" not in parts[1]:
            continue
        state = parts[3]
        if state != "0A":  # TCP_LISTEN
            continue
        port_hex = parts[1].split(":")[1].upper()
        if port_hex in SUSPICIOUS_TCP_PORTS:
            label = SUSPICIOUS_TCP_PORTS[port_hex]
            if label not in hits:
                hits.append(label)
    return hits


def _analyze_sensor_variance(sensor_dump: str) -> dict[str, Any]:
    """Inspect sensorservice dump for present hardware sensors and flat/constant readings."""
    lower = sensor_dump.lower()
    detected_types = {
        "accelerometer": "accelerometer" in lower,
        "gyroscope": "gyroscope" in lower,
        "magnetic": ("magnetic" in lower or "magnetometer" in lower),
        "proximity": "proximity" in lower,
        "light": "light" in lower,
        "pressure": ("pressure" in lower or "barometer" in lower),
    }
    virtual_vendors = sorted(
        set(re.findall(r"(goldfish|ranchu|qemu|mumu|nemu|aosp\s+emulator)", lower))
    )

    # Support both parenthesized `(x, y, z)` and Android 15 `wall=...) x, y, z,` event formats
    sample_tuples = re.findall(
        r"\(\s*(-?\d+\.\d+)\s*,\s*(-?\d+\.\d+)\s*,\s*(-?\d+\.\d+)\s*\)",
        sensor_dump,
    )
    if not sample_tuples:
        sample_tuples = re.findall(
            r"wall=[^\)]+\)\s*(-?\d+\.\d+),\s*(-?\d+\.\d+),\s*(-?\d+\.\d+)",
            sensor_dump,
        )
    flat_readings = False
    if len(sample_tuples) >= 3:
        unique_samples = set(sample_tuples[:15])
        if len(unique_samples) == 1:
            flat_readings = True

    return {
        "detected_types": detected_types,
        "virtual_vendor_hits": virtual_vendors,
        "sample_count": len(sample_tuples),
        "flat_constant_readings": flat_readings,
    }


def analyze_snapshot(
    snapshot_data: dict[str, Any],
    profile: dict[str, Any] | None = None,
    qa_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run automated anti-emulator & consistency audit over collected snapshot data."""
    profile = profile or load_device_profile()
    qa_config = qa_config or load_qa_config()
    findings: list[AuditFinding] = []

    props: dict[str, str] = snapshot_data.get("props", {})
    sections: dict[str, str] = snapshot_data.get("probe_sections", {})

    # 1. System Properties vs Target Profile & Emulator Substrings
    forbidden_subs = [s.lower() for s in profile.get("forbidden_prop_substrings", [])]
    bad_prop_hits: list[str] = []
    for k, v in props.items():
        lv = v.lower()
        for sub in forbidden_subs:
            if sub in lv:
                bad_prop_hits.append(f"{k}={v} (matched '{sub}')")
                break
    if bad_prop_hits:
        findings.append(
            AuditFinding(
                domain="props",
                severity="CRITICAL",
                title="Thuoc tinh he thong (getprop) lo dau vet emulator/debug",
                detail=f"Phat hien {len(bad_prop_hits)} thuoc tinh chua tu khoa nhay cam.",
                evidence="; ".join(bad_prop_hits[:10]),
                recommendation="Ap dung fix_aurora_hardware / NoEmulator / resetprop cho cac thuoc tinh bi lo.",
            )
        )

    mismatched_profile: list[str] = []
    for k, expected in profile.get("expected_props", {}).items():
        actual = props.get(k, "")
        if actual and actual != expected:
            mismatched_profile.append(f"{k}: actual='{actual}' != expected='{expected}'")
    if mismatched_profile:
        findings.append(
            AuditFinding(
                domain="props",
                severity="HIGH",
                title=f"Thuoc tinh phan cung khong nhat quan voi profile {profile.get('profile_name')}",
                detail=f"{len(mismatched_profile)} thuoc tinh lech khoi template thiet bi that.",
                evidence="; ".join(mismatched_profile[:10]),
                recommendation="Dong bo template phan cung (brand/device/board.platform/verifiedbootstate/flash.locked).",
            )
        )

    # 2. Kernel & Architecture (uname / cpuinfo / ABI / Houdini)
    uname_a = sections.get("UNAME", "")
    uname_m = sections.get("UNAME_M", "")
    cpuinfo = sections.get("CPUINFO", "")
    abi_list = props.get("ro.product.cpu.abilist", "")
    maps_self = sections.get("MAPS_SELF", "")

    if any(tok in uname_a.lower() for tok in ("x86_64", "i686", "qemu", "mumu", "nemu")):
        findings.append(
            AuditFinding(
                domain="kernel_arch",
                severity="HIGH",
                title="Syscall uname() van tra ve kien truc x86_64 / dau vet emulator",
                detail="Bind mount khong chan duoc syscall uname(). App goi uname() se thay kien truc PC.",
                evidence=f"uname -a: {uname_a}",
                recommendation="Bat SUSFS set_uname (hoac mumu_kmod_load) cho moc ablation T2c va kiem tra tinh on dinh Houdini.",
            )
        )

    if any(tok in abi_list.lower() for tok in ("x86_64", "x86")):
        findings.append(
            AuditFinding(
                domain="kernel_arch",
                severity="HIGH",
                title="Build.SUPPORTED_ABIS lo kien truc x86/x86_64",
                detail="Thiet bi ARM64 that chi bao arm64-v8a / armeabi-v7a.",
                evidence=f"ro.product.cpu.abilist={abi_list}",
                recommendation="Kiem tra module spoof ABI / fix_aurora_hardware.",
            )
        )

    if any(tok in cpuinfo.lower() for tok in ("genuineintel", "authenticamd", "qemu", "hypervisor", "virtual")):
        findings.append(
            AuditFinding(
                domain="kernel_arch",
                severity="CRITICAL",
                title="/proc/cpuinfo lo CPU desktop (Intel/AMD/Hypervisor)",
                detail="App doc /proc/cpuinfo se nhan ra moi truong x86_64 ngay lap tuc.",
                evidence=" | ".join(cpuinfo.splitlines()[:5]),
                recommendation="Dung SUSFS / mumu_stealth_deep bind-mount /proc/cpuinfo cua Snapdragon 8 Gen 3.",
            )
        )

    if "houdini" in maps_self.lower():
        findings.append(
            AuditFinding(
                domain="kernel_arch",
                severity="MEDIUM",
                title="Phat hien libhoudini trong /proc/self/maps",
                detail="Lop dich ARM->x86 Houdini co the bi native detector soi qua /proc/self/maps.",
                evidence=maps_self[:240],
                recommendation="Ghi nhan day la gioi han co huu cua MuMu x86_64 khi dien giai ket qua QA.",
            )
        )

    # 3. Filesystem & Emulator Artifacts + DMI
    present_paths: list[str] = snapshot_data.get("present_artifact_paths", [])
    stat_only_paths: list[str] = snapshot_data.get("stat_only_artifact_paths", [])
    if present_paths:
        findings.append(
            AuditFinding(
                domain="emulator_artifacts",
                severity="CRITICAL",
                title=f"Phat hien {len(present_paths)} duong dan dac trung emulator/root doc duoc",
                detail="App thuong co the mo/doc truc tiep cac duong dan nay.",
                evidence=", ".join(present_paths[:12]),
                recommendation="An bang SUSFS/LSPosed File hook hoac khoa quyen thu muc doi voi app UID.",
            )
        )
    if stat_only_paths:
        findings.append(
            AuditFinding(
                domain="emulator_artifacts",
                severity="LOW",
                title=f"{len(stat_only_paths)} duong dan da khoa quyen doc (chi con stat thay ton tai)",
                detail="App thuong bi EACCES khi mo/liet ke ben trong, chi stat() tra ve ton tai.",
                evidence=", ".join(stat_only_paths[:12]),
                recommendation="Da an toan cho hau het detector doc noi dung; neu can xoa han stat() can SUSFS/LSPosed File hook.",
            )
        )

    dmi_text = sections.get("DMI", "")
    if dmi_text and any(tok in dmi_text.lower() for tok in ("virtual", "qemu", "vmware", "vbox", "mumu", "nemu", "innotek")):
        findings.append(
            AuditFinding(
                domain="emulator_artifacts",
                severity="HIGH",
                title="/sys/class/dmi/id/* lo thong tin hypervisor/PC",
                detail="Thiet bi Android ARM that thuong khong co SMBIOS/DMI cua may ao PC.",
                evidence=dmi_text.replace("\n", "; "),
                recommendation="An /sys/class/dmi/id bang SUSFS hoac bind-mount sach.",
            )
        )

    # 4. Root / Mounts / SELinux
    mounts_text = sections.get("MOUNTS", "")
    if mounts_text:
        findings.append(
            AuditFinding(
                domain="root_stealth",
                severity="HIGH",
                title="/proc/mounts lo mount nhay cam (ksu/overlay/adb/zygisk/nemu)",
                detail="Cac dong mount bat thuong trong /proc/mounts la tin hieu manh cua root/emulator.",
                evidence=" | ".join(mounts_text.splitlines()[:5]),
                recommendation="Xac minh SUSFS umount / KernelSU umount cho UID app test.",
            )
        )

    selinux = sections.get("GETENFORCE", "").strip()
    selinux_protected = (
        not selinux
        or selinux.lower() == "enforcing"
        or "permission denied" in selinux.lower()
        or "couldn't get" in selinux.lower()
    )
    if not selinux_protected:
        findings.append(
            AuditFinding(
                domain="root_stealth",
                severity="MEDIUM",
                title=f"SELinux khong o che do Enforcing ({selinux})",
                detail="Thiet bi Android production luon chay SELinux Enforcing.",
                evidence=f"getenforce={selinux}",
                recommendation="Bat KernelSU selinux_hide=1 de che /sys/fs/selinux doi voi app UID.",
            )
        )

    # 5. Graphics / GPU (GLES / SurfaceFlinger)
    gles_line = snapshot_data.get("graphics", {}).get("gles_line", "")
    gfx_forbidden = profile.get("expected_graphics", {}).get("forbidden_substrings", [])
    matched_gfx = [s for s in gfx_forbidden if s.lower() in gles_line.lower()]
    if matched_gfx:
        findings.append(
            AuditFinding(
                domain="graphics",
                severity="CRITICAL",
                title="GPU/OpenGL ES renderer lo card desktop hoac renderer ao",
                detail="Rat lech voi GPU Adreno cua Xiaomi 14 Ultra (aurora) — vector anti-emulator rat manh.",
                evidence=f"{gles_line} (matched: {', '.join(matched_gfx)})",
                recommendation="Kiem tra kha nang spoof GL_VENDOR/GL_RENDERER trong MuMu/LSPosed hoac ghi nhan gioi han.",
            )
        )

    # 6. Sensors (missing sensors / virtual vendor / flat readings)
    sensor_info = snapshot_data.get("sensors", {})
    detected_sensors = sensor_info.get("detected_types", {})
    missing_sensors = [
        s for s in profile.get("expected_sensors", []) if not detected_sensors.get(s, False)
    ]
    if missing_sensors:
        findings.append(
            AuditFinding(
                domain="sensors",
                severity="HIGH",
                title=f"Thieu cam bien phan cung co ban: {', '.join(missing_sensors)}",
                detail="Thieu gia toc ke / con quay hoi chuyen / tu ke la dau hieu dien hinh cua emulator.",
                evidence=str(detected_sensors),
                recommendation="Bat mo phong cam bien trong MuMu hoac dung module LSPosed bom du lieu cam bien.",
            )
        )
    if sensor_info.get("virtual_vendor_hits"):
        findings.append(
            AuditFinding(
                domain="sensors",
                severity="HIGH",
                title="Ten nha san xuat cam bien lo emulator",
                detail="Vendor cam bien chua tu khoa ao hoa.",
                evidence=", ".join(sensor_info["virtual_vendor_hits"]),
                recommendation="Hook SensorManager qua LSPosed de spoof vendor/name cam bien.",
            )
        )
    if sensor_info.get("flat_constant_readings"):
        findings.append(
            AuditFinding(
                domain="sensors",
                severity="MEDIUM",
                title="Du lieu cam bien co gia tri hang so (khong co nhieu tu nhien)",
                detail="Nhieu mau cam bien lien tiep giong het nhau (zero variance).",
                evidence=f"sample_count={sensor_info.get('sample_count')}",
                recommendation="Dung module LSPosed bom nhieu Gaussian nho vao gia toc ke / con quay.",
            )
        )

    # 7. Battery & Thermal
    battery = snapshot_data.get("battery", {})
    if battery.get("level") == "100" and battery.get("ac powered") == "true":
        findings.append(
            AuditFinding(
                domain="battery_thermal",
                severity="LOW",
                title="Pin luon 100% va cam sac AC co dinh",
                detail="Nhieu detector ket hop tinh trang pin tinh + nhiet do co dinh vao diem rui ro emulator.",
                evidence=f"level={battery.get('level')}, ac={battery.get('ac powered')}, temp={battery.get('temperature')}",
                recommendation="Mo phong muc pin tu nhien (vi du 67%, discharging) truoc khi chay test: dumpsys battery set level 67.",
            )
        )
    if not sections.get("THERMAL", "").strip():
        findings.append(
            AuditFinding(
                domain="battery_thermal",
                severity="LOW",
                title="Khong tim thay thermal zones trong /sys/class/thermal",
                detail="Dien thoai that luon co nhieu vung cam bien nhiet (CPU/GPU/battery).",
                evidence="/sys/class/thermal/thermal_zone* trong",
                recommendation="Ghi nhan khi danh gia cross-signal consistency.",
            )
        )

    # 8. Network, ADB Ports, MAC OUI, Timezone & Locale Consistency
    ifaces = snapshot_data.get("network", {}).get("interfaces", [])
    macs = snapshot_data.get("network", {}).get("macs", [])
    open_ports = snapshot_data.get("network", {}).get("suspicious_listening_ports", [])

    if "eth0" in ifaces and not any(i.startswith("wlan") for i in ifaces):
        findings.append(
            AuditFinding(
                domain="network",
                severity="MEDIUM",
                title="Giao dien mang chinh la eth0 (khong co wlan0)",
                detail="Dien thoai that hiem khi chi co eth0 lam giao dien mang mac dinh.",
                evidence=f"interfaces={ifaces}",
                recommendation="Bat che do bridged/Wi-Fi gia lap neu MuMu ho tro hoac ghi nhan gioi han.",
            )
        )

    bad_ouis = [
        mac
        for mac in macs
        if any(mac.startswith(oui.lower()) for oui in profile.get("forbidden_mac_ouis", []))
    ]
    if bad_ouis:
        findings.append(
            AuditFinding(
                domain="network",
                severity="HIGH",
                title="Dia chi MAC thuoc dai OUI card mang ao (VirtualBox/VMware/QEMU)",
                detail="Detector kiem tra tien to OUI MAC se phat hien may ao.",
                evidence=", ".join(bad_ouis),
                recommendation="Doi MAC sang dai OUI thiet bi Xiaomi that.",
            )
        )

    if open_ports:
        findings.append(
            AuditFinding(
                domain="network",
                severity="HIGH",
                title="Phat hien cong ADB/Frida dang mo trong /proc/net/tcp",
                detail="App quet /proc/net/tcp co the thay cong ADB (5555/16384) hoac Frida (27042).",
                evidence=", ".join(open_ports),
                recommendation="Dung adb-hide-susfs hoac tat ADB mang khi test (neu khong can Frida).",
            )
        )

    cons_cfg = qa_config.get("consistency_target", {})
    actual_tz = props.get("persist.sys.timezone", "")
    actual_loc = props.get("persist.sys.locale", "")
    actual_hn = props.get("net.hostname", "")
    if cons_cfg.get("expected_timezone") and actual_tz and actual_tz != cons_cfg["expected_timezone"]:
        findings.append(
            AuditFinding(
                domain="consistency",
                severity="HIGH",
                title="Mui gio khong khop voi quoc gia Proxy muc tieu",
                detail=f"Proxy region={cons_cfg.get('proxy_country')} nhung timezone la '{actual_tz}'.",
                evidence=f"actual='{actual_tz}', expected='{cons_cfg.get('expected_timezone')}'",
                recommendation="Chay: .\\run.cmd provision --layer L6_consistency",
            )
        )
    if cons_cfg.get("expected_locale") and actual_loc and actual_loc != cons_cfg["expected_locale"]:
        findings.append(
            AuditFinding(
                domain="consistency",
                severity="MEDIUM",
                title="Locale he thong khong khop voi quoc gia Proxy",
                detail=f"Locale hien tai '{actual_loc}' lech voi '{cons_cfg.get('expected_locale')}'.",
                evidence=f"actual='{actual_loc}', expected='{cons_cfg.get('expected_locale')}'",
                recommendation="Chay: .\\run.cmd provision --layer L6_consistency",
            )
        )
    if actual_hn and any(tok in actual_hn.lower() for tok in ("mumu", "nemu", "desktop-", "win", "localhost")):
        findings.append(
            AuditFinding(
                domain="consistency",
                severity="MEDIUM",
                title=f"net.hostname co nguy co lo may tinh Windows / emulator ({actual_hn})",
                detail="Hostname mac dinh bi gui trong goi tin DHCP/mDNS/proxy.",
                evidence=f"net.hostname={actual_hn}",
                recommendation="Cai random_hostname hoac chay layer L6_consistency.",
            )
        )

    # 8b. Telephony / Carrier / Baseband / RIL consistency
    ril_impl = props.get("gsm.version.ril-impl", "")
    baseband = props.get("gsm.version.baseband", "")
    sim_iso = props.get("gsm.sim.operator.iso-country", "") or props.get("gsm.operator.iso-country", "")
    sim_alpha = props.get("gsm.sim.operator.alpha", "") or props.get("gsm.operator.alpha", "")
    expected_cc = (cons_cfg.get("proxy_country") or "").lower()

    if "reference-ril" in ril_impl.lower():
        findings.append(
            AuditFinding(
                domain="telephony",
                severity="HIGH",
                title="gsm.version.ril-impl lo 'android reference-ril' cua emulator",
                detail="Thiet bi that dung RIL cua Qualcomm/MediaTek/Samsung, khong dung reference-ril.",
                evidence=f"gsm.version.ril-impl={ril_impl}",
                recommendation="Cai mumu_aurora_stealth v2.0+ (resetprop gsm.version.ril-impl -> Qualcomm RIL 1.0).",
            )
        )
    if baseband == "1.0.0.0":
        findings.append(
            AuditFinding(
                domain="telephony",
                severity="MEDIUM",
                title="gsm.version.baseband lo gia tri gia lap mac dinh (1.0.0.0)",
                detail="Baseband mac dinh 1.0.0.0 la dau hieu dien hinh cua emulator.",
                evidence=f"gsm.version.baseband={baseband}",
                recommendation="Spoof gsm.version.baseband theo baseband Qualcomm SM8650.",
            )
        )
    if expected_cc and sim_iso and sim_iso.lower() != expected_cc:
        findings.append(
            AuditFinding(
                domain="telephony",
                severity="HIGH",
                title=f"Nha mang/Quoc gia SIM ({sim_alpha} / {sim_iso}) lech voi quoc gia Proxy ({expected_cc.upper()})",
                detail="Detector check TelephonyManager.getSimCountryIso() / getNetworkOperatorName() se thay su mau thuan.",
                evidence=f"sim_iso={sim_iso}, alpha={sim_alpha}, expected={expected_cc}",
                recommendation="Dong bo consistency.conf trong mumu_aurora_stealth v2.0+ theo quoc gia Proxy.",
            )
        )

    # 9. Sensitive Packages Visible (skip penalizing root pm list when probe ran as App-UID with HMA active)
    visible_pkgs: list[str] = snapshot_data.get("sensitive_packages_visible", [])
    if visible_pkgs and snapshot_data.get("probe_context", "root") != "app_uid_hma":
        findings.append(
            AuditFinding(
                domain="packages",
                severity="HIGH",
                title=f"Lo {len(visible_pkgs)} goi ung dung root/module/MuMu trong PackageManager",
                detail="Can an cac package nay doi voi app clone bang HMA-OSS.",
                evidence=", ".join(visible_pkgs),
                recommendation="Cau hinh blacklist trong HMA-OSS cho dung package app clone.",
            )
        )

    # Compute Stealth Score (0-100)
    weights = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2, "INFO": 0}
    penalty = sum(weights.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in weights}

    return {
        "stealth_score": score,
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
    }


class SnapshotCollector:
    """Collects raw device evidence + structured Consistency Snapshot over ADB."""

    def __init__(self, adb: AdbClient) -> None:
        self.adb = adb
        self.profile = load_device_profile()
        self.qa_config = load_qa_config()

    def collect(
        self,
        serial: str,
        output_dir: Path | None = None,
        label: str = "snapshot",
        app_uid: int = 10059,
    ) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        all_props = self.adb.getprop_all(serial=serial)
        filtered_props = {
            k: v
            for k, v in all_props.items()
            if k.startswith(PROP_INTEREST_PREFIXES) or "qemu" in k.lower() or "mumu" in k.lower()
        }

        # Determine whether we can execute probes under a real unprivileged App-UID (uid=10059, untrusted_app)
        uid_exec_local = TOOLS_DIR / "uid_exec_x86_64"
        uid_exec_remote = "/data/local/tmp/_qa_uid_exec"
        use_app_uid = False
        probe_context = "shell"

        if uid_exec_local.is_file() and self.adb.is_shell_root(serial=serial):
            push_u = self.adb.push(uid_exec_local, uid_exec_remote, serial=serial)
            if push_u.ok:
                self.adb.shell(f"chmod 755 {uid_exec_remote}", serial=serial, timeout=15)
                use_app_uid = True

        # Run lightweight probe script on device (prefer real App-UID + untrusted_app SELinux context)
        probe_local = SCRIPTS_DIR / "device_probe.sh"
        probe_remote = "/data/local/tmp/_qa_device_probe.sh"
        probe_out = ""
        if probe_local.is_file():
            self.adb.push(probe_local, probe_remote, serial=serial)
            self.adb.shell(f"chmod 755 {probe_remote}", serial=serial, timeout=15)
            if use_app_uid:
                app_res = self.adb.shell(
                    f"runcon u:r:untrusted_app:s0:c59,c256,c512,c768 {uid_exec_remote} {app_uid} {probe_remote}",
                    serial=serial,
                    timeout=45,
                )
                if "===SECTION:UNAME===" in app_res.stdout:
                    probe_out = app_res.stdout
                    probe_context = f"app_uid_{app_uid}_untrusted_app"
            if not probe_out:
                probe_out = self.adb.shell(f"sh {probe_remote}", serial=serial, timeout=45).stdout
                probe_context = "root_or_shell"
            self.adb.shell(f"rm -f {probe_remote}", serial=serial, timeout=15)
        else:
            probe_out = self.adb.shell("uname -a", serial=serial, timeout=15).stdout
        sections = _parse_probe_sections(probe_out)

        # Check emulator artifact paths from App-UID context if available (distinguishes READABLE vs STAT_ONLY vs HIDDEN)
        paths = self.profile.get("emulator_artifact_paths", [])
        present_paths: list[str] = []
        stat_only_paths: list[str] = []

        if use_app_uid and probe_context.startswith("app_uid_"):
            path_script_local = TOOLS_DIR / "_qa_path_probe.sh"
            lines = ["#!/system/bin/sh"]
            for p in paths:
                lines.append(
                    f'if [ -r "{p}" ]; then echo "R:{p}"; elif [ -e "{p}" ]; then echo "S:{p}"; fi'
                )
            path_script_local.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
            path_remote = "/data/local/tmp/_qa_path_probe.sh"
            self.adb.push(path_script_local, path_remote, serial=serial)
            path_script_local.unlink(missing_ok=True)
            self.adb.shell(f"chmod 755 {path_remote}", serial=serial, timeout=15)
            p_res = self.adb.shell(
                f"runcon u:r:untrusted_app:s0:c59,c256,c512,c768 {uid_exec_remote} {app_uid} {path_remote}",
                serial=serial,
                timeout=30,
            )
            self.adb.shell(f"rm -f {path_remote} {uid_exec_remote}", serial=serial, timeout=15)
            for raw in p_res.stdout.splitlines():
                ln = raw.strip()
                if ln.startswith("R:"):
                    present_paths.append(ln[2:])
                elif ln.startswith("S:"):
                    stat_only_paths.append(ln[2:])
        else:
            check_cmd = " ; ".join(f'[ -e "{p}" ] && echo "{p}"' for p in paths)
            present_res = self.adb.shell(check_cmd, serial=serial, timeout=30)
            present_paths = [line.strip() for line in present_res.stdout.splitlines() if line.strip()]

        # Dumpsys collections (graphics, sensors, battery, telephony, media)
        sf_dump = self.adb.shell(
            'dumpsys SurfaceFlinger | grep -iE "GLES:|OpenGL ES|Vulkan" | head -n 15',
            serial=serial,
            timeout=30,
        ).stdout
        sensor_dump = self.adb.shell("dumpsys sensorservice | head -n 190", serial=serial, timeout=30).stdout
        battery_dump = self.adb.shell("dumpsys battery", serial=serial, timeout=20).stdout
        telephony_dump = self.adb.shell(
            'dumpsys telephony.registry | grep -E "mServiceState|mSignalStrength|mDataConnectionState" | head -n 40',
            serial=serial,
            timeout=25,
        ).stdout
        media_dump = self.adb.shell(
            'dumpsys media.player | grep -iE "OMX\\.|c2\\.|widevine" | head -n 40',
            serial=serial,
            timeout=25,
        ).stdout
        pkg_dump = self.adb.shell("pm list packages", serial=serial, timeout=30).stdout

        installed_pkgs = {
            line.replace("package:", "").strip()
            for line in pkg_dump.splitlines()
            if line.strip().startswith("package:")
        }
        sensitive_visible = sorted(
            pkg for pkg in self.profile.get("sensitive_packages", []) if pkg in installed_pkgs
        )

        # If running in App-UID context and HMA-OSS Zygisk module is active, mark package check note cleanly
        hma_active = False
        if probe_context.startswith("app_uid_"):
            hma_check = self.adb.shell(
                "[ -d /data/adb/modules/hma_oss_zygisk ] && [ ! -f /data/adb/modules/hma_oss_zygisk/disable ] && echo ON || echo OFF",
                serial=serial,
                timeout=15,
            ).stdout.strip()
            hma_active = hma_check == "ON"

        ifaces, macs = _parse_macs_and_ifaces(sections.get("IP_ADDR", ""))
        listening_ports = _parse_listening_ports(sections.get("PROC_NET_TCP", ""))
        sensor_analysis = _analyze_sensor_variance(sensor_dump)

        snapshot: dict[str, Any] = {
            "label": label,
            "serial": serial,
            "collected_at": ts,
            "probe_context": "app_uid_hma" if (probe_context.startswith("app_uid_") and hma_active) else probe_context,
            "probe_identity": sections.get("ID", ""),
            "hma_oss_active": hma_active,
            "profile_reference": self.profile.get("profile_name"),
            "props": filtered_props,
            "probe_sections": sections,
            "present_artifact_paths": present_paths,
            "stat_only_artifact_paths": stat_only_paths,
            "graphics": {
                "gles_line": _extract_gles_line(sf_dump),
                "ro_hardware_egl": all_props.get("ro.hardware.egl", ""),
                "ro_hardware_vulkan": all_props.get("ro.hardware.vulkan", ""),
            },
            "sensors": sensor_analysis,
            "battery": _parse_battery(battery_dump),
            "telephony_excerpt": telephony_dump.strip(),
            "media_excerpt": media_dump.strip(),
            "network": {
                "interfaces": ifaces,
                "macs": macs,
                "suspicious_listening_ports": listening_ports,
                "hostname": all_props.get("net.hostname", ""),
                "timezone": all_props.get("persist.sys.timezone", ""),
                "locale": all_props.get("persist.sys.locale", ""),
            },
            "sensitive_packages_visible": sensitive_visible,
        }
        snapshot["audit"] = analyze_snapshot(snapshot, self.profile, self.qa_config)

        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            save_json(output_dir / "snapshot.json", snapshot)
            raw_dir = output_dir / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "probe.txt").write_text(probe_out, encoding="utf-8")
            (raw_dir / "surfaceflinger.txt").write_text(sf_dump, encoding="utf-8")
            (raw_dir / "sensorservice.txt").write_text(sensor_dump, encoding="utf-8")
            (raw_dir / "battery.txt").write_text(battery_dump, encoding="utf-8")
            (raw_dir / "telephony.txt").write_text(telephony_dump, encoding="utf-8")
            (raw_dir / "media.txt").write_text(media_dump, encoding="utf-8")
            (raw_dir / "packages.txt").write_text(pkg_dump, encoding="utf-8")

        return snapshot
