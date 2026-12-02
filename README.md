# MuMu Anti-Emulator QA Harness (`c:\emulator_check`)

Bộ công cụ tự động hóa từ A đến Z để dựng, kiểm định và thu thập bằng chứng QA cho hệ thống **anti-emulator** của app clone trên **MuMu Player (Android 15 / v6.8+) + KernelSU Next + SUSFS + Zygisk Next + LSPosed-Irena + HMA-OSS + Tricky Store + PlayIntegrityFork**.

## Cấu trúc thư mục

- `run.cmd` / `run.ps1` / `cli.py` — Giao diện dòng lệnh hợp nhất (tự tìm Python 3.11+, khuyến nghị dùng `.\run.cmd` để không bị chặn bởi Windows PowerShell ExecutionPolicy).
- `configs/`
  - `stack_manifest.json` — Danh mục module, nguồn GitHub Releases, thứ tự layer và cảnh báo xung đột.
  - `device_profile_aurora.json` — Profile tham chiếu phần cứng Xiaomi 14 Ultra (`aurora` / `pineapple`).
  - `qa_config.json` — Cấu hình app clone, regex logcat detector, proxy/locale consistency và ma trận test `T1`–`T4` + ablation `T2a`/`T2b`.
- `emulator_qa/` — Thư viện lõi (không cần cài package pip ngoài):
  - `adb_client.py` — Quản lý ADB, tự nhận diện `/system/xbin/dusk` vs `ksud` vs `adb root`.
  - `mumu_manager.py` — Điều khiển `MuMuManager.exe` tạo/clone/khởi động cặp instance Dirty & Clean.
  - `downloader.py` — Tải `platform-tools` (`adb.exe`), module GitHub Releases + `frida-server` x86_64 kèm `checksums.json`.
  - `provisioner.py` — Cài đặt & xác minh từng tầng `L1_susfs` → `L6_consistency`.
  - `snapshot.py` — Thu thập **Consistency Snapshot 10 nhóm tín hiệu** & chấm điểm Stealth Score.
  - `qa_runner.py` — Chạy ma trận `T1`–`T4`, thu snapshot + logcat + screenshot + kết quả detector.
  - `reporter.py` — Sinh báo cáo diff **Markdown** & **HTML** (`reports/<run_id>/`).
  - `doctor.py` — Chẩn đoán tự động các lỗi Giai đoạn 6.
- `docs/FLOW_ARCHITECTURE.md` — Hướng dẫn chi tiết A–Z và checklist thao tác GUI.

## Lệnh nhanh

```powershell
# 1. Kiểm tra trạng thái ADB, MuMuManager và thiết bị
.\run.cmd status

# 2. Tải ADB + toàn bộ module GitHub Releases + Frida server x86_64
.\run.cmd download

# 3. Tạo cặp instance MuMu: index 0 (Dirty Baseline) & index 1 (Stealth Clean)
.\run.cmd vms init-pair

# 4. Cài đặt theo từng tầng trên Stealth Clean (127.0.0.1:16416)
.\run.cmd provision --serial 127.0.0.1:16416 --layer L1_susfs
.\run.cmd provision --serial 127.0.0.1:16416 --layer L2_zygisk
.\run.cmd provision --serial 127.0.0.1:16416 --layer L3_hma_lsposed
.\run.cmd provision --serial 127.0.0.1:16416 --layer L4_deep_stealth
.\run.cmd provision --serial 127.0.0.1:16416 --layer L5_play_integrity
.\run.cmd provision --serial 127.0.0.1:16416 --layer L6_consistency

# 5. Chụp Consistency Snapshot & chấm điểm ẩn mình
.\run.cmd snapshot --serial 127.0.0.1:16416

# 6. Chạy ma trận QA (T1 Dirty vs T2 Clean vs T4 Frida) và xuất báo cáo HTML/MD
.\run.cmd qa --scenarios T1,T2,T4

# 7. Chẩn đoán sự cố Giai đoạn 6
.\run.cmd doctor --serial 127.0.0.1:16416
```
