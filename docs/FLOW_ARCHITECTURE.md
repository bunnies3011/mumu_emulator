# Kiến trúc & Quy trình A–Z: MuMu Android 15 Anti-Emulator QA Harness

Tài liệu này chuẩn hóa toàn bộ quy trình 6 giai đoạn cho stack **MuMu Player (Android 15 / v6.8+) + KernelSU Next + SUSFS + Zygisk Next + LSPosed-Irena + HMA-OSS + Deep Stealth + Tricky Store + PlayIntegrityFork**, đồng thời xử lý các điểm xung đột kỹ thuật và bổ sung ma trận kiểm thử bóc lớp (**Ablation Testing**).

---

## 1. Các điểm đã hiệu chỉnh so với flow ban đầu

| Hạng mục | Vấn đề ở flow gốc | Cách xử lý trong Harness này |
| :--- | :--- | :--- |
| **SUSFS + Shamiko** | Dễ dư thừa hoặc xung đột `umount`/denylist; file `no_mount_znctl` thực chất là cờ của **ZygiskNext**. | Mặc định **tắt Shamiko** khi chạy KernelSU Next + SUSFS. Giữ Shamiko dạng `--include-optional` chỉ để test so sánh ablation; cài qua `/system/xbin/dusk` tự động nếu bật. |
| **Nhiều LKM chồng chéo** | Chạy cùng lúc `susfs_lkm_x64` + `pathmask.ko` + `mumu_kmod_load` dễ xung đột hook `vfs`/`uts_ns`. | Tận dụng sẵn SUSFS (`add_sus_path`, `set_uname`) làm lõi chính; các module custom từ `modules/custom/` được nạp có kiểm soát và có bước `doctor` kiểm tra xung đột. |
| **Spoof `uname -m` → `aarch64`** | Đổi `init_uts_ns.name.machine` toàn cục có thể ảnh hưởng tiến trình hệ thống x86_64 / Houdini. | Tách thành cờ `susfs_config.spoof_uname_enabled` trong `configs/qa_config.json` (mặc định `false` cho mốc **T2b**, bật `true` cho mốc **T2c/T2** để đo rõ chênh lệch). |
| **Play Integrity** | `MEETS_VIRTUAL_INTEGRITY` chủ yếu dành cho Google Play Games on PC; trên MuMu nếu thiếu `keybox.xml` hợp lệ thường chỉ đạt `BASIC` hoặc fail. | Rà soát tự động `TrickyStore` bản gốc (`5ec1cff`) và chặn `TrickyStoreOSS`; tự sinh `/data/adb/tricky_store/target.txt` và đẩy `keybox.xml` nếu đặt trong `modules/custom/keybox.xml`. |
| **Vector Anti-Emulator ẩn** | Thiếu kiểm tra GPU (`GL_RENDERER`), `libhoudini` trong `/proc/self/maps`, pin/thermal tĩnh, `eth0` + cổng ADB trong `/proc/net/tcp`, cảm biến hằng số. | `emulator_qa/snapshot.py` thu thập đủ **10 nhóm tín hiệu**, đối chiếu profile `Xiaomi 14 Ultra (aurora / pineapple)` và chấm điểm **Stealth Score (0–100)**. |

---

## 2. Quy trình thực hiện từ A đến Z

### Giai đoạn 0: Chuẩn bị Host & Tài nguyên
1. Cài đặt **MuMu Player (Android 15 / v6.8+)** từ trang chính thức `https://www.mumuplayer.com`.
2. Tải công cụ ADB và toàn bộ module GitHub Releases (có lưu mã băm `modules/checksums.json`):
   ```powershell
   .\run.cmd download
   ```
3. Kiểm tra nhận diện ADB & `MuMuManager.exe`:
   ```powershell
   .\run.cmd status
   ```
4. Tạo cặp instance chuẩn (**Dirty Baseline** index `0` và **Stealth Clean** index `1`):
   ```powershell
   .\run.cmd vms init-pair
   ```
   > **Nguyên tắc vàng:** **KHÔNG BAO GIỜ** bật root hay cài module lên instance `0` (`QA_Dirty_Baseline`). Luôn giữ sạch nguyên bản để xác nhận True Positive (**T1**).

---

### Giai đoạn 1: Kích hoạt Root & Lớp nền Kernel (chỉ trên `QA_Stealth_Clean` — index `1`)
1. Khởi động instance sạch:
   ```powershell
   .\run.cmd vms launch --index 1
   ```
2. **Thao tác GUI bắt buộc trong MuMu (chỉ 1 lần):**
   - Mở **Settings** của instance `QA_Stealth_Clean` → bật **Root permission** (Developer Options) → khởi động lại emulator.
   - Mở **KernelSU Manager** xác nhận đã nhận quyền root.
3. Cài **L1 (SUSFS LKM x86_64)** và tự động xác minh (`dusk susfs version` / `support`):
   ```powershell
   .\run.cmd provision --serial 127.0.0.1:16416 --layer L1_susfs
   ```
4. *(Khuyến nghị Ablation)* Tắt instance `1` và **clone backup** một bản snapshot sau L1 để có mốc **T2a**:
   ```powershell
   .\run.cmd vms shutdown --index 1
   .\run.cmd vms clone --index 1
   .\run.cmd vms launch --index 1
   ```

---

### Giai đoạn 2: Zygisk Next + LSPosed-Irena + HMA-OSS + Deep Stealth
1. Cài **L2 (Zygisk Next)** → tự reboot và xác minh:
   ```powershell
   .\run.cmd provision --serial 127.0.0.1:16416 --layer L2_zygisk
   ```
2. Cài **L3 (LSPosed-Irena + HMA-OSS)**:
   ```powershell
   .\run.cmd provision --serial 127.0.0.1:16416 --layer L3_hma_lsposed
   ```
   - **Thao tác GUI bắt buộc:** Mở **LSPosed Manager** → tab **Modules** → bật **HMA-OSS** trong scope **System Framework** → reboot. Sau đó mở **HMA-OSS**, tạo template ẩn các gói root/module/MuMu và áp dụng cho package app clone của bạn.
3. *(Tùy chọn)* Đặt các module custom (`pathmask*.zip`, `fix_aurora_hardware*.zip`, `random_hostname*.zip`, `mumu_stealth_deep*.zip`, `mumu_kmod_load*.zip`) vào `modules/custom/`.
4. Cài **L4 (NoEmulator + ADB Hide SUSFS + ZN-Audit-Patch + Custom Drop-ins + SUSFS Rules)**:
   ```powershell
   .\run.cmd provision --serial 127.0.0.1:16416 --layer L4_deep_stealth
   ```
   - Để bật mốc test **T2c** có spoof syscall `uname()` thành `aarch64`, chỉnh `"spoof_uname_enabled": true` trong `configs/qa_config.json` rồi chạy lại `L4_deep_stealth`.

---

### Giai đoạn 3: Play Integrity (Tricky Store gốc + PlayIntegrityFork)
1. *(Tùy chọn nếu cần DEVICE/STRONG)* Đặt file `keybox.xml` hợp lệ vào `modules/custom/keybox.xml`.
2. Cài **L5 (Tricky Store 5ec1cff + PlayIntegrityFork)** và tự tạo `/data/adb/tricky_store/target.txt`:
   ```powershell
   .\run.cmd provision --serial 127.0.0.1:16416 --layer L5_play_integrity
   ```
3. Mở **Play Integrity API Checker** trên emulator để ghi nhận verdict thực tế.

---

### Giai đoạn 4: Cấu hình Tính nhất quán Mạng / Địa lý
1. Cập nhật `consistency_target` trong `configs/qa_config.json` khớp quốc gia proxy (ví dụ Singapore: `Asia/Singapore`, `en-SG`, `proxy_host`, `proxy_port`).
2. Áp dụng và xác minh:
   ```powershell
   .\run.cmd provision --serial 127.0.0.1:16416 --layer L6_consistency
   ```

---

### Giai đoạn 5: Chạy Ma trận QA & Xuất Báo cáo Bằng chứng
1. Đặt APK app clone vào `apks/target_clone.apk` và điền `target_app.package_name`, `main_activity`, `detector_log_regex` trong `configs/qa_config.json`.
2. Khởi động cả 2 instance (`0` Dirty và `1` Clean):
   ```powershell
   .\run.cmd vms launch --index 0
   .\run.cmd vms launch --index 1
   ```
3. Chạy ma trận đầy đủ **T1, T2, T4** (thêm `T3` khi cắm điện thoại thật qua USB):
   ```powershell
   .\run.cmd qa --scenarios T1,T2,T4
   ```
   Kết quả tự động lưu tại:
   - `evidence/<run_id>/<scenario>/` (`snapshot.json`, `raw/*.txt`, `logcat.txt`, `detector_matches.txt`, `screenshot.png`, `result.json`)
   - `reports/<run_id>/report.md` và `reports/<run_id>/report.html` (bảng diff tự động **T1 → T2**).

---

### Giai đoạn 6: Chẩn đoán Sự cố Tự động (Doctor)
Bất cứ khi nào app crash (`EM_AARCH64`), HMA lỗi service, hoặc kết quả test bất thường, chạy:
```powershell
.\run.cmd doctor --serial 127.0.0.1:16416
```
Công cụ sẽ kiểm tra tự động:
1. Binary `dusk` / `ksud` & trạng thái root.
2. SUSFS LKM `version` / `support`.
3. Module cấm/xung đột (`ZygiskAssistant`, `TrickyStoreOSS`).
4. Chồng chéo `SUSFS + Shamiko`.
5. Sức khỏe lớp dịch ARM64 (`libhoudini.so`).
6. Trạng thái `LSPosed-Irena` + `HMA-OSS`.
7. Trạng thái `Tricky Store` + `keybox.xml`.
8. Chấm điểm rò rỉ 10 nhóm tín hiệu (Stealth Score).
