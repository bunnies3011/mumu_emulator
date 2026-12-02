Thư mục đặt các module custom / private (nếu có):
- pathmask*.zip (bản build cho x86_64)
- fix_aurora_hardware*.zip
- random_hostname*.zip
- mumu_stealth_deep*.zip
- mumu_kmod_load*.zip
- keybox.xml (keybox hợp lệ cho Tricky Store nếu cần test DEVICE/STRONG Play Integrity)

Khi chạy `.\run.ps1 provision --layer L4_deep_stealth` hoặc `L5_play_integrity`,
tool sẽ tự động phát hiện và nạp các file đặt trong thư mục này.
