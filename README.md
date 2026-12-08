# AutoDFIR-SOAR

Nền tảng Giám sát An toàn Mạng kết hợp Tự động hóa Phản ứng Sự cố (SOAR) và Điều tra Pháp chứng số Trực tiếp (Live DFIR) cho môi trường Windows Endpoint và Linux SOC.

## 1. Kiến trúc Tổng thể & Cơ chế Hoạt động

Hệ thống giảm độ trễ từ lúc phát hiện (Detection) đến lúc cô lập và thu thập chứng cứ khả biến trên RAM (Volatile Evidence Acquisition) theo chuỗi khép kín:

1. **Detection:** Windows Endpoint cài Sysmon64 + Wazuh Agent gửi sự kiện `Microsoft-Windows-Sysmon/Operational` về Wazuh 4.14 Manager. Tại Mốc 4, lưu lượng mạng từ phân vùng Endpoint đi qua pfSense SPAN Port vào Suricata NIDS (`eve.json`) để bổ sung tầng giám sát mạng.
2. **Selective Containment:** Khi cảnh báo mức cao (`level >= 12`, ví dụ Rule `100100` — MITRE `T1059.001`) kích hoạt, Wazuh Active Response chạy cục bộ trên endpoint để chặn toàn bộ lưu lượng Inbound/Outbound bằng `netsh advfirewall`, chỉ giữ mở kênh TCP tới SOC/DFIR Server (cổng `1514`, `1515`, `8000`).
3. **Automated Artifact Acquisition:** Trích xuất `PID` từ Alert JSON qua `STDIN`, chạy `procdump64.exe -ma <PID>` thu thập memory dump tiến trình nghi vấn, kết hợp cây tiến trình (`Win32_Process`), kết nối TCP (`Get-NetTCPConnection`), khóa khởi động Registry (`HKLM`/`HKCU`/`HKEY_USERS`), và 20 file Prefetch (`.pf`) mới nhất.
4. **Chain of Custody & Auto-Triage:** Đóng gói `.zip`, tính mã băm `SHA-256` tại endpoint và upload về DFIR Receiver Server (FastAPI, cổng `8000`). Server kiểm định lại `SHA-256` (`VERIFIED`/`MISMATCH`), giải nén an toàn chống Zip Slip, quét YARA trên `.dmp` / artifact và gửi báo cáo sự cố qua Telegram Bot API.

## 2. Quy hoạch Mạng Lab

- **Chế độ Bootstrap (Mốc 1–3 — Đã nghiệm thu):**
  - `Ubuntu-Wazuh-SOC`: `192.168.56.10/24` (Host-Only) + NAT Internet.
  - `WIN10-VICTIM`: `192.168.56.20/24` (Host-Only).
- **Chế độ Phân vùng VLAN qua pfSense (Mốc 4 — Phương án A OOBM):**
  - `pfSense CE 2.7.2`: `em0` WAN (DHCP), `em1` `LAN_VLAN10` (`192.168.10.1/24`), `em2` `SOC_VLAN99` (`192.168.99.1/24`), `em3` `SPAN_LINK` (No IP, Bridge SPAN từ `em1`).
  - `WIN10-VICTIM`: `192.168.10.10/24` (`LAN_VLAN10`).
  - `Ubuntu-Wazuh-SOC`: `192.168.99.10/24` (`SOC_VLAN99`, default gateway `192.168.99.1`) + `SPAN_LINK` (No IP, `promisc on`, Suricata `af-packet`) + `192.168.56.10/24` (`Host-Only`, không gateway — Out-of-Band Management cho SSH/SCP/Dashboard/SSH Tunnel từ Máy Host).

## 3. Cấu trúc Thư mục Dự án

```text
AutoDFIR-SOAR/
├── README.md
├── PROJECT_CONTEXT.md
├── wazuh-configs/
│   ├── ossec-active-response.xml      # Snippet <command> và <active-response> cho Manager
│   ├── ossec-suricata-localfile.xml   # Snippet <localfile> đọc /var/log/suricata/eve.json
│   ├── rules/
│   │   └── local_rules.xml            # Custom rule 100100 (T1059.001)
│   └── decoders/
├── endpoint-dfir/
│   └── scripts/
│       ├── dfir-triage.cmd            # Wrapper truyền STDIN JSON sang PowerShell 64-bit
│       ├── dfir-triage.ps1            # Containment + Live Triage + SHA-256 + HTTP Upload
│       └── dfir-unisolate.ps1         # Khôi phục firewall Windows về mặc định
├── dfir-server/
│   ├── dfir_receiver.py               # FastAPI Receiver + SHA-256 verify + YARA + Telegram
│   ├── dfir-receiver.service          # Systemd unit cho DFIR Receiver
│   ├── span-nic-setup.service         # Systemd unit bật promisc + tắt offload cho SPAN NIC
│   ├── requirements.txt
│   ├── .env.example
│   └── yara-rules/
│       └── rules.yar                  # YARA rules quét RAM dump
├── suricata-rules/
│   └── local.rules                    # Custom Suricata behavioral rules (SID 9000001+)
├── m4_evidence/                       # Bằng chứng nghiệm thu Mốc 4 (đã ẩn IP WAN public)
└── docs/
    ├── sample_sysmon_alert.json       # Mẫu log Sysmon Event ID 1 trên Wazuh 4.14
    ├── smoke_test_m3.md               # Hướng dẫn deploy & Smoke Test Mốc 3 (Bootstrap)
    ├── milestone4_pfsense_suricata.md # Hướng dẫn triển khai Mốc 4 (pfSense + SPAN + Suricata)
    ├── milestone4_acceptance_report.md # Báo cáo nghiệm thu Mốc 4
    └── diagrams/
```

## 4. Tiến độ & Kết quả Nghiệm thu

- [x] **Mốc 1:** Dựng `Ubuntu-Wazuh-SOC` (Ubuntu 24.04 LTS + Wazuh 4.14 All-in-One), cố định Snapshot `Wazuh_4.14_Ready`.
- [x] **Mốc 2:** Dựng `WIN10-VICTIM` + Sysmon64 + Wazuh Agent 4.14, xác nhận log `Microsoft-Windows-Sysmon/Operational` về Wazuh Dashboard.
- [x] **Mốc 3:** Nghiệm thu End-to-End trên hạ tầng VirtualBox VT-x/AMD-V gốc (đã tắt Hyper-V / Virtual Machine Platform / VBS trên Windows Host):
  - `dfir-receiver.service` (`systemd`) chạy ổn định trên cổng `8000`, Telegram Bot Alert trả về `"ok": true`.
  - Smoke Test `AUTODFIR_SMOKE_TEST_MARKER_2026` (PID `9432`) đạt 5/5 tiêu chí: Rule `100100` nổ, cô lập mạng chọn lọc (`ping 8.8.8.8` rớt `General failure`, cổng `8000` `TcpTestSucceeded: True`), thu thập `proc_9432.dmp` trong gói `.zip` (~81.5 MB), kiểm tra `SHA-256 VERIFIED`, YARA khớp cả `AutoDFIR_PowerShell_Obfuscation_Memory` và `AutoDFIR_Smoke_Test_Marker`.
  - Kiểm chứng khôi phục mạng với `dfir-unisolate.ps1` và cố định Snapshot `Win10_M3_AR_Ready`.
- [x] **Mốc 4:** Nghiệm thu phân vùng VLAN qua `pfSense CE 2.7.2`, SPAN Port (`enp0s8`) và `Suricata 8.0.8 RELEASE` tích hợp `eve.json` -> Wazuh:
  - Phân tách pfSense đúng thiết kế (`1514`/`8000` thông; `22`/`443` bị chặn từ `WIN10-VICTIM`); `Ubuntu-Wazuh-SOC` bổ sung Swap `2.0 GiB` + `detect.profile: low`, `ufw` giữ `inactive`.
  - Suricata `--af-packet` nạp `53.703` rules (`0 failed`, `0 skipped`), kiểm thử khớp `12/12` cảnh báo giữa `eve.json` và Wazuh `alerts.json` (Rule `86601`, gồm `2008983`, `2024364`, `9000001`, `9000002`, `9000003`); chi tiết tại [docs/milestone4_acceptance_report.md](docs/milestone4_acceptance_report.md).
  - Bộ Snapshot Mốc 4: `pfSense_M4_VLAN_SPAN_Ready`, `Wazuh_M4_Suricata_Ready`, `Win10_M4_VLAN10_Ready`.
- [ ] **Mốc 5:** Viết bộ Custom Suricata Rules & Cross-Correlation Rules (Suricata + Sysmon), kiểm thử bằng Atomic Red Team và lưu lượng nền hợp lệ.

## 5. Tài liệu Hướng dẫn Triển khai

- Ngữ cảnh & quy ước kỹ thuật: [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md)
- Triển khai & Smoke Test Mốc 3 (Bootstrap): [docs/smoke_test_m3.md](docs/smoke_test_m3.md)
- Triển khai Mốc 4 (pfSense + SPAN + Suricata): [docs/milestone4_pfsense_suricata.md](docs/milestone4_pfsense_suricata.md)
- Báo cáo nghiệm thu Mốc 4: [docs/milestone4_acceptance_report.md](docs/milestone4_acceptance_report.md)
