# PROJECT CONTEXT: AutoDFIR-SOAR

## 1. Tổng quan & Mục tiêu Học thuật
- **Tên dự án:** AutoDFIR-SOAR (Automated Digital Forensics & Incident Response with SOAR) — Xây dựng Nền tảng Giám sát An toàn Mạng kết hợp Tự động hóa Phản ứng Sự cố và Điều tra Pháp chứng số.
- **Trạng thái duyệt:** Đã được Giảng viên hướng dẫn (SoICT - ĐHBKHN) và Mentor doanh nghiệp duyệt định hướng và lộ trình 2 giai đoạn.
- **Bài toán cốt lõi:** Giảm độ trễ giữa Phát hiện (Detection) và Phản ứng (Response) trong SOC, đồng thời ngăn chặn việc mất chứng cứ khả biến trên RAM (Volatile Evidence Loss) đối với các cuộc tấn công đa giai đoạn / Fileless Malware thông qua cơ chế cô lập có chọn lọc và thu thập pháp chứng tự động.

## 2. Lộ trình 2 Giai đoạn (Liên thông theo chiều dọc)

### Giai đoạn 1 — Đồ án cá nhân / Project 3 (3 tháng) | Mục tiêu: End-to-End AutoDFIR-SOAR MVP
- **Detection & Correlation:** Dựng hạ tầng mạng phân vùng VLAN qua pfSense + SPAN port đẩy lưu lượng vào Suricata NIDS; cài Sysmon + Wazuh Agent trên endpoint Windows đẩy log về Wazuh SIEM. Tự viết Custom Rules (Suricata) và Correlation Rules (Wazuh) tương quan chéo giữa Network log và Host log để giảm False Positive.
- **SOAR & Live Triage Forensics (Active Response / Shuffle):** Khi nổ alert mức cao (level >= 12), hệ thống tự động thực thi 3 khâu khép kín:
  1. **Selective Containment:** Chạy `netsh advfirewall` khóa toàn bộ Inbound/Outbound của endpoint, chỉ giữ mở kênh kết nối duy nhất về SOC/DFIR Server để bảo toàn trạng thái RAM.
  2. **Automated Artifact Acquisition (Process & Host Level):** Đọc `PID` từ Alert JSON qua `STDIN`, chạy `procdump64.exe -ma <PID>` dump vùng nhớ tiến trình nghi vấn; thu thập cây tiến trình, socket mạng đang mở, Prefetch (`.pf`), Registry Run keys.
  3. **Chain of Custody & Auto-Triage:** Nén thành `Case_<Host>_<Timestamp>.zip`, tính mã băm `SHA-256`, gửi HTTP POST về DFIR Receiver Server. Server kiểm định lại `SHA-256`, giải nén, quét YARA trên file `.dmp` và gửi báo cáo sự cố về Telegram.

### Giai đoạn 2 — Đồ án Tốt nghiệp (3 tháng) | Mục tiêu: Full Memory Forensics & Academic Depth
- **Full RAM Acquisition:** Nâng cấp từ dump tiến trình đơn lẻ (`procdump`) lên thu thập toàn bộ bộ nhớ RAM qua mạng (WinPmem / Velociraptor) có nén luồng và kiểm toàn vẹn `SHA-256`.
- **Automated Volatility 3 Engine (Tự code Python):** Tự động chạy đối chiếu `pslist`/`psscan`, khoanh vùng `PID` từ cảnh báo mạng (`netscan`), trích xuất vùng nhớ `RWX` từ `malfind`, quét YARA và bóc tách IOC/C2 config ngầm trong RAM (Process Hollowing / Reflective DLL Injection).
- **Risk Scoring & Correlation nâng cao:** Xây dựng mô hình chấm điểm rủi ro theo chuỗi hành vi (trọng số mức độ, độ tin cậy nguồn log, cửa sổ thời gian) nhằm kiểm soát False Positive.
- **Đánh giá thực nghiệm định lượng (Benchmarking):** Đo lường EPS, MTTR, CPU/RAM/Network overhead khi dump RAM; kiểm thử khách quan bằng **Atomic Red Team**, mẫu mã độc thực tế (MalwareBazaar) kết hợp lưu lượng nền hợp lệ (benign traffic).

## 3. Môi trường Máy thật & Cấu trúc Thư mục
- **Hypervisor:** Oracle VirtualBox trên Windows (đã gỡ Docker Desktop / tắt WSL2 để tránh xung đột ảo hóa).
- **Nguyên tắc tài nguyên:** Ưu tiên hiệu năng và độ ổn định, cấp ổ đĩa ảo động (*Dynamically Allocated*) thoải mái, không ép quá gắt cấu hình JVM Heap hay thu nhỏ `pagefile.sys` Windows (chỉ tắt Hibernate bằng `powercfg -h off`).
- **Quy hoạch thư mục trên ổ D:**
  ```text
  D:\
  ├── AutoDFIR_ISO\          # File ISO (pfSense 2.7.2, Ubuntu Server 24.04 LTS, Win10 Pro/LTSC)
  ├── VirtualBox_VMs\        # Máy ảo và Snapshot
  └── AutoDFIR-SOAR\         # Git Repository chính (workspace của Antigravity)
      ├── suricata-rules\    # Custom Suricata .rules (C2, JA3, SMB scan)
      ├── wazuh-configs\
      │   ├── rules\         # local_rules.xml (Correlation & Trigger rules)
      │   └── decoders\      # local_decoder.xml
      ├── endpoint-dfir\
      │   └── scripts\       # dfir-triage.cmd, dfir-triage.ps1, sysmonconfig-export.xml
      ├── dfir-server\
      │   ├── yara-rules\    # rules.yar
      │   └── dfir_receiver.py # FastAPI upload + SHA-256 verify + yara-python + Telegram
      └── docs\
          └── diagrams\      # Sơ đồ kiến trúc, nhật ký test, benchmark
  ```

## 4. Kiến trúc Lab & Quy hoạch IP

### Chế độ Khởi tạo Hiện tại (Bootstrap Mode)
- **VM `Ubuntu-Wazuh-SOC`** (Ubuntu Server 24.04 LTS bản chuẩn, 4 vCPU, 6 GB RAM, 60 GB dynamic disk, LVM full disk):
  - Adapter 1 (`enp0s3`): **NAT** (DHCP ra Internet).
  - Adapter 2 (`enp0s8`): **Host-Only Adapter**, IP tĩnh `192.168.56.10/24`.
  - SSH User: `socadmin`.
  - Stack: **Wazuh 4.14 All-in-One** (Manager, Indexer, Dashboard - giữ JVM Heap mặc định; khóa repo `wazuh.list` sau khi cài).

### Chế độ Hoàn chỉnh Giai đoạn 1 (Final Lab Topology — Sau khi ghép pfSense)
| VM | Cấu hình | Network Adapters (Promiscuous: Allow All) | IP / Vai trò |
| :--- | :--- | :--- | :--- |
| **pfSense CE 2.7.2** | 1 vCPU, 1.5 GB RAM | `em0` WAN (NAT/Bridged)<br>`em1` LAN (`LAN_VLAN10`)<br>`em2` OPT1 (`SOC_VLAN99`)<br>`em3` OPT2 (`SPAN_LINK`) | DHCP<br>`192.168.10.1/24`<br>`192.168.99.1/24`<br>No IP (Bridge SPAN từ LAN) |
| **Ubuntu-Wazuh-SOC** | 4 vCPU, 8 GB RAM, 60 GB | Adapter 1: `SOC_VLAN99`<br>Adapter 2: `SPAN_LINK` | `192.168.99.10/24`<br>No IP (`promisc on`, `gro/lro off`, Suricata `af-packet`) |
| **WIN10-VICTIM** | 2 vCPU, 4 GB RAM, 40-50 GB | Adapter 1: `LAN_VLAN10` | `192.168.10.10/24` (Sysmon + Wazuh Agent + ProcDump + Atomic Red Team) |

## 5. Luồng Kỹ thuật & Quy ước Mã nguồn (GĐ1)
- **Wazuh Trigger Rule mẫu:** Rule ID `100100` (level `12`, parent `61603` - Sysmon Event ID 1), ánh xạ MITRE `T1059.001`.
- **Wazuh Active Response:** Khai báo `<command>` tên `autodfir-triage` gọi `dfir-triage.cmd` (wrapper truyền `STDIN` Alert JSON sang `dfir-triage.ps1`), `<location>local</location>`.
- **Thư mục công cụ trên Windows:** `C:\DFIR_Tools\` (`Sysmon64.exe`, `procdump64.exe`), `C:\DFIR_Staging\` (đã thêm Defender Exclusion cùng `active-response\bin`).
- **DFIR Evidence Server (Ubuntu):** FastAPI chạy cổng `8000` (`POST /upload`), lưu chứng cứ tại `/var/dfir_evidence/`, biên dịch YARA từ `/opt/dfir-server/rules.yar`, gửi cảnh báo Markdown qua Telegram Bot API.
- **Nguyên tắc thiết kế Rule:** Bắt theo **bản chất hành vi (Behavioral-based)** theo MITRE ATT&CK, tuyệt đối không hardcode IP tấn công hay tên file tĩnh để đảm bảo tính khách quan học thuật.

## 6. Tiến độ Hiện tại & Các Mốc Tiếp theo (Checklist)
- [x] Chốt đề tài, phạm vi 2 giai đoạn với Mentor doanh nghiệp & Giảng viên hướng dẫn.
- [x] Dọn môi trường máy thật (tắt/gỡ xung đột WSL2/Docker), quy hoạch thư mục trên ổ D.
- [x] ** (Mốc 1):** Hoàn tất cài đặt `Ubuntu-Wazuh-SOC` (Ubuntu 24.04 LTS + Wazuh 4.14 All-in-One trên `192.168.56.10`) và tạo Snapshot `Wazuh_4.14_Ready`.
- [x] **Mốc 2:** Dựng `WIN10-VICTIM` + Sysmon + Wazuh Agent 4.x → xác nhận log Sysmon về Wazuh Dashboard.
- [ ] **Mốc 3:** Code và kiểm thử luồng Active Response (`dfir-triage.cmd` + `dfir-triage.ps1`) + `dfir_receiver.py` (SHA-256 + YARA + Telegram) bằng Smoke Test.
- [ ] **Mốc 4:** Dựng pfSense CE 2.7.2 + SPAN Port → chuyển đổi IP các VM sang dải `192.168.10.x` / `192.168.99.x` → cài Suricata tích hợp `eve.json` vào Wazuh.
- [ ] **Mốc 5:** Viết bộ Custom Suricata Rules & Cross-Correlation Rules (Suricata + Sysmon) → kiểm thử bằng Atomic Red Team và lưu lượng nền hợp lệ.

## 7. Hướng dẫn cho AI Agent (Antigravity)
- Giao tiếp bằng tiếng Việt, trực diện, chính xác kỹ thuật, không dùng văn phong sáo rỗng.
- Mọi script, rule XML/Suricata/YARA và tài liệu cấu hình được tạo ra phải lưu đúng vào cấu trúc thư mục của `D:\AutoDFIR-SOAR\`.
- Khi chỉnh sửa script/rule, luôn kèm lệnh kiểm tra cú pháp (ví dụ `wazuh-analysisd -t`, `suricata -T`) và tiêu chí xác minh thực tế.
- Nếu người dùng đang ở chế độ Bootstrap (`192.168.56.10`), tạm dùng IP này trong cấu hình test và ghi chú rõ biến cần đổi sang `192.168.99.10` khi chuyển sang mạng pfSense.