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
- **Hypervisor:** Oracle VirtualBox trên Windows chạy ảo hóa phần cứng gốc VT-x/AMD-V (đã gỡ Docker Desktop, tắt hoàn toàn Hyper-V / Virtual Machine Platform / VBS để khắc phục lỗi treo máy ảo).
- **Nguyên tắc tài nguyên:** Ưu tiên hiệu năng và độ ổn định, cấp ổ đĩa ảo động (*Dynamically Allocated*) thoải mái, không ép quá gắt cấu hình JVM Heap hay thu nhỏ `pagefile.sys` Windows (chỉ tắt Hibernate bằng `powercfg -h off`).
- **Quy hoạch thư mục trên ổ D:**
  ```text
  D:\
  ├── AutoDFIR_ISO\          # File ISO (pfSense 2.7.2, Ubuntu Server 24.04 LTS, Win10 Pro/LTSC)
  ├── VirtualBox_VMs\        # Máy ảo và Snapshot
  └── AutoDFIR-SOAR\         # Git Repository chính (workspace của Antigravity)
      ├── README.md
      ├── PROJECT_CONTEXT.md
      ├── suricata-rules\
      │   └── local.rules                 # 8 Custom Suricata behavioral rules (SID 9000001-9000008)
      ├── wazuh-configs\
      │   ├── ossec-active-response.xml   # Snippet <command> + <active-response> (100100,100300)
      │   ├── ossec-suricata-localfile.xml# Snippet <localfile> đọc eve.json
      │   ├── rules\
      │   │   └── local_rules.xml         # 16 rules 3 tầng (100100-100301, <global_frequency />)
      │   └── decoders\                   # Custom decoders (nếu cần)
      ├── endpoint-dfir\
      │   └── scripts\
      │       ├── dfir-triage.cmd         # Wrapper đọc STDIN truyền vào PowerShell 64-bit
      │       ├── dfir-triage.ps1         # Selective Containment + Live Triage + SHA-256 + Upload
      │       └── dfir-unisolate.ps1      # Gỡ cô lập firewall Windows khi test/debug
      ├── dfir-server\
      │   ├── yara-rules\
      │   │   └── rules.yar               # 4 YARA memory & smoke test rules
      │   ├── dfir_receiver.py            # FastAPI upload + SHA-256 verify + yara-python + Telegram
      │   ├── dfir-receiver.service       # Systemd unit cho DFIR Receiver trên Ubuntu
      │   ├── span-nic-setup.service      # Systemd unit bật promisc + tắt offload cho SPAN NIC
      │   ├── requirements.txt
      │   └── .env.example
      ├── m4_evidence\                 # Bằng chứng nghiệm thu Mốc 4 (đã ẩn IP WAN public)
      ├── m5_evidence\                 # Bằng chứng định lượng Mốc 5 (eve/wazuh/custody/resources)
      └── docs\
          ├── sample_sysmon_alert.json    # Mẫu Sysmon Event ID 1 từ Wazuh 4.14
          ├── smoke_test_m3.md            # Hướng dẫn deploy & Smoke Test Mốc 3 (Bootstrap)
          ├── milestone4_pfsense_suricata.md # Hướng dẫn triển khai Mốc 4 (pfSense + SPAN + Suricata)
          ├── milestone4_acceptance_report.md # Báo cáo nghiệm thu Mốc 4
          ├── milestone5_ruleset_overview.md # Tổng quan bộ luật 3 tầng & Suricata Mốc 5
          ├── milestone5_atomic_test_plan.md # Kế hoạch thực nghiệm Atomic Red Team & Benign Baseline
          ├── milestone5_evaluation_report.md # Báo cáo nghiệm thu định lượng Mốc 5
          ├── milestone6_project3_final_kit.md # Bảng chỉ số tổng hợp, đề cương, slide & demo Project 3
          ├── scripts\
          │   └── eval_m5_metrics.py      # Script tính Detection, Lọc nhiễu, FPR & MTTR Mốc 5
          └── diagrams\
              ├── README.md                            # Tổng hợp 4 sơ đồ kiến trúc & Mermaid
              ├── 01_network_vlan_topology.svg         # Kiến trúc hạ tầng 3 VM, VLAN/SPAN & OOBM
              ├── 02_detection_correlation_pipeline.svg# Kiến trúc phát hiện 3 tầng & tương quan đa nguồn
              ├── 03_soar_dfir_architecture.svg        # Chuỗi phản ứng SOAR & Live DFIR
              └── 04_soar_dfir_sequence.svg            # Biểu đồ tuần tự Rule 100300 & Live DFIR
  ```

## 4. Kiến trúc Lab & Quy hoạch IP

### Chế độ Khởi tạo (Bootstrap Mode — Đã hoàn thành Mốc 1–3)
- **VM `Ubuntu-Wazuh-SOC`** (Ubuntu Server 24.04 LTS bản chuẩn, 4 vCPU, 6 GB RAM, 60 GB dynamic disk, LVM full disk):
  - Adapter 1 (`enp0s3`): **NAT** (DHCP ra Internet).
  - Adapter 2 (`enp0s8`): **Host-Only Adapter**, IP tĩnh `192.168.56.10/24`.
  - SSH User: `socadmin`.
  - Stack: **Wazuh 4.14 All-in-One** (Manager, Indexer, Dashboard - giữ JVM Heap mặc định; khóa repo `wazuh.list` sau khi cài) + `dfir-receiver.service` (`systemd`, cổng `8000`).
- **VM `WIN10-VICTIM`**: Windows 10 64-bit, IP `192.168.56.20/24`, Sysmon64 + Wazuh Agent `4.14` + `procdump64.exe` (`C:\DFIR_Tools\`) + `C:\DFIR_Staging\` + Active Response scripts. Snapshot sạch: `Win10_M3_AR_Ready`.

### Chế độ Hoàn chỉnh Giai đoạn 1 (Final Lab Topology — Mốc 4 với pfSense, Phương án A OOBM)
| VM | Cấu hình | Network Adapters (Promiscuous: Allow All cho Internal) | IP / Vai trò |
| :--- | :--- | :--- | :--- |
| **pfSense CE 2.7.2** | 1 vCPU, 1.5 GB RAM | `em0` WAN (NAT/Bridged)<br>`em1` LAN (`LAN_VLAN10`)<br>`em2` OPT1 (`SOC_VLAN99`)<br>`em3` OPT2 (`SPAN_LINK`) | DHCP<br>`192.168.10.1/24`<br>`192.168.99.1/24`<br>No IP (Bridge SPAN từ `em1`) |
| **Ubuntu-Wazuh-SOC** | 4 vCPU, 5 GB RAM (+2.0 GiB Swap; khuyến nghị 6–8 GB nếu Host dư), 60 GB | Adapter 1: `SOC_VLAN99`<br>Adapter 2: `SPAN_LINK`<br>Adapter 3: `Host-Only` (OOBM) | `192.168.99.10/24` (gw `192.168.99.1`)<br>No IP (`promisc on`, offload off, Suricata `af-packet`)<br>`192.168.56.10/24` (không gateway; SSH/SCP/Dashboard/SSH Tunnel từ Máy Host) |
| **WIN10-VICTIM** | 2 vCPU, 4 GB RAM, 40-50 GB | Adapter 1: `LAN_VLAN10` | `192.168.10.10/24` (gw `192.168.10.1`, Sysmon + Wazuh Agent + ProcDump + Atomic Red Team) |

## 5. Luồng Kỹ thuật & Quy ước Mã nguồn (GĐ1)
- **Wazuh Trigger Rules:** Rule trực tiếp `100100` (level `12`, kế thừa `61603, 92027, 92028, 92057, 92062`, MITRE `T1059.001`) và Rule tương quan đa nguồn `100300` (level `12`, `frequency="2"`, `timeframe="60"`, `<global_frequency />`, kết nối Host `100101–100103` trên `agent 001` với NIDS `autodfir_nids` trên `agent 000`).
- **Wazuh Active Response:** Khai báo `<command>` tên `autodfir-triage` gọi `dfir-triage.cmd` (wrapper truyền `STDIN` Alert JSON sang `dfir-triage.ps1`), `<rules_id>100100,100300</rules_id>`, `<location>local</location>`, `<timeout>0</timeout>`.
- **Thư mục công cụ trên Windows:** `C:\DFIR_Tools\` (`Sysmon64.exe`, `procdump64.exe`, `dfir-unisolate.ps1`), `C:\DFIR_Staging\` (đã thêm Defender Exclusion cùng `active-response\bin`).
- **DFIR Evidence Server (Ubuntu):** FastAPI chạy qua `dfir-receiver.service` (`systemd`, cổng `8000`, `POST /upload`), lưu chứng cứ tại `/var/dfir_evidence/`, biên dịch YARA từ `/opt/dfir-server/yara-rules/rules.yar`, gửi cảnh báo HTML qua Telegram Bot API.
- **Nguyên tắc thiết kế Rule:** Bắt theo **bản chất hành vi (Behavioral-based)** theo MITRE ATT&CK, tuyệt đối không hardcode IP tấn công hay tên file tĩnh để đảm bảo tính khách quan học thuật.

## 6. Tiến độ Hiện tại & Các Mốc Tiếp theo (Checklist)
- [x] Chốt đề tài, phạm vi 2 giai đoạn với Mentor doanh nghiệp & Giảng viên hướng dẫn.
- [x] Dọn môi trường máy thật (gỡ Docker Desktop, tắt hoàn toàn Hyper-V / Virtual Machine Platform / VBS để chạy VirtualBox VT-x/AMD-V gốc), quy hoạch thư mục trên ổ D.
- [x] **Mốc 1:** Hoàn tất cài đặt `Ubuntu-Wazuh-SOC` (Ubuntu 24.04 LTS + Wazuh 4.14 All-in-One trên `192.168.56.10`) và tạo Snapshot `Wazuh_4.14_Ready`.
- [x] **Mốc 2:** Dựng `WIN10-VICTIM` + Sysmon + Wazuh Agent 4.14 -> xác nhận log Sysmon về Wazuh Dashboard.
- [x] **Mốc 3:** Hoàn tất và nghiệm thu End-to-End luồng Active Response (`dfir-triage.cmd`, `dfir-triage.ps1`, `dfir-unisolate.ps1`) + `dfir-receiver.service` (`systemd` cổng `8000`) + Telegram (`"ok": true`). Smoke Test `AUTODFIR_SMOKE_TEST_MARKER_2026` (PID `9432`) pass đủ 5/5 tiêu chí: Rule `100100` nổ, cô lập mạng chọn lọc (`ping 8.8.8.8` rớt, cổng `8000` thông), dump `proc_9432.dmp` (gói `.zip` ~81.5 MB), `SHA-256 VERIFIED`, YARA khớp `AutoDFIR_PowerShell_Obfuscation_Memory` & `AutoDFIR_Smoke_Test_Marker`; đã revert `WIN10-VICTIM` về Snapshot `Win10_M3_AR_Ready`.
- [x] **Mốc 4:** Hoàn tất và nghiệm thu Mốc 4: dựng `pfSense CE 2.7.2` phân tách `LAN_VLAN10` (`192.168.10.0/24`) & `SOC_VLAN99` (`192.168.99.0/24`) + Bridge/SPAN Port (`enp0s8`, `span-nic-setup.service`, giữ OOBM `192.168.56.10` và `ufw inactive`); bổ sung Swap `2.0 GiB` + `detect.profile: low`; cài `Suricata 8.0.8 RELEASE` (`--af-packet`, 4 worker threads, nạp `53.703` rules `0 failed`, `0 skipped`) tích hợp `/var/log/suricata/eve.json` vào Wazuh; kiểm thử khớp `12/12` cảnh báo giữa `eve.json` và Wazuh `alerts.json` (Rule `86601`, gồm `2008983`, `2024364`, `9000001`, `9000002`, `9000003`); đồng bộ `$SocServerIp = "192.168.99.10"` trong `dfir-triage.ps1`. Bộ Snapshot Mốc 4: `pfSense_M4_VLAN_SPAN_Ready`, `Wazuh_M4_Suricata_Ready`, `Win10_M4_VLAN10_Ready`.
- [x] **Mốc 5:** Hoàn tất và nghiệm thu bộ 8 custom Suricata rules (`SID 9000001–9000008`), bộ 16 luật Wazuh 3 tầng (`100100–100301` với `<global_frequency />`) và bộ 4 luật YARA; thực nghiệm 6 kịch bản tấn công (gồm Atomic Red Team `T1547.001`) + 10 vòng Benign Baseline: Detection Rate `6/6 = 100%`, lọc nhiễu `100219` giảm `24.4%` alert NIDS (`10/41`), NIDS FPR `0%`, False Containment `0%` (`Containment Precision = 2/2 = 100%`), `MTTD + Dispatch ~1.05 s`, `Time-to-Contain ~2.5 s`, `Alert -> Custody 23.83 s`, `2/2 SHA-256 VERIFIED` & Telegram `sent` trên cấu hình tiết kiệm RAM (`5 GB` Ubuntu + `4 GB` Win10 + `1.5 GB` pfSense). Chi tiết tại `docs/milestone5_evaluation_report.md`.
- [x] **Mốc 6:** Hoàn thiện bộ 4 sơ đồ vector chuyên biệt (`docs/diagrams/01_network_vlan_topology.svg`, `02_detection_correlation_pipeline.svg`, `03_soar_dfir_architecture.svg`, `04_soar_dfir_sequence.svg` + Mermaid) và hồ sơ tổng kết/bảo vệ Project 3 (`docs/milestone6_project3_final_kit.md`: bảng chỉ số tổng hợp M1–M5, đề cương báo cáo 5 chương, dàn ý 12 slide bảo vệ + 5 Q&A, kịch bản Live Demo End-to-End); sẵn sàng hoàn thiện báo cáo & bảo vệ Project 3.

## 7. Hướng dẫn cho AI Agent (Antigravity)
- Giao tiếp bằng tiếng Việt, trực diện, chính xác kỹ thuật, không dùng văn phong sáo rỗng.
- Mọi bước hướng dẫn triển khai phải gắn nhãn rõ máy thực hiện (`[Máy Host - Windows]`, `[Máy ảo pfSense - VirtualBox Console / WebGUI]`, `[Máy ảo Ubuntu-Wazuh-SOC - Console / SSH]`, `[Máy ảo WIN10-VICTIM - Console]`), và phải báo cáo đề xuất chờ duyệt trước khi thực hiện thao tác tự động.
- Mọi script, rule XML/Suricata/YARA và tài liệu cấu hình được tạo ra phải lưu đúng vào cấu trúc thư mục của `D:\AutoDFIR-SOAR\`.
- Khi chỉnh sửa script/rule, luôn kèm lệnh kiểm tra cú pháp (ví dụ `wazuh-analysisd -t`, `suricata -T`) và tiêu chí xác minh thực tế.
- Nếu người dùng đang ở chế độ Bootstrap (`192.168.56.10`), tạm dùng IP này trong cấu hình test và ghi chú rõ biến cần đổi sang `192.168.99.10` khi chuyển sang mạng pfSense.
