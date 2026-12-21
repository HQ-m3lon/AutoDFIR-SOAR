# AutoDFIR-SOAR

**Nền tảng Giám sát An toàn Mạng kết hợp Tự động hóa Phản ứng Sự cố (SOAR) và Điều tra Pháp chứng số Trực tiếp (Live DFIR)** cho môi trường Windows Endpoint và Linux SOC.

Dự án hoàn thiện phiên bản **Giai đoạn 1 (Project 3 — Trường Công nghệ Thông tin và Truyền thông, ĐHBKHN)** theo quy trình khép kín từ phát hiện hành vi đa nguồn (Sysmon + Suricata NIDS + Wazuh 3 tầng), cô lập có chọn lọc (`netsh advfirewall`), thu thập chứng cứ khả biến trên RAM (`procdump64` + host artifacts), kiểm định chuỗi bảo quản `SHA-256` (`Chain of Custody`), quét YARA và cảnh báo thời gian thực qua Telegram.

---

## 1. Tổng quan Dự án & Bài toán Cốt lõi

- **Bài toán giải quyết:** Trong mô hình SOC truyền thống, độ trễ giữa lúc phát hiện cảnh báo (Detection) và lúc xử lý sự cố (Response) thường đủ dài để mã độc thực thi trên bộ nhớ (Fileless / PowerShell in-memory) hoàn tất mục tiêu hoặc xóa dấu vết trên RAM; đồng thời việc ngắt hoàn toàn card mạng endpoint làm gián đoạn kênh thu thập chứng cứ từ xa.
- **Kiến trúc giải pháp AutoDFIR-SOAR:**
  1. **Giám sát & Tương quan Đa nguồn 3 tầng:** Kết hợp **Sysmon64** (Host telemetry) và **Suricata 8.0.8** (NIDS thụ động qua SPAN Port) trên **Wazuh 4.14**, áp dụng bộ lọc nhiễu `100219` và tương quan chéo `<global_frequency />` (`Rule 100300`) theo bản chất hành vi (**MITRE ATT&CK**, không hardcode IP tấn công hay tên tệp tĩnh).
  2. **Selective Containment (Cô lập Có chọn lọc):** Khi cảnh báo mức `12` kích hoạt (`100100` hoặc `100300`), endpoint chặn toàn bộ lưu lượng Inbound/Outbound bằng `netsh advfirewall`, chỉ giữ mở kênh TCP tới SOC/DFIR Server (`1514`, `1515`, `8000`) để bảo toàn trạng thái RAM.
  3. **Live DFIR & Chain of Custody:** Trích xuất `PID` từ Alert JSON qua `STDIN`, chạy `procdump64.exe -ma <PID>` kết hợp cây tiến trình (`Win32_Process`), kết nối TCP (`Get-NetTCPConnection`), Registry Run (`HKLM`/`HKCU`/`HKEY_USERS`) và 20 tệp Prefetch mới nhất; đóng gói `.zip`, tính `SHA-256`, gửi về **DFIR Receiver (`FastAPI :8000`)** để xác thực `SHA-256` (`VERIFIED`), giải nén an toàn chống Zip Slip, quét YARA và gửi báo cáo HTML qua Telegram Bot API.

---

## 2. Kiến trúc Hạ tầng & Quy hoạch Mạng

Hệ thống vận hành trên **Oracle VirtualBox chạy ảo hóa phần cứng gốc VT-x/AMD-V** (tắt Hyper-V / Virtual Machine Platform / VBS trên Windows Host), phân tách VLAN qua **pfSense CE 2.7.2** kết hợp kênh quản trị Out-of-Band (`OOBM`):

| Máy ảo | Tài nguyên Thực nghiệm | Giao diện & Quy hoạch IP | Vai trò trong Hệ thống |
| :--- | :--- | :--- | :--- |
| **`pfSense-FW`** | `1 vCPU`, `1.5 GB RAM`, UFS (Headless) | `em0` WAN (NAT)<br>`em1` `LAN_VLAN10` (`192.168.10.1/24`)<br>`em2` `SOC_VLAN99` (`192.168.99.1/24`)<br>`em3` `SPAN_LINK` (No IP, Bridge SPAN `em1`) | Định tuyến liên VLAN, kiểm soát Firewall ACL (chỉ mở `1514`, `1515`, `8000`; chặn `22`, `443`) và nhân bản lưu lượng SPAN |
| **`WIN10-VICTIM`** | `2 vCPU`, `4 GB RAM` | `Ethernet` (`LAN_VLAN10`: `192.168.10.10/24`) | Endpoint giám sát cài Sysmon64, Wazuh Agent `001` (`v4.14.11`), Active Response (`C:\Program Files (x86)\ossec-agent\active-response\bin\`), công cụ tại `C:\DFIR_Tools\`, staging tại `C:\DFIR_Staging\` |
| **`Ubuntu-Wazuh-SOC`** | `4 vCPU`, `5 GB RAM` + `2.0 GiB` Swap (Headless) | `enp0s3` (`SOC_VLAN99`: `192.168.99.10/24`)<br>`enp0s8` (`SPAN_LINK`: No IP, `PROMISC`, offload off)<br>`enp0s9` (`Host-Only OOBM`: `192.168.56.10/24`, no gw) | Vận hành `Wazuh 4.14.11 All-in-One`, `Suricata 8.0.8` (`--af-packet`, `detect.profile: low`), `dfir-receiver.service` (`/opt/dfir-server`, cổng `8000`, lưu `/var/dfir_evidence/`) và `span-nic-setup.service` |

### Bộ Sơ đồ Thiết kế Chi tiết ([docs/diagrams/README.md](docs/diagrams/README.md))

- [01_network_vlan_topology.svg](docs/diagrams/01_network_vlan_topology.svg): Topo hạ tầng 3 VM, phân tách VLAN 10 / VLAN 99, SPAN Port, Firewall ACL và OOBM.
- [02_detection_correlation_pipeline.svg](docs/diagrams/02_detection_correlation_pipeline.svg): Đường ống phát hiện hành vi 3 tầng, lọc nhiễu `100219` và tương quan chéo `<global_frequency />`.
- [03_soar_dfir_architecture.svg](docs/diagrams/03_soar_dfir_architecture.svg): Chuỗi SOAR cô lập chọn lọc, thu thập pháp chứng RAM và kiểm định Chain of Custody.
- [04_soar_dfir_sequence.svg](docs/diagrams/04_soar_dfir_sequence.svg): Biểu đồ tuần tự 11 bước thực đo cho `Rule 100300` (`PID 1364`).

---

## 3. Cấu trúc Mã nguồn & Tài liệu

```text
AutoDFIR-SOAR/
├── README.md
├── .gitignore
├── suricata-rules/
│   └── local.rules                             # 8 Custom Suricata behavioral rules (SID 9000001-9000008)
├── wazuh-configs/
│   ├── ossec-active-response.xml               # Khai báo <command> & <active-response> (100100,100300)
│   ├── ossec-suricata-localfile.xml            # Tích hợp đọc /var/log/suricata/eve.json
│   ├── rules/
│   │   └── local_rules.xml                     # 16 rules 3 tầng (100100-100301, <global_frequency />)
│   └── decoders/
├── endpoint-dfir/
│   └── scripts/
│       ├── dfir-triage.cmd                     # Wrapper đọc trọn vẹn STDIN JSON vào PowerShell 64-bit
│       ├── dfir-triage.ps1                     # Selective Containment + Live Triage + SHA-256 + Upload
│       └── dfir-unisolate.ps1                  # Khôi phục chính sách Firewall Windows mặc định
├── dfir-server/
│   ├── dfir_receiver.py                        # FastAPI Receiver + SHA-256 verify + YARA + Telegram
│   ├── dfir-receiver.service                   # Systemd unit cho DFIR Receiver (:8000)
│   ├── span-nic-setup.service                  # Systemd unit bật PROMISC + tắt TSO/GRO/LRO cho SPAN NIC
│   ├── requirements.txt
│   ├── .env.example
│   └── yara-rules/
│       └── rules.yar                           # 4 YARA rules quét memory dump & staging marker
├── evidence/
│   ├── network_span/                           # Bằng chứng phân tách VLAN/SPAN & đối chiếu 12/12 NIDS->SIEM
│   ├── evaluation/                             # Dữ liệu định lượng eve/wazuh/custody/resources
│   └── tuning_validation/                      # Bằng chứng tinh chỉnh: 0% YARA FP, Kill Chain, fallback, đối chứng
└── docs/
    ├── sample_sysmon_alert.json                # Mẫu log Sysmon Event ID 1 trên Wazuh 4.14
    ├── deployment_guide.md                     # Hướng dẫn triển khai chuẩn cho kiến trúc 3 VM
    ├── ruleset_architecture.md                 # Đặc tả kỹ thuật 8 luật Suricata, 16 luật Wazuh & 4 luật YARA
    ├── test_methodology.md                     # Kịch bản kiểm thử 3 giai đoạn (Atomic Red Team & Benign Baseline)
    ├── evaluation_report.md                    # Báo cáo đánh giá thực nghiệm toàn diện
    ├── demo_and_defense_guide.md               # Bảng tổng hợp Project 3, đề cương, slide, Q&A & Live Demo
    ├── scripts/
    │   ├── eval_metrics.py                     # Script tự động tính Detection, Lọc nhiễu, FPR & MTTR
    │   └── demo_c2_sim.py                      # Mô phỏng Attacker Staging & C2 Beacon cho Live Demo
    └── diagrams/
        ├── README.md                           # Tổng hợp 4 sơ đồ SVG & Mermaid render trực tiếp
        ├── 01_network_vlan_topology.svg
        ├── 02_detection_correlation_pipeline.svg
        ├── 03_soar_dfir_architecture.svg
        └── 04_soar_dfir_sequence.svg
```

---

## 4. Kiểm thử & Đánh giá Định lượng theo Giai đoạn

Hệ thống được kiểm chứng qua **4 giai đoạn thực nghiệm tăng dần** từ luồng Active Response cơ bản đến kiến trúc mạng phân vùng hoàn chỉnh, tinh chỉnh chống khớp giả và kiểm thử fallback:

1. **Giai đoạn Kiểm thử 1 — Chuỗi SOAR & Live DFIR End-to-End:** Thực nghiệm Smoke Test `AUTODFIR_SMOKE_TEST_MARKER_2026` (`Rule 100100`, `PID 9432`) đạt **5/5** tiêu chí: cô lập chọn lọc giữ cổng `8000`, thu thập `proc_9432.dmp` trong gói `.zip` (~`81.5 MB`), `SHA-256 VERIFIED`, YARA khớp `AutoDFIR_PowerShell_Obfuscation_Memory` & `AutoDFIR_Smoke_Test_Marker`, Telegram trả `"ok": true` và khôi phục bằng `dfir-unisolate.ps1`.
2. **Giai đoạn Kiểm thử 2 — Phân tách VLAN, SPAN Port & Tích hợp NIDS -> SIEM:** Kiểm chứng Firewall ACL `pfSense` (`1514`/`8000` `True`; `22`/`443` `False`); Suricata `8.0.8` (`--af-packet`) nạp `53.703` rules (`0 failed`), đối chiếu khớp **12/12** cảnh báo `eve.json` -> `alerts.json` ([evidence/network_span/](evidence/network_span/)).
3. **Giai đoạn Kiểm thử 3 — Đánh giá Định lượng Đa tầng, Atomic Red Team & Benign Baseline:** Chạy liên tục `49 phút 19 giây` với `6` kịch bản tấn công (gồm Atomic Red Team `T1547.001`) và `10` vòng Benign Baseline ([evidence/evaluation/](evidence/evaluation/)).
4. **Giai đoạn Kiểm thử 4 — Tinh chỉnh Ruleset, Kiểm chứng `0%` YARA FP, Kill Chain 3 Bước & Fallback:** Xác thực sau tinh chỉnh `rules.yar`, `Rule 100101` và `SID 9000003 rev:2` ([evidence/tuning_validation/](evidence/tuning_validation/)).

Tổng hợp chỉ số thực đo qua các giai đoạn:

| Nhóm chỉ số | Kết quả Thực đo Đã xác thực | Ghi chú Kỹ thuật |
| :--- | :--- | :--- |
| **Detection Rate (6 Kịch bản Tấn công)** | **`6/6 = 100%`** (`8/8` Suricata SID đã kiểm chứng qua GĐ 2–3) | Phủ `T1059.001`, `T1105`, `T1071.001`, `T1046`, `T1021.002`, `T1071.004`, `T1573.002`, `T1547.001` |
| **Giảm nhiễu NIDS (`100219`, `level 0`)** | Triệt **`10/10`** ET INFO trùng (**`-24.4%`** tổng alert NIDS) | Chặn `2033355` (`5`) + `2071744` (`5`) trước khi ghi xuống `alerts.json` (`-66.7%` ET Open) |
| **NIDS FPR & False Containment (Benign)** | **`0%` NIDS FPR** (`0/41`), **`0%` cô lập nhầm** (`0` AR) | `10` alert Host mức thấp (`100101` của `curl.exe`) không bị cô lập nhầm nhờ yêu cầu hội tụ NIDS của `100300` |
| **Containment Precision & Custody** | **`2/2 = 100%`** (`100100` PID `5316`, `100300` PID `1364`) | `2/2` gói đạt `SHA-256 VERIFIED`, TB `224.51 MiB` `.dmp` / `80.13 MiB` `.zip` (`29` tệp/case), Telegram `sent` |
| **Độ trễ NIDS -> SIEM (`Suricata -> Wazuh`)** | Min **`21 ms`** \| Avg **`625 ms`** \| Max **`1.659 ms`** | Đo trên `31` mẫu cùng đồng hồ Ubuntu |
| **Đối chứng Tinh chỉnh & YARA `0%` FP (GĐ 4)** | `100101`: **`10/10 -> 0/10`** (`-100%` FP) \| YARA: **`0/4`** FP trên `clean_ps.dmp` | `SID 9000003 rev:2`: `0` FP ngoài (`example.com:443`), `8/8` TP nội bộ (`192.168.99.10`) |
| **Kill Chain 3 Bước & Fallback `< 200 ms` (GĐ 4)** | `100300` (`PID 8888`, không marker): **`22.72 s`**, **2/2** YARA hành vi | Fallback `PROCESS_EXITED` (`PID 8364`, `2328`): **`2.00–2.30 s`**, `26` tệp `VERIFIED`, `sent` |
| **Phân rã MTTR Phản ứng** | `MTTD + Dispatch`: **`1.05 s`** \| `Time-to-Contain`: **`~2.5 s`** \| `Alert -> Custody`: **`23.83 s`** | Đo cùng đồng hồ nội bộ từng VM (`1.08 s`/`2.49 s`/`24.86 s` Case 1; `1.02 s`/`1.88 s`/`22.80 s` Case 2) |
| **Tài nguyên (`Ubuntu 5 GB` + `Win10 4 GB`)** | RAM `3.0 / 4.8 GiB`, Swap `256 KiB / 2.0 GiB`, Suricata peak `552.0 MiB` | Đủ `5/5` dịch vụ `active` liên tục |

---

## 5. Tài liệu Kỹ thuật & Vận hành

| Tài liệu | Nội dung chính |
| :--- | :--- |
| [docs/deployment_guide.md](docs/deployment_guide.md) | Cấu hình chuẩn hạ tầng 3 VM (`pfSense`, `Ubuntu-Wazuh-SOC`, `WIN10-VICTIM`) và lệnh kiểm tra sức khỏe |
| [docs/ruleset_architecture.md](docs/ruleset_architecture.md) | Đặc tả 8 luật Suricata 8.x, 16 luật Wazuh 3 tầng (`<global_frequency />`) và 4 luật YARA |
| [docs/test_methodology.md](docs/test_methodology.md) | Phương pháp & kịch bản kiểm thử 4 giai đoạn (Atomic Red Team, Benign Baseline & tinh chỉnh GĐ 4) |
| [docs/evaluation_report.md](docs/evaluation_report.md) | Báo cáo đánh giá thực nghiệm toàn diện (ACL, FPR, Lọc nhiễu, MTTR, Đối chứng tinh chỉnh, Hạn chế) |
| [docs/demo_and_defense_guide.md](docs/demo_and_defense_guide.md) | Đề cương báo cáo 5 chương, dàn ý 12 slide bảo vệ, 6 câu hỏi phản biện & kịch bản Live Demo |
| [docs/diagrams/README.md](docs/diagrams/README.md) | Bộ 4 sơ đồ kiến trúc vector `.svg` và mã `Mermaid` |
| [docs/scripts/eval_metrics.py](docs/scripts/eval_metrics.py) | Công cụ tự động tổng hợp các chỉ số định lượng từ tập bằng chứng |

---

## 6. Lộ trình Giai đoạn 2 (Đồ án Tốt nghiệp)

- **Full RAM Acquisition:** Nâng cấp từ dump tiến trình đơn lẻ (`procdump64.exe`) sang thu thập toàn bộ bộ nhớ vật lý RAM qua mạng (`WinPmem` / `Velociraptor`) có nén luồng và giữ nguyên cơ chế đối chiếu `SHA-256`.
- **Automated Volatility 3 Python Engine:** Tự động chạy chuỗi plugin `windows.pslist`, `psscan`, `netscan`, `malfind` để trích xuất vùng nhớ `RWX`, phát hiện Process Hollowing / Reflective DLL Injection và bóc tách IOC / C2 config ngầm.
- **Tương quan Đa máy trạm & Phát hiện C2 Nâng cao:** Chuyển lớp tương quan chéo từ `<global_frequency />` cục bộ sang **Wazuh Indexer Alerting (OpenSearch Monitor)** hoặc **Shuffle SOAR** để đối khớp tường minh `data.src_ip == agent.ip` trong môi trường nhiều máy trạm; bổ sung phân tích chu kỳ beacon và dấu vân tay TLS (`JA3`/`JA4`) cho lưu lượng C2 ẩn HTTPS `443` cùng mô hình chấm điểm rủi ro (Risk Scoring).
