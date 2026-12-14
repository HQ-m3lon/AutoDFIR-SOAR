# AutoDFIR-SOAR

**Nền tảng Giám sát An toàn Mạng kết hợp Tự động hóa Phản ứng Sự cố (SOAR) và Điều tra Pháp chứng số Trực tiếp (Live DFIR)** cho môi trường Windows Endpoint và Linux SOC.

Dự án hoàn thiện phiên bản **Giai đoạn 1 (Project 3 — SoICT, ĐHBKHN)** theo kiến trúc khép kín từ phát hiện hành vi đa nguồn (Sysmon + Suricata NIDS + Wazuh 3 tầng), cô lập có chọn lọc (`netsh advfirewall`), thu thập chứng cứ khả biến trên RAM (`procdump64` + host artifacts), kiểm định chuỗi bảo quản `SHA-256` (`Chain of Custody`), quét YARA và cảnh báo thời gian thực qua Telegram.

---

## 1. Tổng quan Dự án & Bài toán Cốt lõi

- **Vấn đề giải quyết:** Trong mô hình SOC truyền thống, độ trễ giữa lúc phát hiện cảnh báo (Detection) và lúc kỹ sư xử lý sự cố (Response) thường đủ dài để mã độc không dùng tệp (Fileless / PowerShell in-memory) hoàn tất mục tiêu hoặc tự xóa dấu vết trên RAM; đồng thời việc ngắt hẳn card mạng endpoint làm đứt luôn kênh thu thập bằng chứng từ xa.
- **Giải pháp AutoDFIR-SOAR:**
  1. **Giám sát & Tương quan Đa nguồn 3 tầng:** Kết hợp **Sysmon64** (Host telemetry) và **Suricata 8.0.8** (NIDS thụ động qua SPAN Port) trên **Wazuh 4.14**, áp dụng bộ lọc nhiễu `100219` và tương quan chéo `<global_frequency />` (`Rule 100300`) để nâng độ chính xác phát hiện và triệt tiêu cô lập nhầm.
  2. **Selective Containment (Cô lập Có chọn lọc):** Ngay khi cảnh báo mức `12` kích hoạt (`100100` hoặc `100300`), endpoint chặn toàn bộ kết nối Inbound/Outbound ngoại trừ kênh hẹp tới SOC/DFIR Server (TCP `1514`, `1515`, `8000`) để vừa cô lập lây lan vừa bảo toàn trạng thái RAM.
  3. **Live DFIR & Chain of Custody:** Tự động trích xuất `PID` từ Alert JSON qua `STDIN`, chạy `procdump64.exe -ma <PID>` cùng cây tiến trình, socket TCP, Registry Run và 20 tệp Prefetch mới nhất; nén `.zip`, tính `SHA-256` tại endpoint, đẩy về **DFIR Receiver (`FastAPI :8000`)** để đối chiếu `SHA-256` (`VERIFIED`), giải nén an toàn chống Zip Slip, quét YARA và gửi báo cáo HTML qua Telegram Bot API.

---

## 2. Kiến trúc Hệ thống & Phân vùng Mạng

Hệ thống vận hành trên hạ tầng **3 máy ảo Oracle VirtualBox (VT-x/AMD-V gốc)** phân tách vùng mạng qua **pfSense CE 2.7.2**, kênh **Out-of-Band Management (OOBM)** cho quản trị và bộ **4 sơ đồ thiết kế chi tiết** tại [docs/diagrams/README.md](docs/diagrams/README.md):

| Thành phần | Tài nguyên Thực nghiệm | Giao diện & Quy hoạch IP | Vai trò trong Hệ thống |
| :--- | :--- | :--- | :--- |
| **`pfSense-FW`** | `1 vCPU`, `1.5 GB RAM`, UFS (Headless) | `em0` WAN (NAT)<br>`em1` `LAN_VLAN10` (`192.168.10.1/24`)<br>`em2` `SOC_VLAN99` (`192.168.99.1/24`)<br>`em3` `SPAN_LINK` (No IP, Bridge SPAN `em1`) | Định tuyến liên VLAN, kiểm soát Firewall ACL (chỉ mở `1514`, `1515`, `8000`; chặn `22`, `443`) và nhân bản lưu lượng SPAN |
| **`WIN10-VICTIM`** | `2 vCPU`, `4 GB RAM` | `Ethernet` (`LAN_VLAN10`: `192.168.10.10/24`) | Endpoint giám sát cài Sysmon64, Wazuh Agent `001` (`v4.14.11`), Active Response (`dfir-triage`), `procdump64.exe` và bộ kiểm thử Atomic Red Team |
| **`Ubuntu-Wazuh-SOC`** | `4 vCPU`, `5 GB RAM` + `2.0 GiB` Swap (Headless) | `enp0s3` (`SOC_VLAN99`: `192.168.99.10/24`)<br>`enp0s8` (`SPAN_LINK`: No IP, `PROMISC`, offload off)<br>`enp0s9` (`Host-Only OOBM`: `192.168.56.10/24`, no gw) | Vận hành `Wazuh 4.14.11 All-in-One`, `Suricata 8.0.8` (`--af-packet`, `detect.profile: low`), `dfir-receiver.service` (`:8000`) và `span-nic-setup.service` |

### Bộ Sơ đồ Thiết kế Chi tiết

- [01_network_vlan_topology.svg](docs/diagrams/01_network_vlan_topology.svg): Topo hạ tầng 3 VM, phân tách VLAN 10 / VLAN 99, SPAN Port, Firewall ACL và OOBM.
- [02_detection_correlation_pipeline.svg](docs/diagrams/02_detection_correlation_pipeline.svg): Đường ống phát hiện hành vi 3 tầng, lọc nhiễu `100219` và tương quan chéo `<global_frequency />`.
- [03_soar_dfir_architecture.svg](docs/diagrams/03_soar_dfir_architecture.svg): Chuỗi SOAR cô lập chọn lọc, thu thập pháp chứng RAM và kiểm định Chain of Custody.
- [04_soar_dfir_sequence.svg](docs/diagrams/04_soar_dfir_sequence.svg): Biểu đồ tuần tự 11 bước thực đo cho `Rule 100300` (`PID 1364`).

---

## 3. Cấu trúc Mã nguồn & Tài liệu

```text
AutoDFIR-SOAR/
├── README.md
├── PROJECT_CONTEXT.md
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
├── m4_evidence/                                # Bằng chứng kiểm thử VLAN/SPAN & NIDS->SIEM (ẩn IP WAN)
├── m5_evidence/                                # Bằng chứng kiểm thử định lượng & Benign Baseline
└── docs/
    ├── sample_sysmon_alert.json                # Mẫu log Sysmon Event ID 1 trên Wazuh 4.14
    ├── smoke_test_m3.md                        # Hướng dẫn triển khai & Smoke Test Bootstrap End-to-End
    ├── milestone4_pfsense_suricata.md          # Hướng dẫn cấu hình pfSense VLAN, SPAN & Suricata
    ├── milestone4_acceptance_report.md         # Báo cáo kiểm chứng tích hợp hạ tầng mạng & NIDS
    ├── milestone5_ruleset_overview.md          # Giải thích kiến trúc bộ luật 3 tầng & Suricata
    ├── milestone5_atomic_test_plan.md          # Kịch bản kiểm thử Atomic Red Team & Benign Baseline
    ├── milestone5_evaluation_report.md         # Báo cáo đánh giá định lượng (FPR, Lọc nhiễu, MTTR)
    ├── milestone6_project3_final_kit.md        # Bảng chỉ số tổng hợp, đề cương, dàn ý slide & Live Demo
    ├── scripts/
    │   └── eval_m5_metrics.py                  # Script tự động tính chỉ số từ eve_m5/wazuh_m5/custody
    └── diagrams/
        ├── README.md                           # Tổng hợp 4 sơ đồ SVG & Mermaid render trực tiếp
        ├── 01_network_vlan_topology.svg
        ├── 02_detection_correlation_pipeline.svg
        ├── 03_soar_dfir_architecture.svg
        └── 04_soar_dfir_sequence.svg
```

---

## 4. Kiểm thử & Đánh giá Định lượng theo Giai đoạn

Hệ thống được kiểm chứng qua **3 giai đoạn thực nghiệm tăng dần** từ luồng Active Response đơn lẻ đến mô hình mạng phân vùng hoàn chỉnh dưới tải tấn công và lưu lượng nền hợp lệ:

### Giai đoạn Kiểm thử 1 — Chuỗi SOAR & Live DFIR End-to-End (Bootstrap)

- **Mục tiêu:** Xác thực luồng khép kín từ Sysmon Event ID 1 -> Wazuh Active Response -> Cô lập mạng chọn lọc -> `procdump64` -> `dfir_receiver.py` -> Telegram.
- **Kết quả (`AUTODFIR_SMOKE_TEST_MARKER_2026`, PID `9432`):** Đạt **5/5** tiêu chí Smoke Test — `Rule 100100` (`level 12`, `T1059.001`) kích hoạt; `ping 8.8.8.8` rớt `General failure` trong khi cổng `8000` về SOC vẫn `TcpTestSucceeded: True`; thu thập `proc_9432.dmp` trong gói `.zip` (~81.5 MB), kiểm định `SHA-256 VERIFIED`, YARA khớp đồng thời `AutoDFIR_PowerShell_Obfuscation_Memory` & `AutoDFIR_Smoke_Test_Marker`, Telegram trả về `"ok": true`, và khôi phục mạng thành công qua `dfir-unisolate.ps1`. Chi tiết tại [docs/smoke_test_m3.md](docs/smoke_test_m3.md).

### Giai đoạn Kiểm thử 2 — Phân tách VLAN, SPAN Port & Tích hợp NIDS -> SIEM

- **Mục tiêu:** Chuyển từ Bootstrap sang hạ tầng 3 VM với pfSense CE 2.7.2 phân vùng `LAN_VLAN10` / `SOC_VLAN99`, cấu hình Bridge/SPAN và tích hợp Suricata 8.0.8 (`eve.json`) vào Wazuh.
- **Kết quả:** Đạt **6/6** tiêu chí — Kiểm chứng ACL từ `WIN10-VICTIM` tới `192.168.99.10` cho phép `1514`, `8000` (`True`) và chặn `22`, `443` (`False`); Suricata `--af-packet` (4 worker threads, `detect.profile: low`) nạp sạch **53.703 rules** (`0 failed`, `0 skipped`); đối chiếu khớp **12/12** cảnh báo từ `eve.json` sang Wazuh `alerts.json` (gồm `2008983`, `2024364`, `9000001`, `9000002`, `9000003`). Chi tiết tại [docs/milestone4_acceptance_report.md](docs/milestone4_acceptance_report.md).

### Giai đoạn Kiểm thử 3 — Đánh giá Định lượng Đa tầng, Atomic Red Team & Benign Baseline

- **Mục tiêu:** Đánh giá độ nhạy phát hiện (Detection Rate), hiệu quả giảm nhiễu `100219`, tỷ lệ cảnh báo giả (`FPR`), độ chính xác cô lập (`Containment Precision`), phân rã thời gian phản ứng (`MTTR`) và mức tiêu thụ tài nguyên trong `49 phút 19 giây` chạy liên tục (`6` kịch bản tấn công gồm Atomic Red Team `T1547.001` + `10` vòng Benign Baseline).

| Nhóm chỉ số | Kết quả Thực đo Đã xác thực | Ghi chú Kỹ thuật |
| :--- | :--- | :--- |
| **Detection Rate (6 Kịch bản Tấn công)** | **`6/6 = 100%`** (`8/8` Suricata SID đã kiểm chứng qua GĐ2–GĐ3) | Phủ `T1059.001`, `T1105`, `T1071.001`, `T1046`, `T1021.002`, `T1071.004`, `T1573.002`, `T1547.001` |
| **Giảm nhiễu NIDS (`100219`, `level 0`)** | Triệt **`10/10`** ET INFO trùng (**`-24.4%`** tổng alert NIDS) | Chặn `2033355` (`5`) + `2071744` (`5`) trước khi ghi xuống `alerts.json` (`-66.7%` ET Open) |
| **NIDS FPR & False Containment (Benign)** | **`0%` NIDS FPR** (`0/41`), **`0%` cô lập nhầm** (`0` AR) | `10` alert Host mức thấp (`100101` của `curl.exe`) không bị cô lập nhầm nhờ yêu cầu hội tụ NIDS của `100300` |
| **Containment Precision & Custody** | **`2/2 = 100%`** (`100100` PID `5316`, `100300` PID `1364`) | `2/2` gói chứng cứ đạt `SHA-256 VERIFIED`, trung bình `224.51 MiB` `.dmp` / `80.13 MiB` `.zip` (`29` tệp/case), Telegram `sent` |
| **Độ trễ NIDS -> SIEM (`Suricata -> Wazuh`)** | Min **`21 ms`** \| Avg **`625 ms`** \| Max **`1.659 ms`** | Đo trên `31` mẫu cùng đồng hồ Ubuntu |
| **Phân rã MTTR Phản ứng** | `MTTD + Dispatch`: **`1.05 s`** \| `Time-to-Contain`: **`~2.5 s`** \| `Alert -> Custody`: **`23.83 s`** | Đo cùng đồng hồ nội bộ từng VM (`1.08 s` / `2.49 s` / `24.86 s` cho Case 1; `1.02 s` / `1.88 s` / `22.80 s` cho Case 2) |
| **Tài nguyên (`Ubuntu 5 GB` + `Win10 4 GB`)** | RAM `3.0 / 4.8 GiB`, Swap `256 KiB / 2.0 GiB`, Suricata peak `552.0 MiB` | Đủ `5/5` dịch vụ `active` liên tục |

Chi tiết phân tích đầy đủ xem tại [docs/milestone5_evaluation_report.md](docs/milestone5_evaluation_report.md) và công cụ tự động đối chiếu [docs/scripts/eval_m5_metrics.py](docs/scripts/eval_m5_metrics.py).

---

## 5. Tài liệu Kỹ thuật, Triển khai & Kịch bản Demo

| Tài liệu | Nội dung chính |
| :--- | :--- |
| [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) | Bối cảnh học thuật, quy hoạch IP/VM, quy ước mã nguồn và nhật ký tiến độ |
| [docs/diagrams/README.md](docs/diagrams/README.md) | Bộ 4 sơ đồ kiến trúc vector `.svg` và mã `Mermaid` |
| [docs/smoke_test_m3.md](docs/smoke_test_m3.md) | Hướng dẫn triển khai Active Response, DFIR Receiver và kiểm thử Smoke Test |
| [docs/milestone4_pfsense_suricata.md](docs/milestone4_pfsense_suricata.md) | Hướng dẫn dựng `pfSense CE 2.7.2` VLAN/SPAN, cấu hình Netplan và `Suricata 8.0.8` |
| [docs/milestone4_acceptance_report.md](docs/milestone4_acceptance_report.md) | Báo cáo kiểm chứng phân tách mạng pfSense, SPAN Port và `12/12` cảnh báo NIDS -> SIEM |
| [docs/milestone5_ruleset_overview.md](docs/milestone5_ruleset_overview.md) | Giải thích cấu trúc 8 custom Suricata rules, 16 luật Wazuh 3 tầng và 4 luật YARA |
| [docs/milestone5_atomic_test_plan.md](docs/milestone5_atomic_test_plan.md) | Kế hoạch dựng Staging vô hại `10.0.2.2`, chạy Atomic Red Team và Benign Baseline |
| [docs/milestone5_evaluation_report.md](docs/milestone5_evaluation_report.md) | Báo cáo định lượng toàn diện (Detection Rate, FPR, Lọc nhiễu, MTTR, Tài nguyên, Hạn chế) |
| [docs/milestone6_project3_final_kit.md](docs/milestone6_project3_final_kit.md) | Bảng chỉ số tổng hợp Project 3, đề cương báo cáo 5 chương, dàn ý 12 slide, 5 Q&A và kịch bản Live Demo |

---

## 6. Định hướng Giai đoạn 2 (Đồ án Tốt nghiệp)

- **Full RAM Acquisition:** Nâng cấp từ dump tiến trình đơn lẻ (`procdump64.exe`) sang thu thập toàn bộ bộ nhớ vật lý RAM qua mạng (`WinPmem` / `Velociraptor`) có nén luồng và giữ nguyên cơ chế đối chiếu `SHA-256`.
- **Automated Volatility 3 Python Engine:** Tự động chạy chuỗi plugin `windows.pslist`, `psscan`, `netscan`, `malfind` để phát hiện Process Hollowing / Reflective DLL Injection và trích xuất C2 config ngầm.
- **Behavioral Risk Scoring & Cải tiến Ruleset:** Nâng cấp mô hình chấm điểm rủi ro theo chuỗi hành vi, tinh chỉnh điều kiện `100101` (`curl.exe`), `SID 9000003` (`$HOME_NET`) và đồng bộ/lọc chuỗi CLR cho YARA memory rules.
