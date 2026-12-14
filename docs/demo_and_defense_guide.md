# Tài liệu Tổng kết, Bảo vệ Project 3 & Kịch bản Live Demo

Tài liệu này cung cấp bộ khung trình bày bảo vệ đồ án **Project 3 (Giai đoạn 1)** cho nền tảng **AutoDFIR-SOAR**, gồm bảng chỉ số định lượng tổng hợp, đề cương báo cáo 5 chương, dàn ý 12 slide bảo vệ + 5 câu hỏi phản biện và kịch bản Live Demo End-to-End.

---

## 1. Bảng Tổng hợp Chỉ số Định lượng Đã Kiểm chứng

| Nhóm chỉ số | Hạng mục đo kiểm | Kết quả Thực nghiệm | Nguồn Đối chiếu |
| :--- | :--- | :--- | :--- |
| **Quy mô Ruleset** | Suricata & Wazuh & YARA | `8` custom Suricata SID (`9000001–9000008`), `53.703+` rules (`0 failed`), `16` luật Wazuh 3 tầng (`8523` rules nạp sạch), `4` luật YARA | [local.rules](../suricata-rules/local.rules), [local_rules.xml](../wazuh-configs/rules/local_rules.xml), [rules.yar](../dfir-server/yara-rules/rules.yar) |
| **Phân tách Mạng** | Firewall pfSense VLAN 10 -> VLAN 99 | Cổng `1514`, `8000` mở (`True`); `22`, `443` bị chặn (`False`); khớp `12/12` cảnh báo SPAN -> Wazuh | [evidence/network_span/](../evidence/network_span/) |
| **Phát hiện (GĐ 3)** | Detection Rate (6 kịch bản tấn công) | **`6/6 = 100%`** (`8/8` Suricata SID đã kiểm chứng qua GĐ 2–3) | [evaluation_report.md](evaluation_report.md) |
| **Lọc nhiễu NIDS** | Rule `100219` (`level 0`) | Triệt **`10/10`** ET INFO trùng (`2033355`, `2071744`), giảm **`24.4%`** tổng alert NIDS (`10/41`) và **`66.7%`** ET Open | [eve_m5.jsonl](../evidence/evaluation/eve_m5.jsonl), [wazuh_m5.jsonl](../evidence/evaluation/wazuh_m5.jsonl) |
| **Chống Cô lập Nhầm** | Benign Baseline (`10` vòng, `13m09s`) | NIDS FPR = **`0%`** (`0/41`); False Containment = **`0%`** (`0` AR); Containment Precision = **`2/2 = 100%`** | [evaluation_report.md](evaluation_report.md) |
| **Độ trễ Đường ống** | `Suricata -> Wazuh` (`31` mẫu) | Min **`21 ms`**, Avg **`625 ms`**, Max **`1.659 ms`** | [eval_metrics.py](scripts/eval_metrics.py) |
| **MTTR Phản ứng** | `100100` (`PID 5316`) & `100300` (`PID 1364`) | `MTTD + Dispatch`: **`1.05 s`**; `Time-to-Contain`: **`~2.5 s`**; `Alert -> Custody + YARA + Telegram`: **`23.83 s`** (`24.86 s` / `22.80 s`) | [custody 095329](../evidence/evaluation/custody_Case_WIN10-VICTIM_20261213_095329_2417fd.json), [custody 101120](../evidence/evaluation/custody_Case_WIN10-VICTIM_20261213_101120_e6fef0.json) |
| **Pháp chứng & Custody** | Toàn vẹn chứng cứ & YARA | **`2/2` (`100%`) `SHA-256 VERIFIED`**, trung bình `224.51 MiB` `.dmp` / `80.13 MiB` `.zip` (`29` files/case), Telegram `sent` | [evaluation_report.md](evaluation_report.md) |
| **Tài nguyên Lab** | `Ubuntu 5 GB` + `Win10 4 GB` + `pfSense 1.5 GB` | RAM `3.0 GiB / 4.8 GiB`, Swap `256 KiB / 2.0 GiB`, Suricata peak `552.0 MiB`, `5/5` dịch vụ `active` | [resources_m5.txt](../evidence/evaluation/resources_m5.txt) |

---

## 2. Đề cương Báo cáo Tổng kết Project 3 (5 Chương)

| Chương | Nội dung trọng tâm | Tài liệu & Bằng chứng Tham chiếu |
| :---: | :--- | :--- |
| **Chương 1: Mở đầu & Bài toán** | Khoảng trống MTTR ở SOC truyền thống và rủi ro mất bằng chứng RAM (Fileless/PowerShell); mục tiêu 2 giai đoạn; phạm vi Project 3. | [README.md](../README.md) |
| **Chương 2: Thiết kế Hạ tầng & Phân tách Mạng** | Mô hình 3 VM (`pfSense`, `Ubuntu-Wazuh-SOC`, `WIN10-VICTIM`), phân vùng VLAN 10/99, Bridge SPAN `enp0s8`, Firewall ACL và kênh OOBM. | [01_network_vlan_topology.svg](diagrams/01_network_vlan_topology.svg), [deployment_guide.md](deployment_guide.md) |
| **Chương 3: Phát hiện Hành vi 3 Tầng & Tương quan** | Bộ 8 luật Suricata MITRE ATT&CK; kiến trúc 3 tầng Wazuh (`1001xx`, `1002xx` + `100219`, `100300` `<global_frequency />`) và cơ chế chống self-loop. | [02_detection_correlation_pipeline.svg](diagrams/02_detection_correlation_pipeline.svg), [ruleset_architecture.md](ruleset_architecture.md) |
| **Chương 4: Tự động hóa SOAR & Live DFIR** | Cơ chế Active Response qua `STDIN`, Selective Containment (`netsh`), `procdump64` + 29 artifacts, `.zip` + `SHA-256`, `dfir_receiver.py` + YARA + Telegram. | [03_soar_dfir_architecture.svg](diagrams/03_soar_dfir_architecture.svg), [04_soar_dfir_sequence.svg](diagrams/04_soar_dfir_sequence.svg), [dfir-triage.ps1](../endpoint-dfir/scripts/dfir-triage.ps1), [dfir_receiver.py](../dfir-server/dfir_receiver.py) |
| **Chương 5: Thực nghiệm, Đánh giá & Hướng phát triển** | Kết quả kiểm thử 3 giai đoạn (`12/12` NIDS, `6/6` Detection, `0%` FPR & cô lập nhầm, MTTR `23.83 s`), hạn chế và lộ trình GĐ 2 (`WinPmem` + `Volatility 3`). | [test_methodology.md](test_methodology.md), [evaluation_report.md](evaluation_report.md), [eval_metrics.py](scripts/eval_metrics.py) |

---

## 3. Dàn ý Slide Bảo vệ (12 Slide — 10–12 phút) & Câu hỏi Phản biện

### 3.1. Cấu trúc 12 Slide

| Slide | Tiêu đề | Nội dung & Hình ảnh / Số liệu Chèn vào |
| :---: | :--- | :--- |
| 1 | **Trang bìa** | Tên đề tài `AutoDFIR-SOAR`, thông tin tác giả & giảng viên hướng dẫn (SoICT - ĐHBKHN) |
| 2 | **Bài toán & Động lực** | Khoảng trống MTTR và rủi ro mất bằng chứng RAM trước Fileless Malware / LOLBins |
| 3 | **Mục tiêu & Lộ trình 2 Giai đoạn** | GĐ 1 Project 3 (End-to-End MVP + Process Dump) -> GĐ 2 ĐATN (`WinPmem` Full RAM + Python `Volatility 3`) |
| 4 | **Kiến trúc Hạ tầng 3 VM & VLAN/SPAN** | Chèn [01_network_vlan_topology.svg](diagrams/01_network_vlan_topology.svg); nhấn mạnh Firewall ACL & OOBM |
| 5 | **Kiến trúc Phát hiện 3 Tầng** | Chèn [02_detection_correlation_pipeline.svg](diagrams/02_detection_correlation_pipeline.svg); 8 Suricata SID + 16 Wazuh rules (`<global_frequency />`) |
| 6 | **Luồng SOAR & Live DFIR Khép kín** | Chèn [03_soar_dfir_architecture.svg](diagrams/03_soar_dfir_architecture.svg) & [04_soar_dfir_sequence.svg](diagrams/04_soar_dfir_sequence.svg) |
| 7 | **Ngăn xếp Công nghệ Triển khai** | Sysmon64, Wazuh 4.14, Suricata 8.0.8 (`detect.profile: low`), `procdump64`, FastAPI + YARA + Telegram |
| 8 | **Thiết kế Thực nghiệm 3 Giai đoạn** | Smoke Test `100100`, kiểm thử VLAN/SPAN, 6 kịch bản tấn công (gồm Atomic Red Team) + 10 vòng Benign Baseline |
| 9 | **Kết quả 1: Detection Rate & Lọc nhiễu** | `6/6 = 100%` phát hiện; `100219` giảm `24.4%` alert NIDS; `0%` NIDS FPR; `0%` cô lập nhầm trên `10` alert `100101` |
| 10 | **Kết quả 2: MTTR, Custody & Tài nguyên** | `MTTD+Dispatch 1.05 s`, `Time-to-Contain ~2.5 s`, `Alert->Custody 23.83 s`, `2/2 SHA-256 VERIFIED`, Ubuntu `3.0/4.8 GiB` RAM |
| 11 | **Khó khăn Kỹ thuật & Hạn chế** | `<global_frequency />` cho cross-agent, `TimeoutStartSec=300`, hướng thu hẹp `100101` / `9000003` và đồng bộ YARA |
| 12 | **Demo & Kế hoạch Giai đoạn 2 (ĐATN)** | Chạy Demo End-to-End và giới thiệu kiến trúc nâng cấp `WinPmem` + `Volatility 3` + Risk Scoring |

### 3.2. Năm Câu hỏi Phản biện Dự kiến

1. **Tại sao không ngắt hẳn card mạng (`Disable-NetAdapter`) khi cô lập mà phải dùng `netsh advfirewall` mở cổng `1514/1515/8000`?**
   - Ngắt card mạng làm đứt kết nối quản trị của Wazuh Agent và chặn đường truyền file memory dump (~`80 MiB` `.zip`) về DFIR Server. **Selective Containment** vừa khóa toàn bộ C2/lây lan (`ping 8.8.8.8` -> `General failure`), vừa giữ kênh hẹp duy nhất tới `192.168.99.10` để hoàn tất pháp chứng số.
2. **Tại sao Project 3 dùng `procdump64.exe` theo `PID` thay vì dump toàn bộ RAM?**
   - GĐ 1 tập trung chứng minh tính khả thi và độ trễ của vòng khép kín SOAR + Chain of Custody trong tài nguyên Lab (`~225 MiB` `.dmp`, upload trong `~24 giây`). Thu thập Full RAM (4–8 GB) kết hợp engine `Volatility 3` tự động là nội dung trọng tâm của GĐ 2 (ĐATN).
3. **Khó khăn kỹ thuật lớn nhất khi viết Cross-Correlation trên Wazuh là gì?**
   - Từ Wazuh 3.11+, `<if_matched_group>` mặc định chỉ gom sự kiện trong cùng một `agent.id`, trong khi Suricata đi vào `agent 000` còn Sysmon đi từ `agent 001`. Việc bổ sung `<global_frequency />` cho phép `wazuh-analysisd` tương quan chéo liên-Agent trong cửa sổ `60 giây`.
4. **Trong Benign Baseline xuất hiện `10` cảnh báo `100101` với `curl.exe` — hệ thống xử lý thế nào để không cô lập nhầm?**
   - `100101` dừng ở `level 7` (chỉ giám sát); chỉ khi hội tụ với cảnh báo mạng `autodfir_nids` trong `60s` qua `100300` (`level 12`) mới kích hoạt Active Response nên `False Containment = 0%`. Hướng tinh chỉnh tiếp theo là thu hẹp `100101` chỉ bắt `curl`/`iwr` khi tải đuôi thực thi hoặc nối tới IP trần, và giới hạn đích `SID 9000003` về `$HOME_NET`.
5. **Tại sao `AutoDFIR_PowerShell_Obfuscation_Memory` vẫn khớp trên `proc_1364.dmp` dù không dùng `-EncodedCommand`?**
   - Khi `powershell.exe` chạy, CLR tự nạp `System.Management.Automation.dll` chứa sẵn các chuỗi phản chiếu nội bộ (`Invoke-Expression`, `AmsiUtils`, `Reflection.Assembly`) đáp ứng ngưỡng `2 of them`. Ở GĐ 2 sẽ bổ sung điều kiện lọc ngữ cảnh để tăng độ đặc hiệu.

---

## 4. Kịch bản Live Demo End-to-End (8–10 phút)

### 4.1. Chuẩn bị trước Giờ Demo

- Khởi động `pfSense-FW` và `Ubuntu-Wazuh-SOC` ở chế độ Headless (`Start without GUI`), khởi động `WIN10-VICTIM` ở trạng thái sạch.
- **Trên Windows Host:** Khởi chạy HTTP Staging Server phục vụ `stage.ps1` tại `127.0.0.1:8080`:

```powershell
$stageDir = Join-Path $env:TEMP "autodfir_m5_stage"
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
@'
$AutoDfirMarker = "AUTODFIR_SMOKE_TEST_MARKER_2026"
Write-Output "Staging payload executed in PID $PID"
Start-Sleep -Seconds 35
'@ | Set-Content -Path (Join-Path $stageDir "stage.ps1") -Encoding ASCII
python -m http.server 8080 --bind 127.0.0.1 --directory $stageDir
```

- **Trên `Ubuntu-Wazuh-SOC` (SSH `socadmin@192.168.56.10`):** Xác nhận 5 dịch vụ, Agent `001` và DFIR Receiver:

```bash
systemctl is-active wazuh-indexer wazuh-manager suricata dfir-receiver span-nic-setup
sudo /var/ossec/bin/agent_control -l
curl -s http://192.168.56.10:8000/health | python3 -m json.tool
```

### 4.2. Trình tự Biểu diễn Trực tiếp

1. **Phần 1 (2 phút) — Xác minh Firewall ACL pfSense (`WIN10-VICTIM`):**

```powershell
Test-NetConnection 192.168.99.10 -Port 1514 | Select-Object RemotePort, TcpTestSucceeded
Test-NetConnection 192.168.99.10 -Port 8000 | Select-Object RemotePort, TcpTestSucceeded
Test-NetConnection 192.168.99.10 -Port 22   | Select-Object RemotePort, TcpTestSucceeded
Test-NetConnection 192.168.99.10 -Port 443  | Select-Object RemotePort, TcpTestSucceeded
```

*(Kỳ vọng: `1514`, `8000` trả `True`; `22`, `443` trả `False`.)*

2. **Phần 2 (5 phút) — Cross-Correlation `100300` -> Selective Containment -> Live DFIR -> Telegram:**
   - **Trên `WIN10-VICTIM`:** Thực thi chuỗi tải payload HTTP từ `10.0.2.2:8080` và kiểm tra cô lập sau `3–5 giây`:

```powershell
powershell.exe -NoProfile -Command '$r = Invoke-WebRequest -Uri "http://10.0.2.2:8080/stage.ps1" -UseBasicParsing; $AutoDfirMarker = "AUTODFIR_SMOKE_TEST_MARKER_2026"; $s = "Start-BitsTransfer CurrentVersion\Run"; Write-Output "Correlated PID: $PID"; Start-Sleep -Seconds 35'
```

```powershell
ping 8.8.8.8 -n 2
Test-NetConnection 192.168.99.10 -Port 8000 | Select-Object RemotePort, TcpTestSucceeded
```

   - **Trên `Ubuntu-Wazuh-SOC`:** Đối chiếu cảnh báo `100300`, gói chứng cứ tại `/var/dfir_evidence/` và báo cáo Telegram:

```bash
sudo grep -a '"id":"100300"' /var/ossec/logs/alerts/alerts.json | tail -n 1 | jq '{ts: .timestamp, rule: .rule.id, lvl: .rule.level, desc: .rule.description}'
ls -lt /var/dfir_evidence/ | head -n 3
```

3. **Phần 3 (1 phút) — Khôi phục Mạng (`WIN10-VICTIM`):**

```powershell
powershell.exe -ExecutionPolicy Bypass -File C:\DFIR_Tools\dfir-unisolate.ps1
ping 8.8.8.8 -n 2
```

### 4.3. Phương án Dự phòng

Nếu môi trường trình chiếu không đủ tài nguyên chạy đồng thời 3 VM, trình bày trực tiếp bộ 4 sơ đồ tại [docs/diagrams/README.md](diagrams/README.md), chạy phân tích trên bộ bằng chứng đã lưu bằng `python docs/scripts/eval_metrics.py`, và trình chiếu bản ghi màn hình đã chuẩn bị sẵn.
