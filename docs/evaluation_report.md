# Báo cáo Đánh giá Thực nghiệm Toàn diện (AutoDFIR-SOAR)

Tài liệu này tổng hợp toàn bộ kết quả kiểm chứng thực tế của nền tảng **AutoDFIR-SOAR** trên hạ tầng Lab 3 máy ảo (`pfSense CE 2.7.2`, `Ubuntu-Wazuh-SOC`, `WIN10-VICTIM`), bao gồm bằng chứng phân tách mạng VLAN/SPAN ([evidence/network_span/](../evidence/network_span/)) và bộ dữ liệu đánh giá định lượng 3 tầng ([evidence/evaluation/](../evidence/evaluation/)).

---

## 1. Tóm tắt Kết quả Kiểm chứng Toàn hệ thống

| Giai đoạn Kiểm thử | Phạm vi & Thời lượng | Kết quả Cốt lõi Đã xác thực | Bộ Bằng chứng |
| :--- | :--- | :--- | :--- |
| **GĐ 1: Smoke Test Active Response** | Luồng SOAR -> `procdump64` -> YARA -> Telegram (`Rule 100100`, `PID 9432`) | Đạt **5/5** tiêu chí: cô lập chọn lọc giữ cổng `8000`, `proc_9432.dmp` trong gói `.zip` (~`81.5 MB`), `SHA-256 VERIFIED`, YARA khớp `AutoDFIR_Smoke_Test_Marker`, Telegram `"ok": true` | [smoke_test / test_methodology](test_methodology.md) |
| **GĐ 2: Phân tách VLAN, SPAN & NIDS -> SIEM** | `pfSense` ACL + `SPAN_LINK` + `Suricata 8.0.8` + `Wazuh 4.14` | Đạt **6/6** tiêu chí: ACL (`1514`/`8000` `True`; `22`/`443` `False`), nạp `53.703` rules (`0 failed`), khớp **12/12** cảnh báo `eve.json` -> `alerts.json` | [evidence/network_span/](../evidence/network_span/) |
| **GĐ 3: Đánh giá Định lượng Đa tầng** | `49 phút 19s` liên tục (`6` kịch bản tấn công + `10` vòng Benign) | Detection Rate **`6/6 = 100%`**, giảm **`24.4%`** nhiễu NIDS (`100219`), NIDS FPR **`0%`**, False Containment **`0%`**, Containment Precision **`2/2 = 100%`**, `Alert -> Custody` TB **`23.83 s`**, `2/2 SHA-256 VERIFIED` | [evidence/evaluation/](../evidence/evaluation/) |

---

## 2. Kết quả Kiểm chứng Phân tách VLAN, SPAN Port & NIDS -> SIEM (`evidence/network_span/`)

### 2.1. Phân tách Mạng pfSense & Trạng thái SPAN (`01_network_span.txt`, `02_services_agent.txt`, `03_suricata_status.txt`)

- **Kiểm chứng Firewall ACL từ `WIN10-VICTIM` (`192.168.10.10`) tới `192.168.99.10`:**
  - Cổng `1514` (Wazuh Agent) và `8000` (DFIR Receiver): `TcpTestSucceeded : True`.
  - Cổng `22` (SSH) và `443` (Wazuh Dashboard): `TcpTestSucceeded : False`.
  - Dịch vụ `ufw` trên `Ubuntu-Wazuh-SOC` giữ ở trạng thái `inactive` để bảo toàn kênh OOBM `192.168.56.10`; toàn bộ phân tách liên VLAN do pfSense đảm nhiệm.
- **SPAN Interface (`enp0s8`) & Suricata `8.0.8 RELEASE`:**
  - `span-nic-setup.service` duy trì `enp0s8` ở trạng thái `UP`, `PROMISC`, tắt `TSO`/`GRO`/`LRO`.
  - Suricata chạy `--af-packet` (`4` worker threads: `W: 4 FM: 1 FR: 1`), nạp thành công **53.703 rules** (`0 failed`, `0 skipped`), ghi `eve.json` và chuyển hóa **12/12 cảnh báo** sang Wazuh `alerts.json` (Rule `86601`) với độ trễ `0.15s – 0.87s`.

### 2.2. Bảng Ánh xạ 5 SID Kiểm thử GĐ 2 & 4 Signature ET Open Bổ trợ

| SID | Số lần | Tên Signature | MITRE ATT&CK | Ngữ cảnh & Luồng Mạng Ghi nhận |
| :--- | :---: | :--- | :---: | :--- |
| `2008983` | `2` | `ET USER_AGENTS Suspicious User Agent (BlackSun)` | `T1071.001` | HTTP GET tới `example.com` với `User-Agent: BlackSun` (`192.168.10.10 -> 172.66.147.243:80`) |
| `2024364` | `2` | `ET SCAN Possible Nmap User-Agent Observed` | `T1595.002` | HTTP GET với `User-Agent` Nmap Scripting Engine (`192.168.10.10 -> 172.66.147.243:80`) |
| `9000001` | `1` | `AutoDFIR NIDS: Suspicious Unix Root UID Output Over HTTP` | `T1059` | `httpbin.org/get?res=uid=0(root)` phản hồi từ `$EXTERNAL_NET` (`54.172.45.38:80 -> 192.168.10.10`) |
| `9000002` | `1` | `AutoDFIR NIDS: PowerShell HTTP User-Agent Outbound Request` | `T1059.001` | `Invoke-WebRequest` từ `WIN10-VICTIM` (`WindowsPowerShell/5.1`) |
| `9000003` | `1` | `AutoDFIR NIDS: Potential Internal TCP SYN Port Scan` | `T1046` | 30 kết nối TCP SYN bất đồng bộ tới dải cổng `192.168.99.10` (vượt ngưỡng `20` gói / `10s`) |
| `2100498` | `2` | `GPL ATTACK_RESPONSE id check returned root` | — | ET Open bắt song song 2 chiều request/response của luồng `httpbin.org` |
| `2033355` / `2071744` | `2` | `ET INFO Windows Powershell` / `WindowsPowerShell/5.1 User Agent` | — | ET Open bắt song song trên luồng `Invoke-WebRequest` (cơ sở thiết kế bộ lọc `100219`) |
| `2047866` | `1` | `ET INFO Observed Google DNS over HTTPS Domain` | — | Lưu lượng nền TLS 1.3 tới `8.8.8.8:443` (ghi nhận `SNI`, `JA3`, `JA3S`, `JA4`) |

---

## 3. Kết quả Đánh giá Định lượng Đa tầng (`evidence/evaluation/`)

### 3.1. Phân tách Cửa sổ Thời gian Thực nghiệm (UTC)

Toàn bộ phiên thu thập kéo dài `49 phút 19 giây` (`2026-12-13T09:39:35Z` – `10:28:54Z`), phân tách rạch ròi 3 pha theo [resources_m5.txt](../evidence/evaluation/resources_m5.txt):

| Pha | Khung giờ (UTC) | Thời lượng | Suricata Alerts (`eve_m5`) | Wazuh Alerts (`wazuh_m5`) | Ghi chú chính |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Pha 0: Cài đặt Atomic Red Team** | `09:39:35` – `09:44:30` | `~5 phút` | `1` (`9000003`) | `235` (`92203`: 211, `92213`: 19, `92201`: 2...) | Nhiễu cài đặt khi `Install-AtomicRedTeam` tải gói GitHub/NuGet |
| **Pha 1: 6 Kịch bản Tấn công** | `09:47:59` – `10:15:45` | `~28 phút` | `40` (`25` Custom, `15` ET Open) | `95` (gồm `100100`, `100300`) | Toàn bộ 6 kịch bản đều phát hiện đúng |
| **Pha 2: Benign Baseline** | `10:15:45` – `10:28:54` | `13 phút 09s` (`10` vòng) | **`0`** | `16` (`10`x `100101` lvl 7; `6` log `sudo` agent `000`) | **`0` cảnh báo NIDS, `0` tương quan, `0` cô lập nhầm** |
| **Tổng cộng** | `09:39:35` – `10:28:54` | `49 phút 19s` | **`41`** (`26` Custom, `15` ET Open) | **`346`** | `0` dòng JSON lỗi cú pháp ở cả 2 tệp |

### 3.2. Kết quả trên 6 Kịch bản Tấn công (Detection Rate = `6/6` = `100%`)

| Kịch bản | MITRE ATT&CK | Thời điểm (UTC) | Suricata SID khớp | Wazuh Rule khớp (Level) | Active Response | Kết quả |
| :--- | :---: | :---: | :--- | :--- | :---: | :---: |
| **KB 1: Hồi quy PowerShell Encoded** | `T1059.001` | `09:53:04` | — (Host-only) | `100100` (`lvl 12`, PID `5316`) | Có | **Đạt** |
| **KB 2: Cross-Correlation Network + Host** | `T1105`, `T1059.001` | `10:10:57` | `9000002`, `9000004`, `9000006` | `100201` (`6`), `100204` (`7`), `100202` (`8`) -> **`100300` (`lvl 12`, PID `1364`)** | Có | **Đạt** |
| **KB 3: TCP SYN Scan & SMB 445 Sweep** | `T1046`, `T1021.002` | `09:50:08`–`09:50:55` | `9000003` (4), `9000007` (4) | `100203` (`8`), `100207` (`8`) | Không (`0` cô lập nhầm) | **Đạt** |
| **KB 4: DNS Tunneling (Subdomain dài)** | `T1071.004` | `09:50:49`–`09:50:51` | `9000005` (1) | `100206` (`7`), `100102` (`7`, PID `872`) | Không (`0` cô lập nhầm) | **Đạt** |
| **KB 5: TLS trên Cổng phi tiêu chuẩn `4443`** | `T1573.002` | `09:51:18`–`09:51:19` | `9000008` (1, `app_proto: tls`) | `100208` (`7`), `100101` (`7`, PID `400`) | Không (`0` cô lập nhầm) | **Đạt** |
| **KB 6: Atomic Red Team Registry Run** | `T1547.001` | `09:47:59`–`09:48:04` | — (Host-only) | `100103` (`8`, PID `9364` & `4212`), `92302` (`6`), `92041` (`10`) | Không (`0` cô lập nhầm) | **Đạt** |

*(Kết hợp `SID 9000001` ở GĐ 2, hệ thống đã xác thực thực tế trọn vẹn `8/8` luật Suricata tự viết.)*

### 3.3. Phân bố Cảnh báo Wazuh Custom (`100xxx`) theo Pha

| Rule ID | Tầng | Level | Pha Attack (`< 10:15:45Z`) | Pha Benign (`>= 10:15:45Z`) | Vai trò trong Kiến trúc |
| :---: | :---: | :---: | :---: | :---: | :--- |
| `100100` | Tầng 1 (Host) | `12` | `1` | `0` | Kích hoạt AR trực tiếp với PowerShell mã hóa (`PID 5316`) |
| `100101` | Tầng 1 (Host) | `7` | `1` | `10` | Tín hiệu Host trung gian LOLBin tải/truyền mạng (`curl.exe`, ...) |
| `100102` | Tầng 1 (Host) | `7` | `2` | `0` | Tín hiệu Host trung gian kết nối mạng ra ngoài |
| `100103` | Tầng 1 (Host) | `8` | `4` | `0` | Tín hiệu Host ghi khóa Registry Run (`T1547.001`) |
| `100201`–`100208` | Tầng 2 (NIDS) | `6–8` | `26` | `0` | Chuẩn hóa `26/26` cảnh báo Suricata custom (`9000002–9000008`) |
| `100219` | Tầng 2 (Filter) | `0` | `(10 bị triệt)` | `0` | Triệt tiêu `2033355` (`5`) + `2071744` (`5`) trước khi ghi `alerts.json` |
| `100300` | Tầng 3 (Corr) | `12` | `1` | `0` | Kích hoạt AR tương quan chéo Host + NIDS (`PID 1364`) |

---

## 4. Đánh giá Lọc nhiễu (`100219`), Tương quan (`100300`) & Benign Baseline

- **Chuẩn hóa & Triệt nhiễu (`100219`):** Toàn bộ **`26/26` (`100%`)** cảnh báo Suricata custom được chuẩn hóa lên Wazuh. Đồng thời `eve_m5.jsonl` ghi nhận `5`x `2033355` + `5`x `2071744` = **`10` cảnh báo ET INFO trùng lặp**, và **`0/10`** lọt vào `wazuh_m5.jsonl` — đạt mức giảm **`24.4%`** tổng cảnh báo NIDS (`10/41`) và **`66.7%`** cảnh báo ET Open (`10/15`). *(Do Wazuh không ghi rule `level="0"` xuống `alerts.json`, [eval_metrics.py](scripts/eval_metrics.py) đo hiệu quả lọc bằng hiệu số giữa `eve_m5` và `wazuh_m5`.)*
- **Chứng minh giá trị kiến trúc 3 tầng trong Benign Baseline (`10` vòng, `13m09s`):**
  - **NIDS FPR = `0%`** (`0` cảnh báo trên `40` truy vấn DNS + `10` HTTP request `curl.exe`).
  - **False Containment Rate = `0%`** (`0` lần cô lập nhầm).
  - Trong 10 vòng hợp lệ, lệnh `"C:\Windows\system32\curl.exe" -s -o NUL http://example.com` tạo ra `10` cảnh báo `100101` (`level 7`). Nếu gắn Active Response thẳng vào tầng Host đơn lẻ sẽ gây `10/10` lần cô lập nhầm; nhờ cơ chế hội tụ với `autodfir_nids` trong cửa sổ `60s` của `100300`, hệ thống đạt **Containment Precision = `2/2 = 100%`**.

---

## 5. Độ trễ Đường ống, Phân rã MTTR & Chain of Custody

- **Độ trễ NIDS -> SIEM (`Suricata -> Wazuh`, `31` mẫu cùng đồng hồ Ubuntu):** `Min = 21 ms` | `Avg = 625 ms` | `Max = 1,659 ms`.
- **Phương pháp đo MTTR triệt tiêu lệch đồng hồ (Clock Skew):** Đồng hồ `WIN10-VICTIM` trễ hơn `Ubuntu-Wazuh-SOC` khoảng `~3.4 giây`. Để loại trừ sai lệch giữa 2 VM, từng giai đoạn được đo trên cùng đồng hồ nội bộ của từng máy (`MTTD + AR Dispatch` từ Sysmon EID 1 đến wrapper `dfir-triage.cmd` Rule `92052`; `netsh Allow` đến lệnh `netsh` Rule `92043` cuối cùng trên đồng hồ Win10; tổng `Alert -> Custody + YARA + Telegram` từ `timestamp` alert kích hoạt đến `received_utc` trên đồng hồ Ubuntu):

| Phiên | Rule | PID | MTTD + Dispatch (`Win10`) | `netsh` Allow Xong (`Win10`) | Alert -> Custody (`Ubuntu`) | DMP / ZIP (Files) | SHA-256 & Telegram |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Case 1** (`095329_2417fd`) | `100100` | `5316` | **`1.08 s`** | **`2.49 s`** *(cô lập xong `<= 2.76 s`)* | **`24.86 s`** | `221.28 MiB` / `78.80 MiB` (`29`) | `VERIFIED` / `sent` |
| **Case 2** (`101120_e6fef0`) | `100300` | `1364` | **`1.02 s`** | **`1.88 s`** *(cô lập xong `<= 2.22 s`)* | **`22.80 s`** | `227.74 MiB` / `81.46 MiB` (`29`) | `VERIFIED` / `sent` |
| **Trung bình** | — | — | **`1.05 s`** | **`~2.5 s`** | **`23.83 s`** | `224.51 MiB` / `80.13 MiB` | **`2/2` (`100%`)** |

- **Chain of Custody & YARA:**
  - Case 1 ([custody 095329](../evidence/evaluation/custody_Case_WIN10-VICTIM_20261213_095329_2417fd.json)): SHA-256 `b7800f9886bfd783672c0ac24ad93b2bb4bbea9dddb666021852b72c6f0b7471` (`VERIFIED`); `proc_5316.dmp` khớp `AutoDFIR_PowerShell_Obfuscation_Memory`, `AutoDFIR_Smoke_Test_Marker`.
  - Case 2 ([custody 101120](../evidence/evaluation/custody_Case_WIN10-VICTIM_20261213_101120_e6fef0.json)): SHA-256 `16cf554b9585adf2c29b3fe54803264f327f5f6601eb52244ac3af0a04cd9c30` (`VERIFIED`); `proc_1364.dmp` khớp `AutoDFIR_PowerShell_Obfuscation_Memory`, `AutoDFIR_Smoke_Test_Marker`; `alert.json` & `triage_summary.txt` khớp `AutoDFIR_Smoke_Test_Marker`.

---

## 6. Hiệu năng Tài nguyên Vận hành (`resources_m5.txt`)

| Thành phần (`Ubuntu-Wazuh-SOC`, cấu hình `5 GB RAM`) | Giá trị Thực đo sau `56 phút` Vận hành | Đánh giá |
| :--- | :--- | :--- |
| **RAM vật lý** | `3.0 GiB used` / `4.8 GiB total` (`1.8 GiB available`) | Còn dư `37.5%` RAM khả dụng; không xảy ra OOM-Killer |
| **Swap (`/swapfile`)** | `256 KiB used` / `2.0 GiB total` | Gần như không hoán trang ra đĩa |
| **Suricata `8.0.8` (`detect.profile: low`)** | `551.8 MiB` (đỉnh `552.0 MiB`), `9` tasks | Ổn định với `53.700+` rules trên `enp0s8` |
| **Ổ đĩa `/dev/sda2` & Dịch vụ** | `27 GB / 59 GB` (`47%`, trống `30 GB`); `5/5` services `active` | Đủ dung lượng lưu nhiều gói `.dmp` và `.zip` |

---

## 7. Vấn đề Kỹ thuật Đã Khắc phục & Đánh giá Hạn chế

### 7.1. Các Vấn đề Kỹ thuật Đã Xử lý

| STT | Hiện tượng | Nguyên nhân Gốc | Phương án Khắc phục |
| :---: | :--- | :--- | :--- |
| 1 | `wazuh-agent` báo lỗi XML sau khi sửa `ossec.conf` | `Set-Content -Encoding UTF8` trên PowerShell 5.1 tự chèn UTF-8 BOM | Ghi tệp bằng `-Encoding ASCII` không BOM |
| 2 | Suricata lỗi `af-packet` giao diện `eth0` hoặc OOM khi nạp 53k rules | Giao diện mặc định không khớp `enp0s8` và máy ảo chưa có Swap | Trỏ `interface: enp0s8`, tắt checksum offload, đặt `detect.profile: low`, thêm `/swapfile` `2.0 GiB` |
| 3 | `wazuh-analysisd -t` báo `ERROR (5107)` và rule `1002xx` không khớp | Thiếu `type="pcre2"` cho biểu thức `(...)` và đặt nhầm tiền tố `data.` trước `alert.signature_id` | Xóa tiền tố `data.`, thêm `type="pcre2"`, nạp sạch `8523` rules |
| 4 | `wazuh-manager.service` timeout khi khởi động ở `5 GB RAM` | Tranh chấp CPU lúc cold boot giữa `wazuh-indexer`, `suricata` và `wazuh-analysisd` vượt `90s` | Thêm systemd drop-in `TimeoutStartSec=300` |
| 5 | `100300` không nổ khi `100201` và `100103` xảy ra cách nhau `1s` | Từ Wazuh 3.11+, `if_matched_group` mặc định chỉ khớp trong cùng `agent.id` (`000` vs `001`) | Bổ sung `<global_frequency />` vào `100300` và `100301` |
| 6 | Lỗi parse `jq` ở dòng dở dang trong `alerts.json` / `eve.json` | Bản ghi log đang ghi dở từ các lượt kiểm thử cũ | Lọc bằng `jq -R -c 'fromjson? \| select(type=="object")'` |

### 7.2. Bốn Hạn chế Hiện tại & Hướng Tinh chỉnh Cho Giai đoạn 2

1. **Đồng bộ YARA & chuỗi CLR trong PowerShell dump:** Kết quả YARA trên Case 2 cho thấy phiên bản `rules.yar` nạp thực tế trên VM ở thời điểm test chưa kích hoạt `AutoDFIR_LOLBin_Staging_Memory`, đồng thời `AutoDFIR_PowerShell_Obfuscation_Memory` vẫn khớp `proc_1364.dmp` do `System.Management.Automation.dll` nạp sẵn các chuỗi phản chiếu nội bộ (`Invoke-Expression`, `AmsiUtils`, `Reflection.Assembly`) trong mọi tiến trình PowerShell. Cần kiểm tra đồng bộ file `.yar` trên server và bổ sung điều kiện ngữ cảnh chặt hơn ở Giai đoạn 2.
2. **Thu hẹp Rule `100101` ([local_rules.xml](../wazuh-configs/rules/local_rules.xml)):** Bắt mọi lệnh `curl.exe http://...` gây `10` cảnh báo `level 7` trong Benign Baseline; nên giới hạn chỉ bắt khi tải phần mở rộng thực thi/kịch bản hoặc kết nối trực tiếp IPv4 trần.
3. **Thu hẹp `SID 9000003` ([local.rules](../suricata-rules/local.rules)):** Đích `any any` khiến luật kích hoạt `1` lần khi `Install-AtomicRedTeam` tải nhiều kết nối HTTPS song song tới GitHub (`57.155.142.104:443`); nên thu hẹp đích về `$HOME_NET any` hoặc loại trừ cổng `80,443`.
4. **Dữ liệu chi tiết bổ sung:** Trường `tls.ja3`/`tls.ja4` của `SID 9000008` nằm trong bản ghi `event_type: "tls"` (`flow_id: 1741057216250921`) nên không đi theo file trích xuất chỉ lọc `event_type: "alert"`; ngoài ra bộ dữ liệu trên host không lưu kèm `triage_execution.log` gốc từ Windows nên MTTR nội bộ trên endpoint được xác minh qua cặp sự kiện Sysmon `92052`/`92043` thay vì tách riêng từng giây cho `ProcDump`, `Compress-Archive` và `HTTP Upload`.
