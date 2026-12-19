# Đặc tả Kiến trúc Bộ luật Phát hiện 3 Tầng & Tương quan Đa nguồn

Tài liệu này mô tả cấu trúc, đặc trưng kỹ thuật và cơ chế phối hợp giữa 3 tầng phát hiện của **AutoDFIR-SOAR**: luật NIDS mạng **Suricata 8.x** ([suricata-rules/local.rules](../suricata-rules/local.rules)), bộ luật SIEM 3 tầng **Wazuh 4.14** ([wazuh-configs/rules/local_rules.xml](../wazuh-configs/rules/local_rules.xml)) và bộ luật quét bộ nhớ **YARA** ([dfir-server/yara-rules/rules.yar](../dfir-server/yara-rules/rules.yar)).

---

## 1. Kiến trúc Phát hiện Đa tầng & Nguyên tắc Thiết kế

Toàn bộ bộ luật tuân thủ nguyên tắc **Behavioral-based Detection theo MITRE ATT&CK** — không hardcode địa chỉ IP tấn công hay tên tệp payload tĩnh. Kiến trúc 3 tầng được minh họa chi tiết tại [02_detection_correlation_pipeline.svg](diagrams/02_detection_correlation_pipeline.svg):

- **Tầng 1 (Host Sysmon):** Thu nhận các sự kiện Process Creation (Event ID 1) và Network Connection (Event ID 3) từ `WIN10-VICTIM` (`Agent 001`). Riêng hành vi PowerShell obfuscation/download cradle rõ ràng (`Rule 100100`, `level 12`) được phép kích hoạt ngay Active Response; các hành vi trung gian như LOLBin tải file, kết nối mạng hoặc chỉnh sửa Persistence (`100101–100103`, `level 7–8`) chỉ đánh dấu vào nhóm `autodfir_host_suspicious` để tránh cô lập nhầm.
- **Tầng 2 (NIDS Normalization & Noise Filtering):** Chuẩn hóa cảnh báo Suricata (`Agent 000`, parent `86601`) vào `100201–100209` (`level 6–8`, gắn MITRE ID và nhóm `autodfir_nids`), đồng thời dùng `Rule 100219` (`level 0`) triệt tiêu các signature thông tin ET Open trùng lặp trước khi ghi xuống `alerts.json`.
- **Tầng 3 (Cross-Correlation):** Hội tụ sự kiện giữa NIDS (`Agent 000`) và Endpoint (`Agent 001`) trong cửa sổ `60 giây` bằng `<global_frequency />`. Khi một tiến trình Windows phát sinh đồng thời hành vi nghi vấn ở cả mạng và máy chủ, `Rule 100300` (`level 12`) mới kích hoạt Active Response để cô lập và dump RAM đúng `PID` mục tiêu.

---

## 2. Đặc tả 8 Luật Hành vi Suricata 8.x (`suricata-rules/local.rules`)

Các luật được tối ưu cho engine Suricata 8.x bằng **Sticky Buffers** (`http.uri`, `http.host`, `http.user_agent`, `http.response_body`, `dns.query`), kiểm tra kích thước buffer (`bsize:3` cho `GET`), ràng buộc trạng thái kết nối (`flow:established,to_server` / `to_client`) và kiểm soát ngưỡng lặp (`threshold`) để tránh tràn nhật ký:

| SID | Giao thức & Chiều | Kỹ thuật MITRE | Điều kiện Kỹ thuật Chính | Vai trò & Kiểm soát False Positive |
| :---: | :--- | :---: | :--- | :--- |
| `9000001` | `http` (`$EXTERNAL_NET -> $HOME_NET`) | `T1059` | `flow:established,to_client; http.response_body; content:"uid=0(root)"` | Phát hiện máy chủ bên ngoài trả về đầu ra thực thi lệnh quyền `root` (dấu hiệu RCE / WebShell). |
| `9000002` | `http` (`$HOME_NET -> $EXTERNAL_NET`) | `T1059.001` (`TA0002`) | `http.user_agent; content:"WindowsPowerShell"` | Phát hiện tiến trình PowerShell mở yêu cầu HTTP ra ngoài (phổ biến ở download cradle). |
| `9000003` | `tcp` (`$HOME_NET -> $HOME_NET`) (`rev:2`) | `T1046` (`TA0007`) | `flags:S,CE; flow:stateless; threshold: type both, track by_src, count 20, seconds 10` | Bắt quét cổng TCP SYN nội bộ khi nguồn gửi từ `20` gói SYN trong `10s`; phạm vi `$HOME_NET` loại bỏ hoàn toàn cảnh báo giả với kết nối HTTPS song song ra ngoài. |
| `9000004` | `http` (`$HOME_NET -> $EXTERNAL_NET`) | `T1105` (`TA0011`) | `http.method` (`GET`, `bsize:3`), `http.uri` đuôi `.ps1/.bat/.vbs/.hta/.exe/.dll/.scr`, `http.user_agent` CLI/LOLBin | Bắt hành vi tải script/nhị phân qua công cụ dòng lệnh (`PowerShell`, `curl`, `CertUtil`, `BITS`, `MSHTA`, `Wget`); loại trừ trình duyệt chuẩn. |
| `9000005` | `dns` (`$HOME_NET -> any:53`) | `T1071.004` (`TA0011`) | `dns.query; pcre:"/^[A-Za-z0-9_-]{45,}\./"; threshold: limit 1/30s` | Bắt DNS Tunneling / exfiltration qua nhãn subdomain mã hóa dài `>= 45` ký tự trước dấu chấm đầu tiên. |
| `9000006` | `http` (`$HOME_NET -> $EXTERNAL_NET`) | `T1071.001` (`TA0011`) | `http.host; pcre:"/^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$/"` | Phát hiện truy cập HTTP trực tiếp tới địa chỉ IPv4 trần thay vì tên miền; tự động loại trừ lưu lượng nội bộ tới SOC nhờ `$EXTERNAL_NET`. |
| `9000007` | `tcp` (`$HOME_NET -> any:445`) | `T1021.002` (`TA0008`) | `flags:S,CE; threshold: type both, track by_src, count 10, seconds 10` | Phát hiện quét cổng SMB `445` (Lateral Movement); ngưỡng `10` gói / `10s` loại bỏ truy cập chia sẻ hợp lệ đơn lẻ. |
| `9000008` | `tls` (`$HOME_NET -> $EXTERNAL_NET ![443,8443,853,993,995,465,587]`) | `T1573.002` (`TA0011`) | Phiên TLS hướng ra cổng phi tiêu chuẩn, `threshold: limit 1/60s` | Phát hiện kênh C2 mã hóa TLS trên cổng lạ mà không cần giải mã SSL; loại trừ sẵn các cổng TLS tiêu chuẩn. |

---

## 3. Đặc tả 16 Luật Wazuh 3 Tầng (`wazuh-configs/rules/local_rules.xml`)

### 3.1. Tầng 1 — Luật Hành vi Host trên Sysmon (`100100–100103`)

| Rule ID | Level | Parent SID (Sysmon) | Điều kiện Nhận diện Chính | Nhóm & Hành động |
| :---: | :---: | :--- | :--- | :--- |
| `100100` | `12` | `61603, 92027, 92028, 92057, 92062` (EID 1) | `powershell.exe` / `pwsh.exe` kèm cờ ẩn/mã hóa (`-enc`, `-encodedcommand`, `-e `, `-w hidden`, `frombase64string`, `iex`, `downloadstring`) | `T1059.001` — Kích hoạt ngay Active Response |
| `100101` | `7` | `61603, 92027, 92028, 92032, 92062` (EID 1) | LOLBin (`powershell`, `pwsh`, `certutil`, `bitsadmin`, `curl`, `mshta`, `wscript`, `cscript`) kèm cờ staging (`Start-BitsTransfer`, `-urlcache`, `/transfer`, `mshta http`) hoặc `iwr`/`irm`/`curl`/`wget` truy cập IPv4 trần hay tải phần mở rộng `.ps1/.exe/.dll/.bat/.vbs/.hta/.scr` sau `http(s)://` | `T1105`, `autodfir_host_suspicious` (chờ tương quan; loại trừ `curl.exe http://example.com` sạch) |
| `100102` | `7` | `61605` (EID 3) | Tiến trình kịch bản/LOLBin tự mở kết nối (`initiated: true`), loại trừ loopback (`127.`, `::1`) và cổng SOC (`1514`, `1515`, `8000`) | `T1071.001`, `autodfir_host_suspicious` (chờ tương quan) |
| `100103` | `8` | `61603, 92027, 92028, 92031, 92032, 92062` (EID 1) | Ghi khóa `CurrentVersion\Run`, dump `SAM`/`SYSTEM`, `schtasks /create`, `nltest /domain_trusts`, `whoami /all` | `T1547.001`, `T1087`, `autodfir_host_suspicious` |

### 3.2. Tầng 2 — Chuẩn hóa Suricata & Lọc nhiễu (`100201–100209`, `100219`)

- **Chuẩn hóa (`100201–100209`):** Kế thừa `<if_sid>86601</if_sid>`, dùng `<field name="alert.signature_id" type="pcre2">` (không có tiền tố `data.` theo đúng cấu trúc JSON decoder của Wazuh) để nâng mức cảnh báo lên `6–8`, gắn MITRE ATT&CK ID và gom vào nhóm `autodfir_nids`. Ngoài `8` custom SID (`9000001–9000008`), luật `100205` (`level 8`) nâng cấp mọi cảnh báo ET Open mức `alert.severity = 1`.
- **Triệt tiêu nhiễu (`100219`, `level 0`):** Chặn ghi xuống `alerts.json` các cảnh báo thông tin ET Open trùng lặp (`2033355`, `2071744` — trùng với `9000002`, và `2047866` — Google DNS over HTTPS nền) để tránh nhiễu bộ đếm tương quan.

### 3.3. Tầng 3 — Tương quan Đa nguồn (`100300–100301`) & Cơ chế Bền vững

1. **Liên kết liên-Agent với `<global_frequency />`:** Trong Wazuh từ phiên bản 3.11+ trở lên, log Suricata `eve.json` đi vào Manager dưới `agent.id = 000` (không mang `processId` Windows), còn Sysmon đi từ `agent.id = 001` (`WIN10-VICTIM`). Mặc định `if_matched_group` chỉ xét trong cùng một `agent.id`, nên cả `100300` và `100301` phải khai báo `<global_frequency />` để liên kết chéo `Agent 000` và `Agent 001`.
2. **Tách 2 chiều tương quan (`100300` vs `100301`):**
   - `Rule 100300` (`level 12`, `frequency="2"`, `timeframe="60"`, `ignore="120"`): Kiểm tra sự kiện hiện tại là **Host Sysmon (`100101–100103`)** và trước đó trong `60s` có sự kiện nhóm `autodfir_nids`. Nhờ sự kiện cuối thuộc về `Agent 001`, cảnh báo `100300` mang đúng `agent.id = 001` và `win.eventdata.processId` để `procdump64.exe` dump chính xác tiến trình đó.
   - `Rule 100301` (`level 11`, `frequency="2"`, `timeframe="60"`, `ignore="60"`): Phủ chiều ngược lại (Host trước, NIDS sau), chỉ dùng để nâng cấp cảnh báo trên Wazuh Dashboard và tuyệt đối không gắn Active Response (tránh chạy script trên Manager `000`).
3. **Chống vòng lặp tự kích hoạt (Anti Self-Trigger Loop):** Khi `dfir-triage.ps1` chạy `HttpClient` upload `.zip` về `192.168.99.10:8000`, chính tiến trình PowerShell này tạo ra Sysmon EID 1 và EID 3. Vòng lặp bị chặn đồng thời tại 4 điểm: `100100` yêu cầu khoảng trắng sau `-e` (`-e\s+`, không khớp `-ExecutionPolicy`), `100101` đòi hỏi URL hoặc cmdlet tải file (`-File dfir-triage.ps1` không khớp), `100102` dùng `negate="yes"` loại trừ cổng `1514, 1515, 8000`, và `9000006` dùng `$EXTERNAL_NET` nên bỏ qua kết nối nội bộ tới `192.168.99.10`.
4. **Ranh giới mở rộng đa máy trạm:** `<global_frequency />` an toàn trong môi trường lab 1 máy nạn nhân nhưng không ràng buộc địa chỉ IP nguồn. Khi triển khai nhiều máy trạm, có nguy cơ ghép nhầm cảnh báo NIDS của Máy A với sự kiện Sysmon của Máy B trong cùng cửa sổ `60s`. Hướng nâng cấp cho môi trường sản xuất (Giai đoạn 2) là chuyển logic tương quan sang **Wazuh Indexer Alerting (OpenSearch Monitor)** hoặc **Shuffle SOAR** để đối khớp tường minh `data.src_ip == agent.ip`.

---

## 4. Đặc tả 4 Luật YARA (`dfir-server/yara-rules/rules.yar`)

DFIR Receiver quét các tệp `.dmp`, `alert.json` và `triage_summary.txt` bằng bộ luật dùng modifier `nocase ascii wide` (hỗ trợ chuẩn chuỗi UTF-16LE trong vùng nhớ .NET/CLR của PowerShell):

| Tên luật YARA | Mức độ & MITRE | Điều kiện Khớp | Mục đích Điều tra Pháp chứng |
| :--- | :--- | :--- | :--- |
| `AutoDFIR_PowerShell_Obfuscation_Memory` | `high` (`T1059.001`) | Tổ hợp cú pháp payload thực: reverse shell (`TCPClient(` + `.GetStream()` / `iex $data` / `2>&1 \| Out-String`), download cradle (`Net.WebClient` + `.DownloadString(` / `.DownloadData(`, hoặc `.DownloadString(` / `.DownloadData(` + `IEX (` / `IEX(`), hoặc AMSI bypass (`amsiInitFailed` + `NonPublic,Static`) | Loại bỏ toàn bộ chuỗi CLR mặc định của `System.Management.Automation.dll`; phát hiện chính xác hành vi payload PowerShell trong RAM (`0%` FP trên `clean_ps.dmp`). |
| `AutoDFIR_LOLBin_Staging_Memory` | `high` (`T1105`) | Cặp chỉ dấu staging + persistence/tải công cụ: (`certutil` + `-urlcache`), (`bitsadmin` + `/transfer`), (`REG ADD` + `CurrentVersion\Run`), hoặc `Invoke-WebRequest -Uri` / `Start-BitsTransfer -Source` / `.DownloadFile(` đi kèm `CurrentVersion\Run` / `schtasks /create` | Xác thực dấu vết staging/tải công cụ trong các ca kích hoạt từ tương quan `100300` (`0%` FP trên `clean_ps.dmp`). |
| `AutoDFIR_Credential_Discovery_Memory` | `critical` (`T1003`) | `any of ($m*) or ($n1 and ($n2 or $n3))` với `$m1–$m5` (`sekurlsa::`, `Invoke-Mimikatz`, `comsvcs.dll, MiniDump`, `reg save hklm\sam`, `reg save hklm\system`) và `$n1–$n3` (`ntds.dit` + `vssadmin`/`esentutl`) | Loại bỏ các chuỗi hệ thống gây khớp giả trên Windows 10 (`lsass.exe`, `MiniDumpWriteDump`, `comsvcs.dll,MiniDump`), đạt `0%` FP trên `clean_ps.dmp`. |
| `AutoDFIR_Smoke_Test_Marker` | `info` | Chuỗi `AUTODFIR_SMOKE_TEST_MARKER_2026` | Luật đối chứng an toàn xác nhận engine YARA đọc đúng vùng nhớ đã được giải mã trong RAM dump. |
