# Báo cáo Nghiệm thu Mốc 4 (Milestone 4): Tích hợp pfSense VLAN, SPAN Port & Suricata NIDS

## 1. Thông tin Chung & Kiến trúc Hạ tầng 3 VM

- **Phạm vi nghiệm thu:** Chuyển đổi hạ tầng AutoDFIR-SOAR từ Bootstrap Mode (`192.168.56.x`) sang mô hình phân vùng VLAN qua **pfSense CE 2.7.2**, cấu hình **Bridge/SPAN Port** nhân bản lưu lượng từ `LAN_VLAN10` sang **Suricata `8.0.8 RELEASE`** trên `Ubuntu-Wazuh-SOC`, và tích hợp `/var/log/suricata/eve.json` vào **Wazuh `4.14`**.
- **Trạng thái nghiệm thu:** Đạt toàn bộ 6/6 tiêu chí kiểm thử thực tế trên Lab VirtualBox (khớp **12/12** cảnh báo giữa Suricata `eve.json` và Wazuh `alerts.json`).

### 1.1. Quy hoạch Giao diện Mạng & Phân tách Lưu lượng

| Máy ảo | Giao diện | Kết nối VirtualBox | Địa chỉ IP / Cấu hình | Vai trò |
| :--- | :--- | :--- | :--- | :--- |
| **`pfSense-FW`** | `em0` (WAN) | NAT | DHCP | Đường ra Internet cho các VLAN qua pfSense |
| **`pfSense-FW`** | `em1` (LAN) | Internal `LAN_VLAN10` (`Allow All`) | `192.168.10.1/24` | Gateway cho phân vùng Victim; Member của Bridge SPAN |
| **`pfSense-FW`** | `em2` (OPT1) | Internal `SOC_VLAN99` (`Allow All`) | `192.168.99.1/24` | Gateway cho phân vùng SOC/DFIR |
| **`pfSense-FW`** | `em3` (OPT2) | Internal `SPAN_LINK` (`Allow All`) | No IP | Span Port nhân bản lưu lượng từ `em1` sang SOC |
| **`Ubuntu-Wazuh-SOC`** | `enp0s3` (`soc_vlan99`) | Internal `SOC_VLAN99` (`Allow All`) | `192.168.99.10/24` (gw `192.168.99.1`) | Kênh nhận log Wazuh (`1514`/`1515`), DFIR Upload (`8000`) & Internet |
| **`Ubuntu-Wazuh-SOC`** | `enp0s8` (`span_link`) | Internal `SPAN_LINK` (`Allow All`) | No IP, MAC `08:00:27:86:4d:62`, `UP`, `PROMISC`, `TSO/GRO/LRO off` | Card bắt gói thụ động cho Suricata `af-packet` (quản lý bởi `span-nic-setup.service`) |
| **`Ubuntu-Wazuh-SOC`** | `enp0s9` (`oobm_hostonly`) | Host-Only Adapter | `192.168.56.10/24` (No gateway) | Kênh quản trị Out-of-Band (SSH/SCP/Wazuh Dashboard từ Windows Host) |
| **`WIN10-VICTIM`** | `Ethernet` | Internal `LAN_VLAN10` (`Allow All`) | `192.168.10.10/24` (gw `192.168.10.1`) | Endpoint bị giám sát (Sysmon64 + Wazuh Agent `001` `v4.14.11`, đã tắt Adapter 2 cũ) |

### 1.2. Kiểm chứng Phân tách Tường lửa & Tài nguyên Vận hành

- **Kiểm chứng từ `WIN10-VICTIM` (`192.168.10.10`) tới `Ubuntu-Wazuh-SOC` (`192.168.99.10`):**
  - Cổng `1514` (Wazuh Agent) và `8000` (DFIR Receiver): `TcpTestSucceeded : True`.
  - Cổng `22` (SSH) và `443` (Wazuh Dashboard): `TcpTestSucceeded : False`.
  - Trên `Ubuntu-Wazuh-SOC`, dịch vụ `ufw` giữ ở trạng thái `inactive` để tránh xung đột với đường quản trị OOBM (`192.168.56.10`); toàn bộ kiểm soát truy cập liên VLAN do firewall pfSense đảm nhiệm.
- **Tài nguyên `Ubuntu-Wazuh-SOC` khi chạy đồng thời Wazuh All-in-One + DFIR Receiver + Suricata 8.0.8:**
  - RAM: `5.8 GiB` total (`3.0 GiB` used, `2.8 GiB` available); Swap bổ sung: `2.0 GiB` (`/swapfile` khai báo bền vững trong `/etc/fstab`, `12 KiB` used).
  - Đĩa `/dev/sda2`: `59 GB` total, `24 GB` used (`43%`), còn trống `32 GB`.
  - Suricata (`PID 7985`): tiêu thụ `449.6M` RAM (`peak 449.9M`), chạy `--af-packet` với `4` worker threads (`W: 4 FM: 1 FR: 1`), nạp thành công **53.703 rules** (`0 failed`, `0 skipped`).

---

## 2. Bảng Đối chiếu 6 Tiêu chí Nghiệm thu Mốc 4

| STT | Tiêu chí Nghiệm thu | Kết quả | Bằng chứng Đối chiếu (`m4_evidence/`) |
| :--- | :--- | :--- | :--- |
| 1 | Hạ tầng 3 NIC khóa theo MAC trên `Ubuntu-Wazuh-SOC` (`enp0s3`, `enp0s8`, `enp0s9`) và `span-nic-setup.service` (`UP`, `PROMISC`, `TSO/GRO/LRO off`) hoạt động ổn định | Đạt | [01_network_span.txt](../m4_evidence/01_network_span.txt) |
| 2 | Phân tách Firewall pfSense giữa `LAN_VLAN10` và `SOC_VLAN99` (`1514`/`8000` thông; `22`/`443` bị chặn) và Wazuh Agent `001` (`WIN10-VICTIM`) kết nối `Active` | Đạt | [02_services_agent.txt](../m4_evidence/02_services_agent.txt) |
| 3 | Dịch vụ `wazuh-manager`, `dfir-receiver` và `suricata` (`8.0.8 RELEASE`, `--af-packet`) chạy đồng thời ổn định trên `Ubuntu-Wazuh-SOC` có Swap `2.0 GiB` | Đạt | [02_services_agent.txt](../m4_evidence/02_services_agent.txt), [03_suricata_status.txt](../m4_evidence/03_suricata_status.txt) |
| 4 | Suricata nạp đầy đủ bộ ET Open + `local.rules` (**53.703 rules**, `0 failed`, `0 skipped`), bắt gói thụ động qua `enp0s8` và ghi nhận log cảnh báo JSON tại `eve.json` | Đạt | [03_suricata_status.txt](../m4_evidence/03_suricata_status.txt), [04_suricata_eve_alerts.jsonl](../m4_evidence/04_suricata_eve_alerts.jsonl) |
| 5 | Wazuh Manager đọc `/var/log/suricata/eve.json` (`log_format: json`) và chuyển hóa thành công **12/12 cảnh báo** sang `/var/ossec/logs/alerts/alerts.json` (Rule `86601`) | Đạt | [04_suricata_eve_alerts.jsonl](../m4_evidence/04_suricata_eve_alerts.jsonl), [05_wazuh_suricata_alerts.jsonl](../m4_evidence/05_wazuh_suricata_alerts.jsonl) |
| 6 | Đồng bộ mã nguồn cấu hình & script trong repository (đồng bộ `$SocServerIp` -> `192.168.99.10`, loại bỏ file tạm và ẩn IP WAN public) | Đạt | [dfir-triage.ps1](../endpoint-dfir/scripts/dfir-triage.ps1), [local.rules](../suricata-rules/local.rules) |

---

## 3. Kết quả Kiểm thử NIDS -> SIEM & Ánh xạ MITRE ATT&CK

Trong phiên kiểm thử lúc `2026-12-08T20:19:54Z` – `2026-12-08T20:22:37Z`, Suricata trên giao diện `enp0s8` ghi nhận **12 bản ghi alert** trong `eve.json`, và Wazuh Manager ingest toàn bộ **12/12 bản ghi** thành sự kiện Rule ID `86601` (`level: 3`, `groups: ["ids", "suricata"]`) với độ trễ từ `0.15s` đến `0.87s`.

### 3.1. Bảng Ánh xạ MITRE ATT&CK cho 5 SID Mục tiêu Kiểm thử

| SID | Số lần | Tên Signature | Kỹ thuật / Chiến thuật MITRE ATT&CK | Kịch bản Kích hoạt Thực tế | Luồng Mạng Ghi nhận (`m4_evidence`) |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `2008983` | 2 | `ET USER_AGENTS Suspicious User Agent (BlackSun)` | `T1071.001` (Application Layer Protocol: Web Protocols) | HTTP GET từ `WIN10-VICTIM` tới `example.com` với header `User-Agent: BlackSun` | `192.168.10.10:50118 -> 172.66.147.243:80` |
| `2024364` | 2 | `ET SCAN Possible Nmap User-Agent Observed` | `T1595.002` (Active Scanning: Vulnerability Scanning) | HTTP GET với `User-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)` | `192.168.10.10:50121 -> 172.66.147.243:80` |
| `9000001` | 1 | `AutoDFIR NIDS: Suspicious Unix Root UID Output Over HTTP` | `T1059` (Command and Scripting Interpreter) | `curl.exe` truy cập `http://httpbin.org/get?res=uid=0(root)` để server `$EXTERNAL_NET` phản hồi chuỗi `uid=0(root)` | `54.172.45.38:80 -> 192.168.10.10:50140` |
| `9000002` | 1 | `AutoDFIR NIDS: PowerShell HTTP User-Agent Outbound Request` | `T1059.001` / `TA0002` (Execution — PowerShell) | Chạy `Invoke-WebRequest` từ `WIN10-VICTIM` tạo header `WindowsPowerShell/5.1.19041.3803` | `192.168.10.10:50141 -> 172.66.147.243:80` |
| `9000003` | 1 | `AutoDFIR NIDS: Potential Internal TCP SYN Port Scan` | `T1046` / `TA0007` (Discovery — Network Service Discovery) | Gửi 30 kết nối TCP SYN bất đồng bộ từ `WIN10-VICTIM` tới dải cổng của `192.168.99.10` (vượt ngưỡng `20` gói / `10s`) | `192.168.10.10:50157 -> 192.168.99.10:3016` |

### 3.2. Các Signature ET Open Bổ trợ Ghi nhận Song song (5/12 bản ghi còn lại)

Ngoài 7 lượt khớp của 5 SID mục tiêu trên, bộ rules ET Open còn ghi nhận đồng thời 4 signature bổ trợ trên chính luồng lưu lượng kiểm thử (cộng dồn đủ **12/12** cảnh báo):

| SID | Số lần | Tên Signature | Ngữ cảnh Ghi nhận |
| :--- | :---: | :--- | :--- |
| `2100498` | 2 | `GPL ATTACK_RESPONSE id check returned root` | Bắt song song cả chiều request (`to_server`) và response (`to_client`) trên luồng `httpbin.org/get?res=uid=0(root)` |
| `2033355` | 1 | `ET INFO Windows Powershell User-Agent Usage` | Bắt song song cùng `9000002` trên luồng `Invoke-WebRequest` |
| `2071744` | 1 | `ET INFO Observed WindowsPowerShell/5.1 User Agent Usage` | Bắt song song phiên bản `WindowsPowerShell/5.1` trên luồng `Invoke-WebRequest` |
| `2047866` | 1 | `ET INFO Observed Google DNS over HTTPS Domain (dns .google in TLS SNI)` | Lưu lượng nền TLS 1.3 tới `8.8.8.8:443` (ghi nhận đầy đủ metadata `SNI`, `JA3`, `JA3S`, `JA4` làm dữ liệu cho Mốc 5) |

---

## 4. Trích đoạn Bằng chứng Kỹ thuật Rút gọn

### 4.1. Trạng thái SPAN Port & Offload trên `Ubuntu-Wazuh-SOC` (`01_network_span.txt`)

```text
3: enp0s8: <BROADCAST,MULTICAST,PROMISC,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000
    link/ether 08:00:27:86:4d:62 brd ff:ff:ff:ff:ff:ff
tcp-segmentation-offload: off
generic-receive-offload: off
large-receive-offload: off [fixed]
Active: active (exited) since Tue 2026-12-08 18:53:22 UTC; 1h 21min ago
```

### 4.2. Trạng thái Biên dịch Ruleset & Engine Suricata (`03_suricata_status.txt`)

```text
This is Suricata version 8.0.8 RELEASE
└─7985 /usr/bin/suricata --af-packet -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid --user suricata --group suricata
[7985 - Suricata-Main] 2026-12-08 20:00:10 Info: detect: 2 rule files processed. 53703 rules successfully loaded, 0 rules failed, 0 rules skipped
[7985 - Suricata-Main] 2026-12-08 20:00:12 Info: runmodes: enp0s8: creating 4 threads
[7985 - Suricata-Main] 2026-12-08 20:00:12 Notice: threads: Threads created -> W: 4 FM: 1 FR: 1   Engine started.
```

### 4.3. Trích đoạn Alert `eve.json` -> Wazuh `alerts.json` (Đã ẩn IP WAN Public)

- **Custom Rule `9000001` trên `eve.json` (`04_suricata_eve_alerts.jsonl`, dòng 8):**

```json
{
  "timestamp": "2026-12-08T20:22:37.080057+0000",
  "in_iface": "enp0s8",
  "event_type": "alert",
  "src_ip": "54.172.45.38",
  "src_port": 80,
  "dest_ip": "192.168.10.10",
  "dest_port": 50140,
  "proto": "TCP",
  "direction": "to_client",
  "alert": {
    "signature_id": 9000001,
    "signature": "AutoDFIR NIDS: Suspicious Unix Root UID Output Over HTTP",
    "metadata": { "mitre_technique_id": ["T1059"] }
  },
  "http": {
    "hostname": "httpbin.org",
    "url": "/get?res=uid=0(root)",
    "status": 200,
    "http_response_body_printable": "{\n  \"args\": {\n    \"res\": \"uid=0(root)\"\n  },\n  \"origin\": \"<REDACTED_WAN_IP>\"\n}\n"
  }
}
```

- **Custom Rule `9000003` được Wazuh nạp thành công (`05_wazuh_suricata_alerts.jsonl`, dòng 9):**

```json
{
  "timestamp": "2026-12-08T20:22:37.467+0000",
  "rule": {
    "level": 3,
    "description": "Suricata: Alert - AutoDFIR NIDS: Potential Internal TCP SYN Port Scan",
    "id": "86601",
    "groups": ["ids", "suricata"]
  },
  "agent": { "id": "000", "name": "Ubuntu-Wazuh-SOC" },
  "data": {
    "in_iface": "enp0s8",
    "src_ip": "192.168.10.10",
    "src_port": "50157",
    "dest_ip": "192.168.99.10",
    "dest_port": "3016",
    "alert": {
      "signature_id": "9000003",
      "signature": "AutoDFIR NIDS: Potential Internal TCP SYN Port Scan",
      "metadata": {
        "mitre_tactic_id": ["TA0007"],
        "mitre_technique_id": ["T1046"]
      }
    }
  },
  "location": "/var/log/suricata/eve.json"
}
```

---

## 5. Sự cố Thực tế & Phương án Xử lý

| STT | Hiện tượng / Sự cố Gặp phải | Nguyên nhân Gốc | Phương án Xử lý & Kết quả |
| :--- | :--- | :--- | :--- |
| 1 | `wazuh-agent` báo lỗi phân tích XML sau khi sửa `ossec.conf` bằng PowerShell 5.1 | `Set-Content -Encoding UTF8` trên Windows PowerShell 5.1 tự chèn UTF-8 BOM khiến parser XML của Wazuh Agent từ chối tệp | Ghi lại `ossec.conf` bằng `-Encoding ASCII` (không BOM); dịch vụ `WazuhSvc` khởi động sạch và kết nối `192.168.99.10:1514` thành công |
| 2 | Lỗi kết nối socket `wazuh-db` sau khi chuyển đổi mạng nóng trên `Ubuntu-Wazuh-SOC` | Thay đổi giao diện và định tuyến khi các daemon Wazuh đang giữ socket cũ | Khởi động lại toàn bộ `wazuh-manager` (`sudo systemctl restart wazuh-manager`); kiểm tra đủ các daemon `running` và Agent `001` lên `Active` |
| 3 | Nguy cơ OOM-Killer trên VM `5.8 GiB` RAM / `Swap 0B` khi nạp 53.703 rules ET Open cùng Wazuh All-in-One + FastAPI | Cấu hình mặc định của Suricata kết hợp tập luật lớn tiêu tốn nhiều bộ nhớ khi biên dịch MPM | Tạo thêm Swap `2.0 GiB` (`/swapfile` lưu trong `/etc/fstab`) và cấu hình `detect.profile: low` trong `suricata.yaml`; Suricata chạy ổn định ở `449.6M` RAM |
| 4 | Suricata báo `Error: threads: thread "W#01-eth0" failed to start: flags 0422` khi chạy lần đầu | Phần `af-packet` mặc định trong `suricata.yaml` vẫn trỏ vào `eth0` không tồn tại trên Ubuntu 24.04 (`enp0s8`) | Chỉnh `af-packet` trỏ đúng `interface: enp0s8`, `cluster-id: 99`, `cluster-type: cluster_flow`, `defrag: yes`, `checksum-checks: no`, `default-packet-size: 1514`, `stream.checksum-validation: no` |
| 5 | `testmynids.org` không trả về chuỗi `uid=0(root)` để kiểm thử `SID 9000001` | Tên miền `testmynids.org` hiện đã trở thành parked domain trả HTML quảng cáo | Thay bằng kịch bản chuẩn kiểm soát được: `httpbin.org/get?res=uid=0(root)` từ `$EXTERNAL_NET` (`SID 9000001`), User-Agent `BlackSun` / `Nmap` (`2008983`, `2024364`), `Invoke-WebRequest` (`9000002`), và 30 TCP SYN bất đồng bộ sang `192.168.99.10` (`9000003`) |
| 6 | Lệnh `jq` thông thường báo lỗi khi đọc `/var/ossec/logs/alerts/alerts.json` | Có 1 dòng log cũ tại vị trí dòng 2875 bị lỗi cú pháp JSON (tồn dư từ các lượt thử nghiệm trước) | Dùng `jq -R -c 'fromjson? \| ...'` để bỏ qua an toàn dòng hỏng và đối chiếu được chính xác **12/12** cảnh báo khớp với `eve.json` |

---

## 6. Kiểm toán & Đồng bộ Mã nguồn Repository

- Đã cập nhật `$SocServerIp = "192.168.99.10"` trong [dfir-triage.ps1](../endpoint-dfir/scripts/dfir-triage.ps1) để đồng bộ hoàn toàn với máy ảo `WIN10-VICTIM` (không còn tham chiếu `192.168.56.10` trong kịch bản Active Response).
- Xác nhận [local.rules](../suricata-rules/local.rules) (`863 bytes`), [span-nic-setup.service](../dfir-server/span-nic-setup.service) và [ossec-suricata-localfile.xml](../wazuh-configs/ossec-suricata-localfile.xml) khớp hoàn toàn với tệp triển khai thực tế trên `Ubuntu-Wazuh-SOC`.
- Đã xóa tệp `suricata.yaml` tạm ở thư mục gốc repository; toàn bộ bằng chứng Mốc 4 được lưu trong thư mục `m4_evidence/` và đã ẩn địa chỉ IP WAN public (`<REDACTED_WAN_IP>`) ở cả chuỗi văn bản thuần và chuỗi mã hóa Base64 `http_response_body`.

---

## 7. Bảng Kiểm Chốt Mốc 4 (Pre-Snapshot Checklist)

Thực hiện lần lượt các bước dọn dẹp và chụp Snapshot cố định hạ tầng trước khi chuyển sang **Mốc 5 (Custom Suricata Rules, Cross-Correlation & Atomic Red Team)**:

| Thứ tự | Máy thực hiện | Thao tác / Lệnh kiểm tra | Tiêu chí Hoàn tất |
| :---: | :--- | :--- | :--- |
| 1 | **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** | `sudo rm -f /tmp/span-nic-setup.service /tmp/suricata_local.rules /tmp/ossec-suricata-localfile.xml && systemctl is-active wazuh-manager dfir-receiver suricata span-nic-setup` | Xóa sạch tệp tạm trong `/tmp/`; cả 4 service trả về `active` |
| 2 | **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** | `sudo poweroff` | Tắt gọn máy ảo Ubuntu trước khi chụp Snapshot |
| 3 | **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`** | `netsh advfirewall show allprofiles` -> kiểm tra `BlockInbound,AllowOutbound`; kiểm tra `(Get-Service WazuhSvc).Status`; sau đó `shutdown /s /t 0` | Firewall ở trạng thái bình thường, `WazuhSvc` chạy tốt, tắt gọn VM |
| 4 | **`[Máy ảo pfSense - VirtualBox Console]`** | Chọn menu `6) Halt system` -> xác nhận `y` | Tắt gọn `pfSense-FW` |
| 5 | **`[Máy Host - Windows]`** | Trong Oracle VirtualBox Manager, lần lượt chụp Snapshot cho cả 3 VM đang `Powered Off` | Đủ 3 Snapshot đồng bộ:<br>- `pfSense-FW`: **`pfSense_M4_VLAN_SPAN_Ready`**<br>- `Ubuntu-Wazuh-SOC`: **`Wazuh_M4_Suricata_Ready`**<br>- `WIN10-VICTIM`: **`Win10_M4_VLAN10_Ready`** |
