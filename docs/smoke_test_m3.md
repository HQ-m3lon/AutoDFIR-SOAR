# Hướng dẫn Triển khai & Kịch bản Smoke Test Mốc 3 (Bootstrap Mode)

Tài liệu này hướng dẫn triển khai đầy đủ luồng **Detection → Selective Containment → Live Memory & Artifact Acquisition → Chain of Custody & YARA Triage → Telegram Alert** trong môi trường Bootstrap (`192.168.56.10` / `192.168.56.20`).

> **Lưu ý chuyển mạng Mốc 4 (pfSense):** Khi chuyển sang VLAN pfSense ở Mốc 4, chỉ cần cập nhật IP `192.168.56.10` thành `192.168.99.10` tại biến `$SocServerIp` trong `endpoint-dfir/scripts/dfir-triage.ps1`, cấu hình `<address>` của Wazuh Agent và rule firewall cho dải `192.168.99.10` (nếu bật `ufw`).

---

## 1. Triển khai trên `Ubuntu-Wazuh-SOC` (`192.168.56.10`)

### 1.1. Copy mã nguồn từ máy thật (Windows Host) sang Ubuntu

Mở PowerShell tại `D:\AutoDFIR-SOAR` trên máy thật và chạy:

```powershell
scp wazuh-configs\rules\local_rules.xml socadmin@192.168.56.10:/tmp/local_rules.xml
scp wazuh-configs\ossec-active-response.xml socadmin@192.168.56.10:/tmp/ossec-active-response.xml
scp -r dfir-server socadmin@192.168.56.10:/tmp/dfir-server
```

### 1.2. Cài đặt Wazuh Rule & Active Response trên Ubuntu

SSH vào `socadmin@192.168.56.10` và triển khai cấu hình Wazuh:

```bash
# Backup cấu hình hiện có
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak.$(date +%F)
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak.$(date +%F)

# Cài custom rule 100100 (giữ hoặc ghép vào /var/ossec/etc/rules/local_rules.xml)
sudo cp /tmp/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo chown root:wazuh /var/ossec/etc/rules/local_rules.xml
sudo chmod 660 /var/ossec/etc/rules/local_rules.xml
```

Mở `/var/ossec/etc/ossec.conf` bằng `sudo nano /var/ossec/etc/ossec.conf` và chèn hai khối `<command>` và `<active-response>` từ `/tmp/ossec-active-response.xml` vào bên trong thẻ `<ossec_config>` (trước dòng `</ossec_config>` cuối file):

```xml
  <command>
    <name>autodfir-triage</name>
    <executable>dfir-triage.cmd</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>

  <active-response>
    <disabled>no</disabled>
    <command>autodfir-triage</command>
    <location>local</location>
    <rules_id>100100</rules_id>
    <timeout>0</timeout>
  </active-response>
```

### 1.3. Cài đặt DFIR Evidence Receiver Server (`/opt/dfir-server`)

```bash
sudo apt-get update
sudo apt-get install -y python3-venv python3-pip

sudo mkdir -p /opt/dfir-server /var/dfir_evidence
sudo cp -r /tmp/dfir-server/* /opt/dfir-server/
sudo cp /tmp/dfir-server/.env.example /opt/dfir-server/.env.example

# Tạo file .env thực tế (khớp đúng đường dẫn trên Ubuntu)
sudo cp /opt/dfir-server/.env.example /opt/dfir-server/.env
sudo chown -R socadmin:socadmin /opt/dfir-server /var/dfir_evidence
chmod 750 /var/dfir_evidence
```

Chỉnh sửa `/opt/dfir-server/.env` (tùy chọn điền `TELEGRAM_BOT_TOKEN` và `TELEGRAM_CHAT_ID`; nếu để trống, server vẫn hoạt động bình thường và in đầy đủ báo cáo ra console/file log):

```bash
nano /opt/dfir-server/.env
```

Tạo Python Virtual Environment và cài dependencies:

```bash
cd /opt/dfir-server
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

Nếu Ubuntu đang bật `ufw`, mở cổng `8000/tcp` cho mạng Host-Only:

```bash
sudo ufw status
# Nếu ufw active, mở cổng 8000 từ dải Bootstrap:
sudo ufw allow from 192.168.56.0/24 to any port 8000 proto tcp
```

Khởi chạy DFIR Receiver ở chế độ foreground để quan sát log trực tiếp trong lúc test:

```bash
cd /opt/dfir-server
/opt/dfir-server/venv/bin/python -m uvicorn dfir_receiver:app --host 0.0.0.0 --port 8000
```

*(Tùy chọn chạy nền sau khi test xong: dùng `nohup /opt/dfir-server/venv/bin/python -m uvicorn dfir_receiver:app --host 0.0.0.0 --port 8000 > /var/dfir_evidence/uvicorn.out 2>&1 &` hoặc tạo systemd unit).*

---

## 2. Triển khai trên `WIN10-VICTIM` (`192.168.56.20`)

Mở **PowerShell với quyền Administrator** trên `WIN10-VICTIM`:

1. Copy 2 file Active Response từ repo sang thư mục thực thi của Wazuh Agent:
   - `dfir-triage.cmd` -> `C:\Program Files (x86)\ossec-agent\active-response\bin\dfir-triage.cmd`
   - `dfir-triage.ps1` -> `C:\Program Files (x86)\ossec-agent\active-response\bin\dfir-triage.ps1`
2. Copy script khôi phục mạng:
   - `dfir-unisolate.ps1` -> `C:\DFIR_Tools\dfir-unisolate.ps1`
3. Kiểm tra lại các thành phần tiên quyết trên `WIN10-VICTIM`:

```powershell
Test-Path "C:\DFIR_Tools\procdump64.exe"
Test-Path "C:\DFIR_Staging"
Test-Path "C:\Program Files (x86)\ossec-agent\active-response\bin\dfir-triage.cmd"
Test-Path "C:\Program Files (x86)\ossec-agent\active-response\bin\dfir-triage.ps1"
```

4. Kiểm tra `C:\Program Files (x86)\ossec-agent\ossec.conf` bảo đảm khối `<active-response>` của Agent không bị đặt `<disabled>yes</disabled>`, sau đó khởi động lại Wazuh Agent:

```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc
```

---

## 3. Kiểm tra Cú pháp & Sức khỏe Hệ thống (Bắt buộc trước khi Test)

### 3.1. Kiểm tra cú pháp rule & config Wazuh trên `Ubuntu-Wazuh-SOC`

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

Tiêu chí đạt: lệnh kết thúc với exit code `0` và không báo lỗi parse XML/rule. Sau đó khởi động lại Manager:

```bash
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
```

### 3.2. Kiểm tra DFIR Receiver Health Endpoint

Từ `Ubuntu-Wazuh-SOC` (hoặc từ `WIN10-VICTIM` để kiểm chứng thông mạng cổng `8000` trước khi test):

```bash
curl -s http://192.168.56.10:8000/health | python3 -m json.tool
```

Trên `WIN10-VICTIM` (PowerShell):

```powershell
Invoke-RestMethod -Uri "http://192.168.56.10:8000/health"
```

Tiêu chí đạt:
- `"status": "ok"`
- `"evidence_dir_writable": true`
- `"yara_status": "loaded"`

---

## 4. Kịch bản Smoke Test An toàn End-to-End trên `WIN10-VICTIM`

Mở cửa sổ PowerShell thường (hoặc Administrator) trên `WIN10-VICTIM` và thực thi lệnh giả lập hành vi PowerShell mã hóa Base64 hoàn toàn vô hại sau:

- **Nội dung lệnh gốc trước khi mã hóa UTF-16LE Base64:**

```powershell
$AutoDfirMarker = "AUTODFIR_SMOKE_TEST_MARKER_2026"; Write-Output "Marker loaded in PID $PID"; Start-Sleep -Seconds 35
```

- **Lệnh chạy Smoke Test thực tế:**

```powershell
powershell.exe -NoProfile -EncodedCommand JABBAHUAdABvAEQAZgBpAHIATQBhAHIAawBlAHIAIAA9ACAAIgBBAFUAVABPAEQARgBJAFIAXwBTAE0ATwBLAEUAXwBUAEUAUwBUAF8ATQBBAFIASwBFAFIAXwAyADAAMgA2ACIAOwAgAFcAcgBpAHQAZQAtAE8AdQB0AHAAdQB0ACAAIgBNAGEAcgBrAGUAcgAgAGwAbwBhAGQAZQBkACAAaQBuACAAUABJAEQAIAAkAFAASQBEACIAOwAgAFMAdABhAHIAdAAtAFMAbABlAGUAcAAgAC0AUwBlAGMAbwBuAGQAcwAgADMANQA=
```

> **Ý nghĩa kiểm chứng:** Chuỗi `AUTODFIR_SMOKE_TEST_MARKER_2026` không xuất hiện dạng rõ trên command line hay trong `alert.json`, mà chỉ được giải mã vào bộ nhớ tiến trình PowerShell đang chạy (`Start-Sleep -Seconds 35` giữ tiến trình sống đủ lâu cho Wazuh phát hiện, kích hoạt Active Response và `procdump64.exe` dump RAM). Khi YARA báo khớp `AutoDFIR_Smoke_Test_Marker` trên file `proc_<PID>.dmp`, toàn bộ chuỗi phát hiện → dump RAM → kiểm toàn vẹn → quét YARA được chứng minh là hoạt động chính xác.

Ghi lại giá trị `PID` được in ra màn hình (`Marker loaded in PID <PID>`) để đối chiếu với tên file `.dmp` và báo cáo.

---

## 5. Checklist Xác minh Kết quả (5 Điểm)

1. **Rule `100100` nổ trên Wazuh:**
   - Kiểm tra trên Wazuh Dashboard (**Threat Hunting / Security Events**) hoặc trực tiếp trên Ubuntu:
     ```bash
     sudo grep -n '"100100"' /var/ossec/logs/alerts/alerts.json | tail -n 5
     ```
   - Xác nhận alert có `rule.id: "100100"`, `rule.level: 12`, `mitre.id: ["T1059.001"]`, và `data.win.eventdata.processId` khớp `<PID>` vừa chạy.

2. **`WIN10-VICTIM` bị cô lập mạng có chọn lọc (Selective Containment):**
   - Kiểm tra trên `WIN10-VICTIM`:
     ```powershell
     ping 8.8.8.8 -n 2
     Test-NetConnection -ComputerName 192.168.56.10 -Port 8000
     ```
   - Tiêu chí đạt: `ping 8.8.8.8` rớt/General failure, trong khi `TcpTestSucceeded` tới `192.168.56.10:8000` trả về `True` (và Agent vẫn giữ kết nối tới `1514`).

3. **Artifact và file `proc_<PID>.dmp` được tạo đầy đủ:**
   - Kiểm tra log thực thi cục bộ tại `C:\DFIR_Staging\triage_execution.log` và thư mục `C:\DFIR_Staging\Case_WIN10-VICTIM_*\`.
   - Xác nhận trong gói `.zip` có `proc_<PID>.dmp`, `alert.json`, `processes.csv`, `network_connections.csv`, `registry_run_keys.txt`, `prefetch_list.csv`, `prefetch\*.pf`, và `triage_summary.txt`.

4. **DFIR Receiver trên Ubuntu xác thực Chain of Custody & YARA:**
   - Kiểm tra thư mục `/var/dfir_evidence/Case_WIN10-VICTIM_*/` trên `Ubuntu-Wazuh-SOC`:
     ```bash
     ls -lh /var/dfir_evidence/
     cat /var/dfir_evidence/Case_*/custody_metadata.json
     ```
   - Tiêu chí đạt:
     - `"integrity_status": "VERIFIED"` (`client_sha256 == server_sha256`).
     - Trong `"yara_results"`, file `proc_<PID>.dmp` khớp rule `"AutoDFIR_Smoke_Test_Marker"`.

5. **Báo cáo sự cố qua Telegram hoặc log FastAPI:**
   - Nếu đã điền `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID` trong `/opt/dfir-server/.env`: kiểm tra tin nhắn trong nhóm/chat Telegram (`telegram_status: "sent"`).
   - Nếu chưa điền Telegram credentials: kiểm tra console của `uvicorn` hoặc `/var/dfir_evidence/dfir_receiver.log` hiển thị đầy đủ khối `=== AutoDFIR Incident Triage Report ===`.

---

## 6. Khôi phục `WIN10-VICTIM` sau Smoke Test

Chọn một trong hai cách sau để đưa `WIN10-VICTIM` về trạng thái bình thường:

- **Cách 1 (Khôi phục nhanh bằng script):** Mở PowerShell **Run as Administrator** trên `WIN10-VICTIM` và chạy:
  ```powershell
  powershell.exe -ExecutionPolicy Bypass -File C:\DFIR_Tools\dfir-unisolate.ps1
  ```
  Kiểm tra lại kết nối ra ngoài (`ping 8.8.8.8` hoặc kiểm tra `netsh advfirewall show allprofiles` thấy `Firewall Policy BlockInbound,AllowOutbound`).

- **Cách 2 (Môi trường Lab sạch hoàn toàn):** Revert VirtualBox Snapshot của `WIN10-VICTIM` về `Win10_Sysmon_Agent_Ready` (lưu ý nếu revert snapshot trước khi copy script Mốc 3 thì cần copy lại `dfir-triage.cmd`, `dfir-triage.ps1`, `dfir-unisolate.ps1` hoặc tạo snapshot mới `Win10_M3_AR_Ready` trước khi chạy test).
