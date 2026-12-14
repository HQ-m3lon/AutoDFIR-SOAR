# Phương pháp & Kịch bản Kiểm thử (AutoDFIR-SOAR)

Tài liệu này mô tả bộ kịch bản kiểm thử chuẩn hóa qua **3 giai đoạn đánh giá** của hệ thống AutoDFIR-SOAR: (1) Kiểm chứng luồng Active Response & Live DFIR End-to-End, (2) Kiểm chứng phân tách Firewall VLAN/SPAN & tích hợp NIDS -> SIEM, và (3) Thực nghiệm định lượng với bộ **6 kịch bản tấn công** (bao gồm **Atomic Red Team**) kết hợp **10 vòng lưu lượng nền hợp lệ (Benign Baseline)**.

---

## 1. Giai đoạn 1 — Kiểm thử Luồng SOAR & Live DFIR End-to-End (`Rule 100100`)

### 1.1. Kích hoạt kịch bản PowerShell mã hóa vô hại (`WIN10-VICTIM`)

Thực thi một tiến trình `powershell.exe` sử dụng `-EncodedCommand` (UTF-16LE Base64 của lệnh `$AutoDfirMarker = "AUTODFIR_SMOKE_TEST_MARKER_2026"; Write-Output "Marker loaded in PID $PID"; Start-Sleep -Seconds 35`):

```powershell
powershell.exe -NoProfile -EncodedCommand JABBAHUAdABvAEQAZgBpAHIATQBhAHIAawBlAHIAIAA9ACAAIgBBAFUAVABPAEQARgBJAFIAXwBTAE0ATwBLAEUAXwBUAEUAUwBUAF8ATQBBAFIASwBFAFIAXwAyADAAMgA2ACIAOwAgAFcAcgBpAHQAZQAtAE8AdQB0AHAAdQB0ACAAIgBNAGEAcgBrAGUAcgAgAGwAbwBhAGQAZQBkACAAaQBuACAAUABJAEQAIAAkAFAASQBEACIAOwAgAFMAdABhAHIAdAAtAFMAbABlAGUAcAAgAC0AUwBlAGMAbwBuAGQAcwAgADMANQA=
```

Chuỗi marker chỉ tồn tại trong vùng nhớ sau khi tiến trình giải mã Base64 (`Start-Sleep -Seconds 35` giữ tiến trình sống đủ lâu cho `procdump64.exe` thu thập RAM).

### 1.2. Tiêu chí xác minh & khôi phục

1. **SIEM Alert:** `Rule 100100` (`level 12`, `T1059.001`) xuất hiện trong `/var/ossec/logs/alerts/alerts.json` với đúng `PID`.
2. **Selective Containment:** `ping 8.8.8.8 -n 2` trên `WIN10-VICTIM` báo `General failure`, trong khi `Test-NetConnection 192.168.99.10 -Port 8000` trả về `TcpTestSucceeded : True`.
3. **Thu thập Chứng cứ:** Gói `.zip` trong `C:\DFIR_Staging\` chứa đủ `proc_<PID>.dmp`, `alert.json`, `processes.csv`, `network_connections.csv`, `registry_run_keys.txt`, `prefetch_list.csv`, tối đa `20` tệp `.pf` và `triage_summary.txt`.
4. **Chain of Custody & YARA:** `/var/dfir_evidence/Case_*/custody_metadata.json` ghi nhận `"integrity_status": "VERIFIED"` và khớp rule `AutoDFIR_Smoke_Test_Marker` trên `proc_<PID>.dmp`.
5. **Cảnh báo Telegram:** `telegram_status` trả về `"sent"`.
6. **Khôi phục mạng sau kiểm thử:**

```powershell
powershell.exe -ExecutionPolicy Bypass -File C:\DFIR_Tools\dfir-unisolate.ps1
```

---

## 2. Giai đoạn 2 — Kiểm thử Phân tách VLAN, SPAN Port & Tích hợp NIDS -> SIEM

Thực thi từ `WIN10-VICTIM` (`192.168.10.10`):

```powershell
# 1. Xác minh Firewall ACL pfSense (VLAN 10 -> SOC_VLAN99 192.168.99.10)
Test-NetConnection 192.168.99.10 -Port 1514 | Select-Object RemotePort, TcpTestSucceeded
Test-NetConnection 192.168.99.10 -Port 8000 | Select-Object RemotePort, TcpTestSucceeded
Test-NetConnection 192.168.99.10 -Port 22   | Select-Object RemotePort, TcpTestSucceeded
Test-NetConnection 192.168.99.10 -Port 443  | Select-Object RemotePort, TcpTestSucceeded

# 2. Kích hoạt mẫu ET Open (SID 2008983 BlackSun & SID 2024364 Nmap) và Custom Suricata (9000001-9000003)
curl.exe -s -A "BlackSun" "http://example.com" | Out-Null
curl.exe -s -A "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" "http://example.com" | Out-Null
curl.exe -s "http://httpbin.org/get?res=uid=0(root)" | Out-Null
Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing | Select-Object StatusCode
1..30 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $null = $c.BeginConnect("192.168.99.10", (3000 + $_), $null, $null) }
```

*(Lưu ý: dùng `httpbin.org/get?res=uid=0(root)` từ `$EXTERNAL_NET` thay thế cho `testmynids.org` do tên miền này hiện là parked domain.)*

---

## 3. Giai đoạn 3 — Thực nghiệm Định lượng Đa tầng, Atomic Red Team & Benign Baseline

### 3.1. Chuẩn bị Atomic Red Team (`WIN10-VICTIM`) & Staging Server Vô hại (Windows Host)

- **Cài đặt Atomic Red Team** (`C:\AtomicRedTeam`, PowerShell Administrator):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
```

- **Staging Server nội bộ qua VirtualBox NAT (`10.0.2.2`):** Vì `10.0.2.2` nằm ngoài `HOME_NET`, Suricata nhận diện lưu lượng từ `WIN10-VICTIM` tới `10.0.2.2` là `$EXTERNAL_NET` và `Raw IPv4 Host` mà không phụ thuộc máy chủ Internet ngoài:

```powershell
$stageDir = Join-Path $env:TEMP "autodfir_m5_stage"
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
@'
$AutoDfirMarker = "AUTODFIR_SMOKE_TEST_MARKER_2026"
Write-Output "Staging payload executed in PID $PID"
Start-Sleep -Seconds 35
'@ | Set-Content -Path (Join-Path $stageDir "stage.ps1") -Encoding ASCII

# HTTP Staging Server (port 8080)
python -m http.server 8080 --bind 127.0.0.1 --directory $stageDir

# TLS Non-Standard Listener (port 4443, chỉ chạy cho Kịch bản 5)
$openssl = "C:\Program Files\Git\usr\bin\openssl.exe"
& $openssl req -x509 -newkey rsa:2048 -keyout "$stageDir\key.pem" -out "$stageDir\cert.pem" -days 1 -nodes -subj "/CN=m5-c2-sim.local"
python -c "import ssl, socket; ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(r'$stageDir\cert.pem', r'$stageDir\key.pem'); s = socket.socket(); s.bind(('127.0.0.1', 4443)); s.listen(5); [c.close() for c, _ in iter(lambda: (ctx.wrap_socket(s.accept()[0], server_side=True), None), None)]"
```

### 3.2. Bộ 6 Kịch bản Tấn công Chuẩn hóa (`WIN10-VICTIM`)

Sau mỗi kịch bản kích hoạt Active Response (`100100` hoặc `100300`), chạy `C:\DFIR_Tools\dfir-unisolate.ps1` trước khi chuyển sang kịch bản kế tiếp.

1. **Kịch bản 1 — Hồi quy `100100` (`T1059.001`):** Chạy lại lệnh `-EncodedCommand` tại Mục 1.1 để kiểm chứng luồng Active Response qua pfSense VLAN.
2. **Kịch bản 2 — Tương quan Đa nguồn `100300` (`T1105`, `T1059.001`):** Tải payload qua `Invoke-WebRequest` từ `10.0.2.2:8080` và giữ tiến trình sống `35 giây` để hội tụ NIDS + Sysmon:

```powershell
powershell.exe -NoProfile -Command '$r = Invoke-WebRequest -Uri "http://10.0.2.2:8080/stage.ps1" -UseBasicParsing; $AutoDfirMarker = "AUTODFIR_SMOKE_TEST_MARKER_2026"; $s = "Start-BitsTransfer CurrentVersion\Run"; Write-Output "Correlated PID: $PID"; Start-Sleep -Seconds 35'
```

3. **Kịch bản 3 — Trinh sát TCP SYN & SMB `445` (`T1046`, `T1021.002`):** Kích hoạt Suricata `9000003` và `9000007` (SIEM-only, không cô lập):

```powershell
1..25 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $null = $c.BeginConnect("192.168.99.10", (3100 + $_), $null, $null) }
Start-Sleep -Seconds 2
1..12 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $null = $c.BeginConnect("192.168.99.10", 445, $null, $null); Start-Sleep -Milliseconds 100 }
```

4. **Kịch bản 4 — DNS Tunneling Subdomain dài (`T1071.004`):** Kích hoạt `9000005` (`100206`):

```powershell
$sub = "aGVsbG9hdXRvZGZpcnNvdXJjZXR1bm5lbHRlc3QyMDI2MTIxMzE1MDAwMA"
Resolve-DnsName -Name "$sub.example.com" -Server 8.8.8.8 -ErrorAction SilentlyContinue
```

5. **Kịch bản 5 — Kết nối TLS trên cổng phi tiêu chuẩn `4443` (`T1573.002`):** Kích hoạt `9000008` (`100208`):

```powershell
curl.exe -k -s --max-time 5 "https://10.0.2.2:4443/"
```

6. **Kịch bản 6 — Atomic Red Team Persistence (`T1547.001`):** Kích hoạt `100103` (`level 8`), sau đó dọn sạch bằng `-Cleanup`:

```powershell
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
Invoke-AtomicTest T1547.001 -TestNumbers 1
Start-Sleep -Seconds 5
Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup
```

### 3.3. Kịch bản Lưu lượng Nền Hợp lệ (Benign Baseline — 10 vòng)

Chạy trên `WIN10-VICTIM` để đo **False Positive Rate (FPR)** và **False Containment Rate**:

```powershell
$benignDomains = @("example.com", "microsoft.com", "ubuntu.com", "github.com")
1..10 | ForEach-Object {
    Get-Process | Select-Object -First 5 | Out-Null
    Get-Service WazuhSvc | Out-Null
    ipconfig | Out-Null
    whoami | Out-Null
    foreach ($d in $benignDomains) { Resolve-DnsName -Name $d -ErrorAction SilentlyContinue | Out-Null }
    Start-Process -FilePath "curl.exe" -ArgumentList "-s -o NUL http://example.com" -Wait -NoNewWindow
    Start-Sleep -Seconds 60
}
```

### 3.4. Trích xuất Bằng chứng & Tổng hợp Chỉ số Tự động

Trên `Ubuntu-Wazuh-SOC` (dùng `jq -R -c 'fromjson? | ...'` để bỏ qua an toàn các dòng log dở dang nếu có):

```bash
mkdir -p /tmp/eval_out
sudo awk '$0 >= "{\"timestamp\":\"2026-12-13"' /var/log/suricata/eve.json | grep '"event_type":"alert"' | jq -R -c 'fromjson? | select(type=="object")' > /tmp/eval_out/eve_m5.jsonl
sudo grep -a "2026-12-13" /var/ossec/logs/alerts/alerts.json | jq -R -c 'fromjson? | select(type=="object")' > /tmp/eval_out/wazuh_m5.jsonl
for d in /var/dfir_evidence/Case_*; do [ -f "$d/custody_metadata.json" ] && cp "$d/custody_metadata.json" "/tmp/eval_out/custody_$(basename "$d").json"; done
{ echo "=== RESOURCES ==="; free -h; df -h /; echo "=== SERVICES ==="; systemctl is-active wazuh-indexer wazuh-manager suricata dfir-receiver span-nic-setup; } > /tmp/eval_out/resources_m5.txt
```

Trên máy Host Windows, chạy công cụ tổng hợp định lượng [eval_metrics.py](scripts/eval_metrics.py):

```powershell
python docs/scripts/eval_metrics.py --evidence-dir evidence/evaluation
```
