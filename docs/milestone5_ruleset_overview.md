# Báo cáo Sơ bộ Bộ luật Phát hiện & Tương quan Chéo (Mốc 5)

Tài liệu này giải thích cấu trúc, đặc trưng kỹ thuật, vai trò và cơ chế phối hợp của toàn bộ bộ luật vừa xây dựng cho Mốc 5 trên **`[Máy Host - Windows]`** (trước khi đẩy lên máy ảo kiểm thử):
- Luật NIDS mạng: [local.rules](../suricata-rules/local.rules) (`8` luật Suricata `SID 9000001–9000008`).
- Luật SIEM & Tương quan chéo: [local_rules.xml](../wazuh-configs/rules/local_rules.xml) (`16` luật Wazuh `100100–100301`).
- Cấu hình kích hoạt Active Response: [ossec-active-response.xml](../wazuh-configs/ossec-active-response.xml).
- Luật quét bộ nhớ YARA: [rules.yar](../dfir-server/yara-rules/rules.yar) (`4` luật YARA).

---

## 1. Kiến trúc Luồng Phát hiện 3 Lớp (Mốc 5)

```text
[SPAN Port enp0s8] ---> Suricata 8.0.8 (53.700+ ET Open + 8 Custom Rules) ---> eve.json
                                                                                  |
[WIN10-VICTIM] -------> Sysmon64 (EID 1, EID 3) + Wazuh Agent (v4.14.11) ---------+
                                                                                  v
=====================================================================================
WAZUH MANAGER 4.14 (local_rules.xml - 3 Lớp)
  - Lớp 1 (Host Sysmon):
      100100 (Level 12, T1059.001) -> PowerShell mã hóa/ẩn -> KÍCH HOẠT NGAY AR
      100101..100103 (Level 7-8)   -> LOLBin tải file, kết nối lạ, persistence (Chưa cô lập)
  - Lớp 2 (Suricata Normalization & Lọc nhiễu):
      100201..100209 (Level 6-8)   -> Nâng cấp & gắn MITRE + group autodfir_nids
      100219 (Level 0)             -> Lọc bớt các ET INFO trùng lặp gây nhiễu
  - Lớp 3 (Cross-Correlation trong cửa sổ 60s):
      100300 (Level 12)            -> NIDS (trước) + Sysmon (sau) trên WIN10 -> KÍCH HOẠT AR
      100301 (Level 11)            -> Sysmon (trước) + NIDS (sau) trên Manager -> Cảnh báo SIEM
=====================================================================================
                                        |
                                        v (Khi nổ 100100 hoặc 100300 trên WIN10-VICTIM)
[dfir-triage.cmd -> dfir-triage.ps1]: Cô lập Firewall -> procdump64 -> Artifacts -> SHA-256
                                        |
                                        v (HTTP POST :8000)
[dfir_receiver.py]: Verify SHA-256 -> Giải nén -> Quét YARA (4 rules) -> Telegram Alert
```

**Tư duy thiết kế cốt lõi:** Không để một dấu hiệu đơn lẻ ở mức trung bình (ví dụ 1 lệnh `Invoke-WebRequest` hợp lệ hoặc 1 cảnh báo mạng đơn lẻ) tự động khóa máy trạm gây gián đoạn hệ thống. Chỉ các hành vi nguy hiểm rõ ràng (`100100`) hoặc **chuỗi dấu hiệu hội tụ từ cả tầng Mạng lẫn tầng Máy chủ (`100300`)** mới kích hoạt cô lập và thu thập RAM.

---

## 2. Giải phẫu & Chi tiết 8 Luật Suricata (`suricata-rules/local.rules`)

### 2.1. Cấu trúc chung của một luật Suricata 8.x

Mỗi luật gồm 2 phần: **Header** (điều kiện định tuyến gói tin) và **Options** (bộ lọc ngữ nghĩa nằm trong dấu ngoặc tròn `(...)`).

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"..."; flow:established,to_server; http.uri; content:"..."; pcre:"/.../"; classtype:...; metadata:...; sid:9000004; rev:1;)
|___| |__| |_______| |_| |  |____________| |_| |____________________________________________________________________________________________________________________________|
  |    |       |      |  |         |        |                                               Options (Sticky buffers + Bộ lọc)
Action Proto  SrcIP  SrcPort Dir  DstIP   DstPort
```

- **Sticky Buffers (`http.uri`, `http.host`, `http.user_agent`, `http.response_body`, `dns.query`):** Điểm mạnh của Suricata 7/8 so với Snort cũ. Khi đặt từ khóa `http.uri;`, toàn bộ `content`, `bsize`, `pcre` phía sau chỉ quét đúng trường URI đã giải chuẩn, không quét bừa toàn gói tin nên tốc độ cao và giảm khớp nhầm.
- **`bsize:N`:** Khớp chính xác độ dài buffer (ví dụ `http.method; content:"GET"; bsize:3;` bảo đảm method đúng 3 byte `GET`, tránh khớp chuỗi chứa `GET`).
- **`flow:established,to_server` / `to_client`:** Chỉ kiểm tra phiên TCP đã bắt tay 3 bước và đúng chiều (gửi ra hay phản hồi về).
- **`threshold`:** Gom nhiều gói lặp lại thành số cảnh báo có kiểm soát, chống tràn ngập `eve.json` và Wazuh khi quét cổng hoặc DNS tunneling.

### 2.2. Vai trò từng luật (`SID 9000001–9000008`)

| SID | Giao thức & Chiều | Kỹ thuật MITRE | Đặc trưng kỹ thuật chính | Vai trò & Cơ chế tránh False Positive |
| :--- | :--- | :--- | :--- | :--- |
| `9000001` | `http` (`$EXTERNAL_NET -> $HOME_NET`) | `T1059` | `flow:established,to_client; http.response_body; content:"uid=0(root)"` | Phát hiện máy chủ bên ngoài trả kết quả thực thi lệnh quyền `root` về máy trạm (dấu hiệu WebShell / RCE). |
| `9000002` | `http` (`$HOME_NET -> $EXTERNAL_NET`) | `T1059.001` (`TA0002`) | `http.user_agent; content:"WindowsPowerShell"` | Nhận diện tiến trình PowerShell tự mở kết nối HTTP ra ngoài (thường gặp trong download cradle). |
| `9000003` | `tcp` (`$HOME_NET -> any`) | `T1046` (`TA0007`) | `flags:S,CE; flow:stateless; threshold: type both, track by_src, count 20, seconds 10` | Bắt quét cổng TCP SYN nội bộ hoặc ra ngoài. Chỉ báo khi 1 nguồn gửi từ 20 SYN trong 10 giây, không bị kích hoạt bởi duyệt web bình thường. |
| `9000004` | `http` (`$HOME_NET -> $EXTERNAL_NET`) | `T1105` (`TA0011`) | `http.method` (`GET`), `http.uri` đuôi `.ps1/.bat/.vbs/.hta/.exe/.dll/.scr`, `http.user_agent` là CLI/LOLBin (`PowerShell`, `curl`, `CertUtil`, `Microsoft BITS`, `MSHTA`, `Wget`) | Bắt hành vi dùng công cụ dòng lệnh tải payload/script (Ingress Tool Transfer). Loại trừ lưu lượng tải file từ trình duyệt (Edge/Chrome/Firefox) để tránh nhiễu khi người dùng tải phần mềm hợp lệ. |
| `9000005` | `dns` (`$HOME_NET -> any:53`) | `T1071.004` (`TA0011`) | `dns.query; pcre:"/^[A-Za-z0-9_-]{45,}\./"; threshold: limit 1/30s` | Bắt DNS Tunneling hoặc rò rỉ dữ liệu qua nhãn subdomain mã hóa dài `>= 45` ký tự trước dấu chấm đầu tiên. Truy vấn tên miền thông thường hiếm khi có một nhãn đơn dài đến 45 ký tự. |
| `9000006` | `http` (`$HOME_NET -> $EXTERNAL_NET`) | `T1071.001` (`TA0011`) | `http.host; pcre:"/^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$/"` | Phát hiện HTTP request gửi thẳng tới địa chỉ IPv4 trần thay vì tên miền (hành vi điển hình của C2 / staging server tạm). Lưu ý: lưu lượng nội bộ tới `192.168.99.10:8000` (DFIR Receiver) nằm trong `$HOME_NET` nên bị `$EXTERNAL_NET` loại trừ tự động. |
| `9000007` | `tcp` (`$HOME_NET -> any:445`) | `T1021.002` (`TA0008`) | `flags:S,CE; threshold: type both, track by_src, count 10, seconds 10` | Phát hiện quét cổng SMB `445` hoặc dò quét di chuyển ngang (Lateral Movement). Ngưỡng `10` lần / `10` giây giúp loại bỏ 1–2 lần truy cập share bình thường. |
| `9000008` | `tls` (`$HOME_NET -> $EXTERNAL_NET ![443,8443,853,993,995,465,587]`) | `T1573.002` (`TA0011`) | Giao thức TLS thiết lập kết nối ra ngoài trên cổng phi tiêu chuẩn, `threshold: limit 1/60s` | Phát hiện kênh C2 mã hóa TLS chạy trên cổng lạ mà không cần giải mã SSL. Đã loại trừ các cổng TLS hợp lệ phổ biến (HTTPS 443/8443, DoT 853, IMAPS/POP3S/SMTPS). |

---

## 3. Cấu trúc & Cơ chế Bộ luật 3 Lớp Wazuh (`wazuh-configs/rules/local_rules.xml`)

### 3.1. Lớp 1 — Luật Hành vi Host trên Sysmon (`100100–100103`)

| Rule ID | Level | Parent SID (Wazuh) | Điều kiện nhận diện chính | Vai trò trong hệ thống |
| :--- | :---: | :--- | :--- | :--- |
| `100100` | `12` | `61603, 92027, 92028, 92057, 92062` (Sysmon EID 1) | `powershell.exe` / `pwsh.exe` kèm `-enc`, `-encodedcommand`, `-e `, `-w hidden`, `frombase64string`, `iex`, `downloadstring` | Luật kích hoạt trực tiếp từ Mốc 3 (`T1059.001`). Nổ ở mức `12`, kích hoạt ngay Active Response cô lập và dump RAM. |
| `100101` | `7` | `61603, 92027, 92028, 92032, 92062` (Sysmon EID 1) | LOLBin (`powershell`, `pwsh`, `certutil`, `bitsadmin`, `curl`, `mshta`, `wscript`, `cscript`) kèm `Invoke-WebRequest`/`iwr`/`irm`, `Start-BitsTransfer`, `-urlcache`, `http(s)://` | Đánh dấu tiến trình trên endpoint có hành vi tải dữ liệu qua mạng (`T1105`). Dừng ở level `7` để chờ đối chiếu với mạng. |
| `100102` | `7` | `61605` (Sysmon EID 3 — Network Connection) | Tiến trình scripting/LOLBin tự mở kết nối ra ngoài (`initiated: true`), loại trừ loopback và các cổng SOC `1514, 1515, 8000` | Ghi nhận kết nối mạng thực tế phát sinh từ script/LOLBin (`T1071.001`), cung cấp sự kiện nối mạch với cảnh báo Suricata. |
| `100103` | `8` | `61603, 92027, 92028, 92031, 92032, 92062` (Sysmon EID 1) | `reg`, `schtasks`, `cmd`, `powershell`, `nltest`, `net`, `whoami` chạy lệnh ghi khóa `CurrentVersion\Run`, dump `SAM/SYSTEM`, tạo scheduled task hoặc trinh sát domain (`T1547.001`, `T1087`) | Phát hiện hành vi duy trì quyền truy cập (Persistence) và dò tìm thông tin (Discovery) ở mức trung-cao. |

### 3.2. Lớp 2 — Chuẩn hóa Suricata & Lọc nhiễu (`100201–100209`, `100219`)

- Tất cả các rule trong lớp này đều kế thừa `<if_sid>86601</if_sid>` (rule JSON mặc định của Wazuh dành cho Suricata `eve.json`).
- **Tác dụng kép:**
  1. Thay vì mọi cảnh báo mạng đều dừng ở `level 3` và thiếu trường `mitre` như ở Mốc 4, bộ rule `100201–100209` nâng mức nghiêm trọng lên `6–8`, gán chính xác `<mitre><id>...</id></mitre>` và gom tất cả vào nhóm **`autodfir_nids`** để Lớp 3 dùng cho tương quan.
  2. Luật **`100219` (`level 0`)** triệt tiêu 3 signature thông tin dư thừa (`2033355`, `2071744`, `2047866`) đã phát hiện ở Mốc 4, tránh trùng lặp khi `9000002` đã bắt cùng lưu lượng `WindowsPowerShell` và tránh làm nhiễu bộ đếm tương quan.

### 3.3. Lớp 3 — Tương quan chéo Network + Host (`100300–100301`)

Đây là hạt nhân giảm thiểu False Positive của Mốc 5, được thiết kế với **3 nguyên lý kỹ thuật quan trọng**:

1. **Giải quyết triệt để bẫy `agent.id = 000` (Tách 2 chiều tương quan):**
   - Trong Wazuh, alert từ `eve.json` luôn mang `agent.id = 000` (`Ubuntu-Wazuh-SOC`), không có `processId` của Windows; còn alert Sysmon mang `agent.id = 001` (`WIN10-VICTIM`) kèm `win.eventdata.processId`.
   - **Rule `100300` (`level 12`, gắn Active Response):** Đặt sự kiện **Sysmon (`100101, 100102, 100103`)** làm điều kiện hiện tại (`<if_sid>`) và kiểm tra lịch sử có `<if_matched_group>autodfir_nids</if_matched_group>` trong `60` giây. Vì sự kiện cuối là Sysmon của `WIN10-VICTIM`, cảnh báo `100300` tự động mang đúng `agent.id = 001` và `PID` mục tiêu để `procdump64.exe` dump RAM chính xác tiến trình đó.
   - **Rule `100301` (`level 11`, chỉ cảnh báo SIEM):** Phủ chiều ngược lại khi log Sysmon đến trước và log Suricata (`<if_group>autodfir_nids</if_group>`) đến sau trong `60` giây (`<if_matched_group>autodfir_host_suspicious</if_matched_group>`). Giữ ở `level 11` và không đưa vào `<rules_id>` của Active Response để tuyệt đối không chạy nhầm script Windows lên Manager `000`.
   - **Bắt buộc dùng `<global_frequency />`:** Từ Wazuh 3.11+ trở lên (bao gồm `4.14.11`), mặc định `if_matched_group` / `if_matched_sid` chỉ đối chiếu lịch sử cùng `agent.id`. Vì Suricata `eve.json` đi từ `agent 000` còn Sysmon đi từ `agent 001`, cả `100300` và `100301` phải khai báo `<global_frequency />` để liên kết sự kiện liên-Agent.
2. **Tại sao bắt buộc dùng `frequency="2"` trong Wazuh 4.14:**
   - Trong nhân `wazuh-analysisd` 4.x, cấu hình `frequency="1"` bị trình biên dịch rule từ chối, còn `timeframe` bị bỏ qua nếu không đi kèm `frequency`. Khi kết hợp `<if_sid>` (sự kiện hiện tại) + `<if_matched_group>` (sự kiện lịch sử trong `timeframe="60"`) + `frequency="2"`, Wazuh yêu cầu **1 sự kiện quá khứ + 1 sự kiện hiện tại = 2 sự kiện khác tầng hội tụ trong 60 giây**, đúng chuẩn tương quan tuần tự `A -> B`. Thuộc tính `ignore="120"` ngăn kích hoạt trùng lặp Active Response liên tiếp trong 2 phút.
3. **Cơ chế chống vòng lặp tự kích hoạt (Anti Self-Trigger Loop):**
   - Khi `dfir-triage.ps1` thực thi để upload gói chứng cứ `.zip` qua `HttpClient` tới `192.168.99.10:8000`, chính tiến trình `powershell.exe` đó tạo ra sự kiện Sysmon Event ID 1 và Event ID 3.
   - Bộ luật ngăn chặn vòng lặp này ở cả 3 tầng:
     - `100100`: Cờ `-e` bắt buộc có khoảng trắng phía sau (`-e\s+`) nên không khớp `-ExecutionPolicy Bypass`.
     - `100101`: Chỉ bắt lệnh truyền tải chứa URL `http(s)://` hoặc cmdlet tải file; lệnh `powershell.exe -File dfir-triage.ps1` không khớp.
     - `100102`: Dùng `negate="yes"` loại trừ rõ ràng cổng `1514`, `1515`, `8000` và địa chỉ loopback (`127.x`, `::1`).
     - `9000006` (Suricata): Dùng `$EXTERNAL_NET` (`!$HOME_NET`) nên lưu lượng nội bộ tới `192.168.99.10:8000` không bao giờ kích hoạt rule HTTP Raw IP.

---

## 4. Cấu trúc & Vai trò 4 Luật YARA (`dfir-server/yara-rules/rules.yar`)

Mỗi khi `procdump64.exe` trích xuất xong vùng nhớ tiến trình (`proc_<PID>.dmp`), máy chủ DFIR Receiver quét toàn bộ bộ luật YARA với modifier `nocase ascii wide` (bắt buộc có `wide` vì chuỗi trong bộ nhớ CLR/.NET của PowerShell được lưu dạng UTF-16LE):

| Tên luật YARA | Mức độ & MITRE | Điều kiện khớp | Vai trò điều tra pháp chứng |
| :--- | :--- | :--- | :--- |
| `AutoDFIR_PowerShell_Obfuscation_Memory` | `high` (`T1059.001`) | `2 of them` (trong 8 chuỗi: `FromBase64String`, `DownloadString`, `Invoke-Expression`, `Net.WebClient`, `EncodedCommand`, `AmsiUtils`, `amsiInitFailed`, `Reflection.Assembly`) | Xác nhận tiến trình bị dump chứa dấu vết giải mã payload trên RAM hoặc vượt qua AMSI. |
| `AutoDFIR_LOLBin_Staging_Memory` | `high` (`T1105`) | `2 of them` (trong 7 chuỗi: `Invoke-WebRequest`, `Start-BitsTransfer`, `-urlcache`, `bitsadmin`, `CurrentVersion\Run`, `schtasks /create`, `DownloadFile`) | Xác thực hiện vật trong bộ nhớ cho các ca kích hoạt từ rule tương quan `100300` (tải file / persistence). |
| `AutoDFIR_Credential_Discovery_Memory` | `critical` (`T1003`) | `2 of them` (trong 7 chuỗi: `sekurlsa`, `lsass.exe`, `MiniDumpWriteDump`, `comsvcs.dll`, `reg save hklm\sam`, `Invoke-Mimikatz`, `ntds.dit`) | Phát hiện dấu hiệu đánh cắp thông tin xác thực trong RAM nếu tiến trình có hành vi chạm vào LSASS hoặc SAM. |
| `AutoDFIR_Smoke_Test_Marker` | `info` | Chuỗi `AUTODFIR_SMOKE_TEST_MARKER_2026` | Luật đối chứng an toàn phục vụ Smoke Test hồi quy Mốc 3. |

---

## 5. Các bước Đẩy luật & Kiểm tra Cú pháp (Thực hiện sau khi bạn duyệt)

### 5.1. Trên `[Máy Host - Windows]` (Copy tệp cấu hình sang Ubuntu qua kênh OOBM)

Mở PowerShell tại `D:\AutoDFIR-SOAR`:

```powershell
scp suricata-rules\local.rules socadmin@192.168.56.10:/tmp/suricata_local.rules
scp wazuh-configs\rules\local_rules.xml socadmin@192.168.56.10:/tmp/wazuh_local_rules.xml
scp dfir-server\yara-rules\rules.yar socadmin@192.168.56.10:/tmp/yara_rules.yar
```

### 5.2. Trên `[Máy ảo Ubuntu-Wazuh-SOC - SSH]` (Cài luật & Kiểm tra cú pháp bắt buộc)

```bash
# 1. Backup các file hiện tại trước khi ghi đè
sudo cp /etc/suricata/rules/local.rules /etc/suricata/rules/local.rules.m4.bak
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.m4.bak
cp /opt/dfir-server/yara-rules/rules.yar /opt/dfir-server/yara-rules/rules.yar.m4.bak

# 2. Cập nhật Suricata rules và kiểm tra cú pháp
sudo cp /tmp/suricata_local.rules /etc/suricata/rules/local.rules
sudo chown root:suricata /etc/suricata/rules/local.rules
sudo chmod 644 /etc/suricata/rules/local.rules
sudo suricata -T -c /etc/suricata/suricata.yaml

# 3. Cập nhật Wazuh local_rules.xml và sửa <rules_id>100100,100300</rules_id> trong ossec.conf
sudo cp /tmp/wazuh_local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo chown root:wazuh /var/ossec/etc/rules/local_rules.xml
sudo chmod 660 /var/ossec/etc/rules/local_rules.xml
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.m4.bak
sudo sed -i 's|<rules_id>100100</rules_id>|<rules_id>100100,100300</rules_id>|' /var/ossec/etc/ossec.conf
grep -n "rules_id" /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-analysisd -t

# 4. Cập nhật YARA rules cho DFIR Receiver
cp /tmp/yara_rules.yar /opt/dfir-server/yara-rules/rules.yar

# 5. Khởi động lại dịch vụ và xác nhận trạng thái
sudo systemctl restart suricata wazuh-manager dfir-receiver
systemctl is-active suricata wazuh-manager dfir-receiver
curl -s http://192.168.56.10:8000/health | python3 -m json.tool
```
