# Hướng dẫn Triển khai Hạ tầng AutoDFIR-SOAR

Tài liệu này mô tả cấu hình chuẩn để triển khai hoàn chỉnh nền tảng **AutoDFIR-SOAR** trên kiến trúc 3 máy ảo Oracle VirtualBox với phân tách VLAN qua **pfSense CE 2.7.2**, giám sát mạng thụ động bằng **Suricata 8.0.8** qua SPAN Port, thu thập nhật ký **Sysmon64 + Wazuh 4.14** và máy chủ tiếp nhận pháp chứng **FastAPI DFIR Receiver**.

---

## 1. Yêu cầu Hạ tầng & Quy hoạch Mạng Lab

- **Hypervisor:** Oracle VirtualBox chạy ảo hóa phần cứng gốc VT-x/AMD-V (tắt Hyper-V / Virtual Machine Platform / VBS trên Windows Host để bảo đảm ổn định khi chạy đồng thời 3 máy ảo).
- **Quy hoạch tài nguyên và giao diện mạng:**

| Máy ảo | Tài nguyên Khuyến nghị | Giao diện Mạng (Adapter Type `82540EM`, Promiscuous `Allow All` cho Internal) | Địa chỉ IP & Vai trò |
| :--- | :--- | :--- | :--- |
| **`pfSense-FW`** | `1 vCPU`, `1.5 GB RAM`, UFS, `16 GB` | `em0` WAN (NAT)<br>`em1` LAN (`LAN_VLAN10`)<br>`em2` OPT1 (`SOC_VLAN99`)<br>`em3` OPT2 (`SPAN_LINK`) | DHCP<br>`192.168.10.1/24` (Bridge Member)<br>`192.168.99.1/24` (Gateway SOC)<br>No IP (SPAN Port nhân bản từ `em1`) |
| **`Ubuntu-Wazuh-SOC`** | `4 vCPU`, `5–8 GB RAM` + `2.0 GiB` Swap, `60 GB` | `enp0s3` (`SOC_VLAN99`)<br>`enp0s8` (`SPAN_LINK`)<br>`enp0s9` (`Host-Only`) | `192.168.99.10/24` (gw `192.168.99.1`)<br>No IP (`PROMISC`, tắt `TSO`/`GRO`/`LRO`)<br>`192.168.56.10/24` (OOBM, không gateway) |
| **`WIN10-VICTIM`** | `2 vCPU`, `4 GB RAM`, `40–50 GB` | `Ethernet` (`LAN_VLAN10`) | `192.168.10.10/24` (gw `192.168.10.1`, tắt mọi adapter phụ) |

*(Tham khảo sơ đồ kết nối chi tiết tại [01_network_vlan_topology.svg](diagrams/01_network_vlan_topology.svg).)*

---

## 2. Cấu hình Tường lửa & SPAN Port (`pfSense CE 2.7.2`)

1. **Cài đặt hệ điều hành & gán giao diện:** Cài đặt `pfSense-CE-2.7.2` trên phân vùng **Auto (UFS)**; gán lần lượt `em0` (WAN), `em1` (LAN `192.168.10.1/24`), `em2` (OPT1 / `SOC_VLAN99` `192.168.99.1/24`) và `em3` (OPT2 / `SPAN_LINK`, IPv4/IPv6 đặt `None`).
2. **Bridge SPAN (`Interfaces -> Assignments -> Bridges`):**
   - Khởi tạo Bridge `SPAN_LAN_TO_SOC` với **Member Interfaces** là `LAN` (`em1`) và **Span Port** là `SPAN_LINK` (`em3`, không đưa `SPAN_LINK` vào danh sách Member).
   - Xác nhận giá trị mặc định trong **System -> Advanced -> System Tunables**: `net.link.bridge.pfil_member = 1` và `net.link.bridge.pfil_bridge = 0`.
3. **Truy cập quản trị qua SSH Tunnel:** Trong **System -> Advanced -> Admin Access**, bật **Disable DNS Rebinding Checks** (hoặc thêm `localhost` vào **Alternate Hostnames**) để hỗ trợ truy cập WebGUI qua `ssh -L 8443:192.168.99.1:443 socadmin@192.168.56.10`.
4. **Firewall Rules (`Firewall -> Rules`):**

| Tab Giao diện | Thứ tự | Action | Protocol | Source | Destination & Port | Mục đích |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| **`LAN` (`LAN_VLAN10`)** | `1` | `Pass` | `TCP` | `LAN subnets` | `192.168.99.10` (`1514`, `1515`, `8000`) | Cho phép Wazuh Agent gửi log và Active Response đẩy gói chứng cứ `.zip` |
| **`LAN` (`LAN_VLAN10`)** | `2` | `Block` | `Any` | `LAN subnets` | `SOC_VLAN99 subnets` (bật Log) | Chặn mọi truy cập quản trị khác (SSH `22`, Dashboard `443`, ...) sang phân vùng SOC |
| **`LAN` (`LAN_VLAN10`)** | `3` | `Pass` | `Any` | `LAN subnets` | `Any` | Cho phép endpoint truy cập Internet / NAT |
| **`SOC_VLAN99`** | `1` | `Pass` | `Any` | `SOC_VLAN99 subnets` | `Any` | Cho phép SOC Server cập nhật ruleset và gửi cảnh báo Telegram |

---

## 3. Cấu hình SOC & DFIR Server (`Ubuntu-Wazuh-SOC`)

### 3.1. Khóa Định danh 3 NIC (Netplan) & Bổ sung Swap

Xác định MAC của từng adapter bằng `ip -br link` (viết thường, phân cách bằng dấu hai chấm), loại bỏ các tệp `.yaml` dư thừa trong `/etc/netplan/` và cấu hình duy nhất `/etc/netplan/00-installer-config.yaml`:

```yaml
network:
  version: 2
  ethernets:
    soc_vlan99:
      match:
        macaddress: "<MAC_SOC_VLAN99>"
      set-name: enp0s3
      dhcp4: false
      addresses:
        - 192.168.99.10/24
      routes:
        - to: default
          via: 192.168.99.1
      nameservers:
        addresses:
          - 192.168.99.1
          - 8.8.8.8
    span_link:
      match:
        macaddress: "<MAC_SPAN_LINK>"
      set-name: enp0s8
      dhcp4: false
      dhcp6: false
      optional: true
    oobm_hostonly:
      match:
        macaddress: "<MAC_HOST_ONLY>"
      set-name: enp0s9
      dhcp4: false
      addresses:
        - 192.168.56.10/24
```

Áp dụng mạng, bật `span-nic-setup.service` (duy trì `promisc on` và tắt `TSO`/`GRO`/`LRO` cho `enp0s8`), giữ `ufw` ở trạng thái `inactive` để không xung đột với đường OOBM, và bổ sung `2.0 GiB` Swap tránh OOM khi nạp tập luật lớn:

```bash
sudo netplan apply
sudo apt-get update && sudo apt-get install -y ethtool tcpdump python3-venv python3-pip jq
sudo cp dfir-server/span-nic-setup.service /etc/systemd/system/span-nic-setup.service
sudo chmod 644 /etc/systemd/system/span-nic-setup.service
sudo systemctl daemon-reload && sudo systemctl enable --now span-nic-setup.service

sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### 3.2. Cài đặt Suricata 8.0.8 NIDS & Tập luật

```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt-get update && sudo apt-get install -y suricata
sudo suricata-update
sudo cp suricata-rules/local.rules /etc/suricata/rules/local.rules
sudo chown root:suricata /etc/suricata/rules/local.rules && sudo chmod 644 /etc/suricata/rules/local.rules
```

Các tham số trọng yếu trong `/etc/suricata/suricata.yaml`:
- `vars.address-groups.HOME_NET`: `"[192.168.10.0/24,192.168.99.0/24]"`
- `af-packet`: `interface: enp0s8`, `cluster-id: 99`, `cluster-type: cluster_flow`, `defrag: yes`, `checksum-checks: no`
- `default-packet-size`: `1514`
- `stream.checksum-validation`: `no`
- `detect.profile`: `low`
- `outputs -> eve-log`: bật `alert` (kèm `payload-printable: yes`, `http: yes`), `dns`, `http`, `tls`, `flow` ghi tại `/var/log/suricata/eve.json`
- `rule-files`: khai báo cả `suricata.rules` và đường dẫn tuyệt đối `/etc/suricata/rules/local.rules`

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl enable --now suricata
```

### 3.3. Cấu hình Wazuh 4.14 Manager (Rules, Active Response & Suricata Feed)

Triển khai bộ luật 3 tầng và cấu hình liên kết vào `/var/ossec/etc/`:

```bash
sudo cp wazuh-configs/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo chown root:wazuh /var/ossec/etc/rules/local_rules.xml && sudo chmod 660 /var/ossec/etc/rules/local_rules.xml
```

Ghép nội dung [ossec-active-response.xml](../wazuh-configs/ossec-active-response.xml) (`<rules_id>100100,100300</rules_id>`, `<timeout>0</timeout>`) và [ossec-suricata-localfile.xml](../wazuh-configs/ossec-suricata-localfile.xml) (`/var/log/suricata/eve.json`, `log_format: json`) vào trong khối `<ossec_config>` của `/var/ossec/etc/ossec.conf`. Nếu vận hành trên máy chủ <= 5 GB RAM, nới ngưỡng khởi động systemd tránh timeout khi boot đồng thời cùng Wazuh Indexer và Suricata:

```bash
sudo mkdir -p /etc/systemd/system/wazuh-manager.service.d
printf "[Service]\nTimeoutStartSec=300\n" | sudo tee /etc/systemd/system/wazuh-manager.service.d/override.conf
sudo systemctl daemon-reload
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

### 3.4. Triển khai DFIR Receiver Server (`/opt/dfir-server`)

```bash
sudo mkdir -p /opt/dfir-server /var/dfir_evidence
sudo cp -r dfir-server/* /opt/dfir-server/
sudo cp dfir-server/.env.example /opt/dfir-server/.env
sudo chown -R socadmin:socadmin /opt/dfir-server /var/dfir_evidence && chmod 750 /var/dfir_evidence

cd /opt/dfir-server && python3 -m venv venv
/opt/dfir-server/venv/bin/pip install --upgrade pip
/opt/dfir-server/venv/bin/pip install -r /opt/dfir-server/requirements.txt
```

Điền `TELEGRAM_BOT_TOKEN` và `TELEGRAM_CHAT_ID` (tùy chọn) vào `/opt/dfir-server/.env`, sau đó kích hoạt dịch vụ systemd:

```bash
sudo cp /opt/dfir-server/dfir-receiver.service /etc/systemd/system/dfir-receiver.service
sudo systemctl daemon-reload && sudo systemctl enable --now dfir-receiver.service
```

---

## 4. Cấu hình Endpoint Windows (`WIN10-VICTIM`)

1. **Gán IP tĩnh VLAN 10** (PowerShell Administrator):

```powershell
$nic = "Ethernet"
Set-NetIPInterface -InterfaceAlias $nic -Dhcp Disabled
Get-NetIPAddress -InterfaceAlias $nic -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceAlias $nic -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceAlias $nic -IPAddress 192.168.10.10 -PrefixLength 24 -DefaultGateway 192.168.10.1
Set-DnsClientServerAddress -InterfaceAlias $nic -ServerAddresses ("192.168.10.1", "8.8.8.8")
```

2. **Chuẩn bị thư mục công cụ & Defender Exclusion:**
   - Cài đặt **Sysmon64** (cấu hình SwiftOnSecurity) và đặt `Sysmon64.exe`, `procdump64.exe`, [dfir-unisolate.ps1](../endpoint-dfir/scripts/dfir-unisolate.ps1) tại `C:\DFIR_Tools\`.
   - Tạo thư mục `C:\DFIR_Staging\` và thêm Windows Defender Exclusion cho `C:\DFIR_Tools`, `C:\DFIR_Staging` và `C:\Program Files (x86)\ossec-agent\active-response\bin`.
3. **Cài đặt Active Response & trỏ Wazuh Agent về `192.168.99.10`:**
   - Sao chép [dfir-triage.cmd](../endpoint-dfir/scripts/dfir-triage.cmd) và [dfir-triage.ps1](../endpoint-dfir/scripts/dfir-triage.ps1) (`$SocServerIp = "192.168.99.10"`) vào `C:\Program Files (x86)\ossec-agent\active-response\bin\`.
   - Cập nhật địa chỉ Manager thành `192.168.99.10` trong `C:\Program Files (x86)\ossec-agent\ossec.conf` bằng mã hóa **ASCII** (tránh PowerShell 5.1 chèn UTF-8 BOM làm lỗi parser XML) và khởi động lại dịch vụ:

```powershell
$agentConf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
(Get-Content $agentConf -Raw) -replace '<address>[^<]+</address>', '<address>192.168.99.10</address>' | Set-Content $agentConf -Encoding ASCII
Restart-Service -Name WazuhSvc
```

---

## 5. Lệnh Kiểm tra Sức khỏe Hệ thống sau Triển khai

| Kiểm tra | Nơi thực hiện | Lệnh / Tiêu chí đạt |
| :--- | :--- | :--- |
| Trạng thái 5 dịch vụ SOC | `Ubuntu-Wazuh-SOC` | `systemctl is-active wazuh-indexer wazuh-manager suricata dfir-receiver span-nic-setup` -> tất cả `active` |
| Trạng thái SPAN NIC | `Ubuntu-Wazuh-SOC` | `ip link show enp0s8` có cờ `PROMISC,UP`; `ethtool -k enp0s8` báo `tso/gro/lro: off`; `sudo tcpdump -i enp0s8 -n host 192.168.10.10 -c 5` bắt được gói |
| Kết nối Agent `001` | `Ubuntu-Wazuh-SOC` | `sudo /var/ossec/bin/agent_control -l` -> `WIN10-VICTIM` ở trạng thái `Active` |
| Health API & YARA | `Ubuntu-Wazuh-SOC` | `curl -s http://192.168.56.10:8000/health` -> `"status": "ok"`, `"evidence_dir_writable": true`, `"yara_status": "loaded"` |
| Phân tách Firewall ACL | `WIN10-VICTIM` | `Test-NetConnection 192.168.99.10 -Port 1514` & `8000` -> `True`; cổng `22` & `443` -> `False` |
