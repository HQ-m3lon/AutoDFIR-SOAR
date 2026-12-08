# Hướng dẫn Triển khai Mốc 4: pfSense CE 2.7.2 + SPAN Port + Suricata NIDS (Phương án A — OOBM)

Tài liệu này hướng dẫn từng bước chuyển đổi hạ tầng từ **Bootstrap Mode** (`192.168.56.x`) sang **Phân vùng VLAN có Firewall & SPAN Port**, đồng thời giữ lại kênh quản trị Out-of-Band (`192.168.56.10`) trên `Ubuntu-Wazuh-SOC` (Phương án A).

Mỗi bước đều ghi rõ vị trí thực hiện:
- **`[Máy Host - Windows]`**: Thao tác trên Windows thật (VirtualBox Manager, PowerShell, trình duyệt).
- **`[Máy ảo pfSense - VirtualBox Console]`** / **`[Máy ảo pfSense - WebGUI]`**
- **`[Máy ảo Ubuntu-Wazuh-SOC - VirtualBox Console]`** / **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`**
- **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`**

---

## Kiến trúc Mạng Mốc 4 (Phương án A)

```text
[Internet]
    │
  (em0: WAN - NAT/Bridged)
[pfSense CE 2.7.2]
    ├── (em1: LAN_VLAN10  - 192.168.10.1/24) ────► [WIN10-VICTIM: 192.168.10.10/24]
    │         │ (Bridge SPAN mirror từ em1)
    ├── (em3: SPAN_LINK   - No IP, Promisc All) ─► [Ubuntu-Wazuh-SOC enp0s8: Suricata af-packet]
    └── (em2: SOC_VLAN99  - 192.168.99.1/24) ────► [Ubuntu-Wazuh-SOC enp0s3: 192.168.99.10/24]
                                                       └── (enp0s9: Host-Only OOBM 192.168.56.10/24, No GW)
```

---

## Giai đoạn 1: Chuẩn bị Snapshot An toàn (Trước khi Đổi mạng)

1. **`[Máy Host - Windows]`** Mở **Oracle VirtualBox Manager**:
   - Xác nhận `WIN10-VICTIM` đang có snapshot **`Win10_M3_AR_Ready`** (trạng thái sạch sau Smoke Test Mốc 3).
   - Nếu `Ubuntu-Wazuh-SOC` chưa có snapshot sau Mốc 3, tắt gọn máy (`sudo poweroff` từ console/SSH) và chụp snapshot **`Wazuh_M3_DFIR_Ready`**.

---

## Giai đoạn 2: Tạo Máy ảo `pfSense-FW`

1. **`[Máy Host - Windows]`** Trong **VirtualBox Manager**, tạo máy ảo mới:
   - **Name:** `pfSense-FW`
   - **ISO Image:** chọn file ISO `pfSense-CE-2.7.2-RELEASE-amd64.iso` trong `D:\AutoDFIR_ISO\` (nếu ISO là `.iso.gz` thì giải nén ra `.iso` trước).
   - **Type:** `BSD` / **Version:** `FreeBSD (64-bit)` (Skip Unattended Install).
   - **Hardware:** `1 vCPU`, `1536 MB RAM`, ổ cứng động `16 GB` lưu trong `D:\VirtualBox_VMs\`.
2. **`[Máy Host - Windows]`** Cấu hình **4 Network Adapters** cho `pfSense-FW` (**Settings -> Network**; giữ **Adapter Type** là `Intel PRO/1000 MT Desktop (82540EM)` cho cả 4 card):
   - **Adapter 1 (`em0`):** Attached to `NAT` (hoặc `Bridged Adapter` nếu cần IP LAN ngoài).
   - **Adapter 2 (`em1`):** Attached to `Internal Network`, Name: `LAN_VLAN10`, Promiscuous Mode: **`Allow All`**.
   - **Adapter 3 (`em2`):** Attached to `Internal Network`, Name: `SOC_VLAN99`, Promiscuous Mode: **`Allow All`**.
   - **Adapter 4 (`em3`):** Attached to `Internal Network`, Name: `SPAN_LINK`, Promiscuous Mode: **`Allow All`**.

---

## Giai đoạn 3: Cài đặt pfSense & Gán Giao diện Mạng

1. **`[Máy ảo pfSense - VirtualBox Console]`** Khởi động `pfSense-FW` và cài đặt chuẩn:
   - Chấp nhận bản quyền -> **Install pfSense** -> **Auto (UFS)** (khuyến nghị chọn UFS thay vì ZFS vì VM chỉ cấp `1536 MB RAM`, ZFS ARC tiêu tốn RAM lớn) -> chọn đĩa `ada0` -> xác nhận cài đặt -> **Reboot** (gỡ ISO khỏi Optical Drive khi khởi động lại).
2. **`[Máy ảo pfSense - VirtualBox Console]`** Tại màn hình cấu hình giao diện lần đầu (`Should VLANs be set up now?`):
   - Chọn `n` (No — phân tách bằng từng NIC riêng trên VirtualBox ổn định hơn VLAN tagging 802.1Q trên card ảo).
   - Gán 4 interface theo đúng thứ tự:
     - **WAN interface name:** `em0`
     - **LAN interface name:** `em1`
     - **Optional 1 interface name (`OPT1`):** `em2`
     - **Optional 2 interface name (`OPT2`):** `em3`
   - Nhấn `y` để xác nhận.
3. **`[Máy ảo pfSense - VirtualBox Console]`** Trong menu số của pfSense, chọn **Option `2) Set interface(s) IP address`**:
   - **Đặt IP cho `LAN` (`em1`):**
     - Chọn `2` (LAN) -> `n` (không DHCP) -> IPv4: `192.168.10.1`, Subnet mask: `24` -> Upstream gateway: nhấn Enter (trống) -> IPv6: Enter -> DHCP server on LAN: `n` (hoặc `y` nếu muốn, nhưng lab dùng IP tĩnh `192.168.10.10`) -> Revert HTTP to HTTP: `n`.
   - **Đặt IP cho `OPT1` (`em2` - `SOC_VLAN99`):**
     - Chọn `3` (OPT1) -> `n` (không DHCP) -> IPv4: `192.168.99.1`, Subnet mask: `24` -> Upstream gateway: Enter (trống) -> IPv6: Enter -> DHCP server on OPT1: `n`.
   - **Lưu ý `OPT2` (`em3` - `SPAN_LINK`):** Không đặt IPv4/IPv6 cho `em3` (sẽ bật ở WebGUI dưới dạng interface không IP để làm SPAN Port).

---

## Giai đoạn 4: Chuyển Card mạng cho `WIN10-VICTIM` và `Ubuntu-Wazuh-SOC`

1. **`[Máy Host - Windows]`** Đảm bảo `WIN10-VICTIM` và `Ubuntu-Wazuh-SOC` đang **Powered Off**.
2. **`[Máy Host - Windows]`** Cấu hình **Network** cho `WIN10-VICTIM` (hiện đang có 2 card mạng từ Mốc 3):
   - **Adapter 1 (`Ethernet`):** đổi từ `NAT` sang `Internal Network`, Name: **`LAN_VLAN10`**, Promiscuous Mode: **`Allow All`**.
   - **Adapter 2 (`Ethernet 2` — Host-Only `192.168.56.20` cũ):** **bỏ tích `Enable Network Adapter`** (bắt buộc tắt để tránh lưu lượng đi tắt qua Host-Only vượt mặt pfSense).
3. **`[Máy Host - Windows]`** Cấu hình **3 Network Adapters** cho `Ubuntu-Wazuh-SOC` (theo Phương án A):
   - **Adapter 1 (`enp0s3`):** đổi từ NAT sang `Internal Network`, Name: **`SOC_VLAN99`**, Promiscuous Mode: **`Allow All`**. Ghi lại địa chỉ MAC (ví dụ xem tại mục *Advanced -> MAC Address*).
   - **Adapter 2 (`enp0s8`):** đổi từ Host-Only sang `Internal Network`, Name: **`SPAN_LINK`**, Promiscuous Mode: **`Allow All`**. Ghi lại địa chỉ MAC.
   - **Adapter 3 (`enp0s9`):** bật Enable Network Adapter, Attached to **`Host-Only Adapter`** (cùng VirtualBox Host-Only Ethernet Adapter đang có dải `192.168.56.0/24`). Ghi lại địa chỉ MAC.

---

## Giai đoạn 5: Cấu hình IP `WIN10-VICTIM` & Bridge SPAN + Firewall trên pfSense

1. **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`** Khởi động `WIN10-VICTIM`, mở PowerShell với quyền **Administrator**, tắt DHCP, xóa cấu hình IPv4/Gateway cũ (nếu có) và gán tĩnh `192.168.10.10/24` (đổi `"Ethernet"` nếu tên card mạng khác sau khi kiểm tra `Get-NetAdapter`):

```powershell
Get-NetAdapter | Select-Object Name, Status, MacAddress
$nic = "Ethernet"

Set-NetIPInterface -InterfaceAlias $nic -Dhcp Disabled
Get-NetIPAddress -InterfaceAlias $nic -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Get-NetRoute -InterfaceAlias $nic -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

New-NetIPAddress -InterfaceAlias $nic -IPAddress 192.168.10.10 -PrefixLength 24 -DefaultGateway 192.168.10.1
Set-DnsClientServerAddress -InterfaceAlias $nic -ServerAddresses ("192.168.10.1", "8.8.8.8")

Get-NetIPConfiguration -InterfaceAlias $nic
ping 192.168.10.1 -n 3
```

2. **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`** Mở trình duyệt trên `WIN10-VICTIM` truy cập **`https://192.168.10.1`** (chấp nhận cảnh báo chứng chỉ tự ký, đăng nhập mặc định `admin` / `pfsense`, hoàn tất wizard ban đầu nếu hiện — giữ WAN DHCP, không chặn RFC1918 nếu WAN nằm sau NAT VirtualBox: bỏ tích **Block private networks** ở WAN nếu cần).

   - **`[Máy ảo pfSense - WebGUI]`** Vào **System -> Advanced -> Admin Access**, tích **Disable DNS Rebinding Checks** (hoặc nhập `localhost` vào **Alternate Hostnames**) -> **Save** để truy cập WebGUI qua SSH Tunnel `https://localhost:8443` từ `[Máy Host - Windows]` ở Giai đoạn 6 không bị pfSense chặn.

3. **`[Máy ảo pfSense - WebGUI]`** Đổi tên interface cho rõ ràng (**Interfaces -> OPT1 / OPT2**):
   - Vào **Interfaces -> OPT1**: tích **Enable interface**, Description đặt thành `SOC_VLAN99`, kiểm tra IPv4 `192.168.99.1/24` -> **Save -> Apply Changes**.
   - Vào **Interfaces -> OPT2**: tích **Enable interface**, Description đặt thành `SPAN_LINK`, **IPv4 Configuration Type: `None`**, **IPv6 Configuration Type: `None`** -> **Save -> Apply Changes**.

4. **`[Máy ảo pfSense - WebGUI]`** Tạo **Bridge SPAN** (**Interfaces -> Assignments -> Bridges**):
   - Nhấn **+ Add**:
     - **Member Interfaces:** chỉ chọn **`LAN`** (lưu ý: chọn `LAN`, KHÔNG chọn `SPAN_LINK` vào Member).
     - Nhấn **Display Advanced**.
     - **Span Port:** chọn **`SPAN_LINK`** (`em3`).
     - **Description:** `SPAN_LAN_TO_SOC`.
   - Nhấn **Save**.

5. **`[Máy ảo pfSense - WebGUI]`** Kiểm tra System Tunables cho Bridge (**System -> Advanced -> System Tunables**):
   - Xác nhận giá trị mặc định:
     - `net.link.bridge.pfil_member` = `1`
     - `net.link.bridge.pfil_bridge` = `0`
   - Nếu có thay đổi, nhấn **Save -> Apply Changes**.

6. **`[Máy ảo pfSense - WebGUI]`** Cấu hình Firewall Rules (**Firewall -> Rules**):
   - Trên tab **`LAN`** (`LAN_VLAN10`, thứ tự từ trên xuống dưới cực kỳ quan trọng):
     1. **Rule 1 (Pass — Cho phép Endpoint gửi log Wazuh & upload DFIR tới SOC):**
        - Action: `Pass` | Interface: `LAN` | Address Family: `IPv4` | Protocol: `TCP`
        - Source: `LAN subnets`
        - Destination: `Single host or alias` = `192.168.99.10`
        - Destination Port Range: tạo Firewall Alias `AUTODFIR_SOC_PORTS` gồm `1514, 1515, 8000` (hoặc tách thành rule cho `1514:1515` và `8000`).
        - Description: `Allow WIN10-VICTIM to Wazuh and DFIR Receiver`.
     2. **Rule 2 (Block — Chặn Endpoint truy cập các dịch vụ quản trị khác trên SOC VLAN):**
        - Action: `Block` | Interface: `LAN` | Address Family: `IPv4` | Protocol: `Any`
        - Source: `LAN subnets`
        - Destination: `SOC_VLAN99 subnets`
        - Log: tích `Log packets that are handled by this rule`
        - Description: `Block LAN_VLAN10 to SOC_VLAN99 management ports`.
     3. **Rule 3 (Pass — Cho phép Endpoint ra Internet để tạo traffic nền & test NIDS):**
        - Action: `Pass` | Interface: `LAN` | Address Family: `IPv4` | Protocol: `Any`
        - Source: `LAN subnets` | Destination: `Any`
        - Description: `Allow LAN_VLAN10 outbound Internet`.
   - Trên tab **`SOC_VLAN99`**:
     1. **Rule 1 (Pass):**
        - Action: `Pass` | Interface: `SOC_VLAN99` | Address Family: `IPv4` | Protocol: `Any`
        - Source: `SOC_VLAN99 subnets` | Destination: `Any`
        - Description: `Allow SOC_VLAN99 outbound (apt, suricata-update, Telegram)`.
   - Nhấn **Apply Changes**.

---

## Giai đoạn 6: Cấu hình Mạng 3 NIC & SPAN Port trên `Ubuntu-Wazuh-SOC`

1. **`[Máy ảo Ubuntu-Wazuh-SOC - VirtualBox Console]`** Khởi động `Ubuntu-Wazuh-SOC`, đăng nhập `socadmin` trên console và kiểm tra tên card mạng khớp với 3 MAC đã ghi ở Giai đoạn 4:

```bash
ip -br link
```

2. **`[Máy ảo Ubuntu-Wazuh-SOC - VirtualBox Console]`** Chỉnh Netplan. Lưu ý bắt buộc:
   - Chuyển định dạng địa chỉ MAC lấy từ VirtualBox (`080027AABBCC`) sang **chữ thường có dấu hai chấm** (`08:00:27:aa:bb:cc`), đối chiếu khớp với đầu ra `ip -br link`.
   - Kiểm tra toàn bộ file `.yaml` trong `/etc/netplan/` và di chuyển các file cấu hình cũ/dư thừa (ví dụ `50-cloud-init.yaml`) ra `/tmp/` để tránh xung đột trước khi áp dụng cấu hình mới:

```bash
ls -la /etc/netplan/
sudo cp /etc/netplan/*.yaml /tmp/ 2>/dev/null || true
# Chỉ giữ duy nhất 1 file Netplan cấu hình bên dưới (xóa các file .yaml cũ dư thừa nếu có):
sudo nano /etc/netplan/00-installer-config.yaml
```

Mẫu cấu hình Netplan chuẩn cho Phương án A (**tuyệt đối KHÔNG đặt `routes` / `gateway` trên card Host-Only `192.168.56.10/24`**):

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

Áp dụng Netplan và kiểm tra:

```bash
sudo netplan try
# Nhấn Enter để xác nhận nếu không lỗi, hoặc sudo netplan apply
ip -br addr
ip route
```

Xác nhận `default via 192.168.99.1 dev enp0s3` và ping được `192.168.99.1` lẫn `8.8.8.8`.

3. **`[Máy Host - Windows]`** Kiểm tra kết nối OOBM SSH vẫn hoạt động bình thường tới `192.168.56.10` và copy bộ file Mốc 4 từ `D:\AutoDFIR-SOAR` sang Ubuntu:

```powershell
ssh socadmin@192.168.56.10 "ip -br addr"
scp dfir-server\span-nic-setup.service socadmin@192.168.56.10:/tmp/span-nic-setup.service
scp suricata-rules\local.rules socadmin@192.168.56.10:/tmp/suricata_local.rules
scp wazuh-configs\ossec-suricata-localfile.xml socadmin@192.168.56.10:/tmp/ossec-suricata-localfile.xml
```

*(Từ thời điểm này trở đi, có thể mở pfSense WebGUI trực tiếp từ `[Máy Host - Windows]` thông qua SSH Tunnel: `ssh -L 8443:192.168.99.1:443 socadmin@192.168.56.10` rồi truy cập `https://localhost:8443`).*

4. **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Mở `ufw` (nếu đang active) cho dải `192.168.10.0/24` truy cập cổng `1514, 1515, 8000`, đồng thời cài đặt `ethtool` và kích hoạt `span-nic-setup.service`:

```bash
sudo ufw status
# Nếu ufw active, mở cho WIN10-VICTIM (192.168.10.0/24):
sudo ufw allow from 192.168.10.0/24 to any port 1514 proto tcp
sudo ufw allow from 192.168.10.0/24 to any port 1515 proto tcp
sudo ufw allow from 192.168.10.0/24 to any port 8000 proto tcp

sudo apt-get update
sudo apt-get install -y ethtool tcpdump
sudo cp /tmp/span-nic-setup.service /etc/systemd/system/span-nic-setup.service
sudo chmod 644 /etc/systemd/system/span-nic-setup.service
sudo systemctl daemon-reload
sudo systemctl enable --now span-nic-setup.service
ip link show dev enp0s8
ethtool -k enp0s8 | grep -E "generic-receive-offload|large-receive-offload|tcp-segmentation-offload"
```

5. **Kiểm chứng SPAN Mirroring hoạt động:**
   - **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Chạy `sudo tcpdump -i enp0s8 -n host 192.168.10.10 -c 10`.
   - **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`** Chạy `ping 8.8.8.8 -n 4`.
   - Tiêu chí đạt: `tcpdump` trên `enp0s8` bắt được gói ICMP echo request/reply của `192.168.10.10` dù `enp0s8` không có IP.

---

## Giai đoạn 7: Cập nhật IP SOC Server (`192.168.99.10`) trên `WIN10-VICTIM`

1. **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`** Mở PowerShell với quyền **Administrator**:
   - Đổi địa chỉ Manager trong `C:\Program Files (x86)\ossec-agent\ossec.conf` từ `192.168.56.10` thành `192.168.99.10`:

```powershell
$agentConf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
Copy-Item $agentConf "$agentConf.bak" -Force
(Get-Content $agentConf -Raw) -replace '192\.168\.56\.10', '192.168.99.10' | Set-Content $agentConf -Encoding ASCII
Select-String -Path $agentConf -Pattern "192\.168\.99\.10"
```

*(Lưu ý: Dùng `-Encoding ASCII` để tránh PowerShell 5.1 chèn UTF-8 BOM làm lỗi parser XML của Wazuh Agent).*

   - Đổi biến `$SocServerIp` trong `C:\Program Files (x86)\ossec-agent\active-response\bin\dfir-triage.ps1` từ `192.168.56.10` thành `192.168.99.10`:

```powershell
$triageScript = "C:\Program Files (x86)\ossec-agent\active-response\bin\dfir-triage.ps1"
(Get-Content $triageScript -Raw) -replace '\$SocServerIp\s*=\s*"192\.168\.56\.10"', '$SocServerIp = "192.168.99.10"' | Set-Content $triageScript -Encoding UTF8
Select-String -Path $triageScript -Pattern 'SocServerIp'
Select-String -Path $triageScript -Pattern '192\.168\.56\.10'
```

*(Kiểm tra dòng `Select-String ... 192\.168\.56\.10` phải không trả về kết quả nào).*

   - Khởi động lại Wazuh Agent và kiểm tra kết nối qua pfSense:

```powershell
Restart-Service -Name WazuhSvc
Test-NetConnection -ComputerName 192.168.99.10 -Port 1514
Test-NetConnection -ComputerName 192.168.99.10 -Port 8000
Test-NetConnection -ComputerName 192.168.99.10 -Port 22
```

Tiêu chí đạt: cổng `1514` và `8000` trả `TcpTestSucceeded : True`; cổng `22` trả `False` (bị pfSense chặn đúng thiết kế).

   - **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Nếu sau khi đổi IP mà `WIN10-VICTIM` chưa tự chuyển sang trạng thái `Active`, kiểm tra `sudo cat /var/ossec/etc/client.keys` bảo đảm cột IP của agent `WIN10-VICTIM` đang là `any` (không bị khóa cứng `192.168.56.20`).

---

## Giai đoạn 8: Cài đặt Suricata NIDS & Tích hợp `eve.json` vào Wazuh

1. **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Kiểm tra dung lượng RAM & Swap trước khi cài và nạp Suricata + bộ rules ET Open (nếu `Swap` là `0B` trên VM `6 GB` RAM, tạo thêm Swap `2.0 GiB` để tránh OOM-Killer):

```bash
free -h
# Nếu Swap là 0B, tạo /swapfile 2 GiB bền vững:
sudo fallocate -l 2G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
free -h
```

Sau đó cài Suricata từ PPA chính thức `oisf/suricata-stable`:

```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt-get update
sudo apt-get install -y suricata jq
sudo suricata -V
```

2. **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Nạp bộ community rules chuẩn và copy custom rule `local.rules`:

```bash
sudo suricata-update
sudo cp /tmp/suricata_local.rules /etc/suricata/rules/local.rules
sudo chmod 644 /etc/suricata/rules/local.rules
```

3. **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Cấu hình `/etc/suricata/suricata.yaml` và kiểm tra chế độ `af-packet` (backup trước khi sửa):

```bash
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak.$(date +%F)
cat /lib/systemd/system/suricata.service | grep -E "ExecStart|af-packet"
sudo nano /etc/suricata/suricata.yaml
```

Kiểm tra và chỉnh các mục trọng yếu sau trong `/etc/suricata/suricata.yaml`:
- `vars.address-groups.HOME_NET`: `"[192.168.10.0/24,192.168.99.0/24]"`
- `af-packet`: đặt `interface: enp0s8`, `cluster-id: 99`, `cluster-type: cluster_flow`, `defrag: yes`, `checksum-checks: no` (và đặt `default-packet-size: 1514`).
- `stream`: đặt `checksum-validation: no` để không bỏ sót gói do offload/SPAN ảo hóa.
- `detect`: nếu RAM VM dưới `6 GB`, đặt `profile: low` để giảm tiêu thụ bộ nhớ khi biên dịch ruleset.
- `outputs -> eve-log`: `enabled: yes`, `filetype: regular`, `filename: eve.json`, bật `alert` (kèm `payload-printable: yes`, `http: yes`), `dns`, `http`, `tls`, `flow`.
- `rule-files`: giữ `suricata.rules` (nằm tại `default-rule-path: /var/lib/suricata/rules`) và khai báo đường dẫn tuyệt đối **`/etc/suricata/rules/local.rules`**:
  ```yaml
  rule-files:
    - suricata.rules
    - /etc/suricata/rules/local.rules
  ```

4. **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Kiểm tra cú pháp bắt buộc và khởi chạy Suricata:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

Tiêu chí đạt: xuất hiện `Configuration provided was successfully loaded. Exiting.` (exit code `0`). Sau đó bật service:

```bash
sudo systemctl enable --now suricata
sudo systemctl status suricata --no-pager
```

5. **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** Tích hợp `/var/log/suricata/eve.json` vào Wazuh Manager:
   - Mở `sudo nano /var/ossec/etc/ossec.conf` và chèn nội dung từ `/tmp/ossec-suricata-localfile.xml` vào trong `<ossec_config>`:

```xml
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
```

   - Kiểm tra cú pháp bắt buộc trước khi restart Wazuh:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
```

---

## Giai đoạn 9: Checklist Xác minh Mốc 4 (6 Điểm)

Thực hiện kiểm thử hành vi an toàn từ **`[Máy ảo WIN10-VICTIM - VirtualBox Console]`** *(lưu ý: `testmynids.org` hiện là parked domain không còn trả chuỗi `uid=0(root)`, nên dùng `httpbin.org` từ `$EXTERNAL_NET` cùng các kịch bản ET Open và SYN scan bên dưới)*:

```powershell
# 1. ET Open User-Agent (SID 2008983 BlackSun & SID 2024364 Nmap)
curl.exe -s -A "BlackSun" "http://example.com" | Out-Null
curl.exe -s -A "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" "http://example.com" | Out-Null

# 2. Custom Rule SID 9000001 (uid=0(root) trong HTTP response từ $EXTERNAL_NET)
curl.exe -s "http://httpbin.org/get?res=uid=0(root)" | Out-Null

# 3. Custom Rule SID 9000002 (WindowsPowerShell User-Agent)
Invoke-WebRequest -Uri "http://example.com" -UseBasicParsing | Select-Object StatusCode

# 4. Custom Rule SID 9000003 (30 TCP SYN bất đồng bộ sang 192.168.99.10)
1..30 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $null = $c.BeginConnect("192.168.99.10", (3000 + $_), $null, $null) }
```

Kiểm tra đủ 6 tiêu chí trên **`[Máy ảo Ubuntu-Wazuh-SOC - SSH]`** và **`[Máy Host - Windows]`**:

1. **Wazuh Agent kết nối qua VLAN 99:** `sudo /var/ossec/bin/agent_control -l` báo `WIN10-VICTIM` ở trạng thái `Active` với IP `any` (hoặc `192.168.10.10`).
2. **Phân tách Firewall pfSense đúng thiết kế:** Từ `WIN10-VICTIM`, `192.168.99.10:1514` và `8000` thông; `192.168.99.10:22` và `443` bị chặn.
3. **OOBM trên Máy Host hoạt động thông suốt:** Từ `[Máy Host - Windows]`, `ssh socadmin@192.168.56.10` và Wazuh Dashboard `https://192.168.56.10` hoạt động bình thường.
4. **Suricata ghi log tại `eve.json`:**
   ```bash
   sudo grep -E "2008983|2024364|9000001|9000002|9000003" /var/log/suricata/eve.json | jq '{timestamp, src_ip, dest_ip, sid: .alert.signature_id, msg: .alert.signature}'
   ```
5. **Wazuh nạp và sinh cảnh báo từ `eve.json` (built-in Suricata decoder/rule `86601`; dùng `jq -R -c 'fromjson? | ...'` để bỏ qua an toàn nếu có dòng JSON cũ bị lỗi):**
   ```bash
   sudo grep -aE "2008983|2024364|9000001|9000002|9000003" /var/ossec/logs/alerts/alerts.json | jq -R -c 'fromjson? | {timestamp, rule_id: .rule.id, sid: .data.alert.signature_id, sig: .data.alert.signature}'
   ```
6. **Chụp Snapshot cố định Mốc 4 (dọn `/tmp/` trên Ubuntu và tắt gọn các VM trước khi chụp):**
   - `pfSense-FW`: **`pfSense_M4_VLAN_SPAN_Ready`**
   - `Ubuntu-Wazuh-SOC`: **`Wazuh_M4_Suricata_Ready`**
   - `WIN10-VICTIM`: **`Win10_M4_VLAN10_Ready`**

*(Đã đồng bộ `$SocServerIp = "192.168.99.10"` trong `D:\AutoDFIR-SOAR\endpoint-dfir\scripts\dfir-triage.ps1` ở bước nghiệm thu Mốc 4).*
