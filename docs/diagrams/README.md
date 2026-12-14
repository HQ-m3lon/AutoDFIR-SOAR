# Bộ Sơ đồ Kiến trúc & Luồng Hoạt động (AutoDFIR-SOAR)

Thư mục này lưu giữ bộ **4 sơ đồ vector chuyên biệt (`.svg`)** và mã `Mermaid` tương ứng phục vụ báo cáo tổng kết và slide bảo vệ **Project 3 (Giai đoạn 1)**. Mỗi sơ đồ tách riêng một góc nhìn kỹ thuật để giữ mật độ chữ thoáng, dễ đọc trên slide 16:9 và có thể chèn trực tiếp vào **Microsoft Word / PowerPoint**.

| STT | Tệp Sơ đồ | Nội dung trọng tâm | Vị trí trong Báo cáo & Slide |
| :---: | :--- | :--- | :--- |
| 1 | [01_network_vlan_topology.svg](01_network_vlan_topology.svg) | Hạ tầng 3 VM, VLAN (`10`/`99`), Bridge SPAN, Firewall ACL & OOBM | Chương 2 / Slide 4 |
| 2 | [02_detection_correlation_pipeline.svg](02_detection_correlation_pipeline.svg) | Kiến trúc phát hiện 3 tầng, lọc nhiễu `100219` & `<global_frequency />` | Chương 3 / Slide 5 |
| 3 | [03_soar_dfir_architecture.svg](03_soar_dfir_architecture.svg) | Luồng SOAR cô lập chọn lọc, thu thập RAM & Chain of Custody | Chương 4 / Slide 6 |
| 4 | [04_soar_dfir_sequence.svg](04_soar_dfir_sequence.svg) | Biểu đồ tuần tự 11 bước thực đo cho `Rule 100300` (`PID 1364`) | Chương 4–5 / Slide 7–10 |

---

## 1. Kiến trúc Hạ tầng 3 Máy ảo, Phân tách VLAN & SPAN Port

![01. Kiến trúc Hạ tầng 3 VM và VLAN/SPAN](01_network_vlan_topology.svg)

```mermaid
flowchart LR
    subgraph VLAN10["LAN_VLAN10 (192.168.10.0/24) - WIN10-VICTIM"]
        W10["Sysmon64 + Wazuh Agent 001 + dfir-triage.ps1"]
    end

    subgraph PFSENSE["pfSense CE 2.7.2 (Gateway & Bridge SPAN)"]
        EM1["em1 LAN_VLAN10 (.10.1/24)"]
        EM2["em2 SOC_VLAN99 (.99.1/24)"]
        EM3["em3 SPAN_LINK (No IP - Mirror em1)"]
        ACL["ACL: Allow 1514,1515,8000 | Deny 22,443"]
    end

    subgraph VLAN99["SOC_VLAN99 (192.168.99.0/24) - Ubuntu-Wazuh-SOC"]
        SUR["Suricata 8.0.8 (enp0s8 PROMISC)"]
        WAZ["Wazuh 4.14 All-in-One (enp0s3 .99.10)"]
        DFIR["DFIR Receiver (:8000)"]
    end

    HOST["Windows Host (OOBM .56.10 & NAT Staging 10.0.2.2)"]
    TG["Telegram Bot API"]

    W -->|"VLAN 10 / TCP 1514, 8000"| EM1
    EM1 --> ACL --> EM2
    EM2 --> WAZ
    EM2 --> DFIR
    EM1 -.-> EM3 -.->|"SPAN Mirror"| SUR
    DFIR -->|"HTML Alert"| TG
    HOST -.->|"OOBM SSH/Dashboard (.56.10)"| VLAN99
```

---

## 2. Kiến trúc Phát hiện Hành vi 3 Tầng & Tương quan Đa nguồn

![02. Kiến trúc Phát hiện 3 Tầng và Tương quan](02_detection_correlation_pipeline.svg)

```mermaid
flowchart LR
    SYS["Sysmon64 (Agent 001)"] --> L1["Layer 1 Host: 100100 (Lvl 12) & 100101-100103 (Lvl 7-8)"]
    SUR["Suricata 8.0.8 (Agent 000)"] --> L2["Layer 2 NIDS: 100201-100209 (autodfir_nids)"]
    SUR -.-> FLT["Noise Filter 100219 (Level 0: -24.4% NIDS alerts)"]

    L1 -->|"100100 Direct"| AR["Active Response (100100,100300)"]
    L1 -->|"Standalone (No AR)"| SIEM["SIEM Logging Only (0% False Containment)"]
    L1 --> CORR["Layer 3: Rule 100300 (Lvl 12, global_frequency)"]
    L2 --> CORR
    L2 --> ESC["Rule 100301 (Lvl 11 - SIEM Escalation)"]
    CORR --> AR
    ESC --> SIEM
```

---

## 3. Chuỗi Phản ứng Sự cố SOAR & Pháp chứng Trực tiếp (Live DFIR)

![03. Chuỗi Phản ứng SOAR và Live DFIR](03_soar_dfir_architecture.svg)

```mermaid
flowchart LR
    S1["1. Selective Containment (netsh ~2.5 s): Allow 1514,1515,8000 -> .99.10"] --> S2["2. Live Acquisition: procdump64 -ma PID (~225 MiB) + 29 artifacts"]
    S2 --> S3["3. Package .zip (~80 MiB) + SHA-256 -> POST :8000"]
    S3 --> S4["4. DFIR Receiver: Verify SHA-256 -> YARA Scan -> /var/dfir_evidence/"]
    S4 --> TG["Telegram Bot Alert (23.83 s End-to-End)"]
```

---

## 4. Biểu đồ Tuần tự Tương quan Đa nguồn & Live DFIR (`Rule 100300`, `PID 1364`)

![04. Biểu đồ Tuần tự AutoDFIR-SOAR](04_soar_dfir_sequence.svg)

```mermaid
sequenceDiagram
    participant W as "WIN10-VICTIM (Sysmon64)"
    participant P as "pfSense-FW (VLAN + SPAN)"
    participant S as "Suricata 8.0.8 (enp0s8)"
    participant Z as "Wazuh 4.14 (3-Layer SIEM)"
    participant A as "Endpoint AR (dfir-triage.ps1)"
    participant D as "DFIR Server & Telegram"

    W->>P: "1. PowerShell (PID 1364) HTTP GET stage.ps1"
    P-->>S: "2. Bridge SPAN mirrors packets from em1 to enp0s8"
    S->>S: "3. Match SID 9000002, 9000004, 9000006 -> eve.json"
    S->>Z: "4. Ingest eve.json (33 ms; Avg 625 ms) -> 100201/02/04 + drop 100219"
    W->>Z: "5. Sysmon EID 1 (PID 1364) -> Layer 1 Host (100101 / 100103)"
    Z->>Z: "6. Layer 3 (<global_frequency />): Correlate 000 + 001 -> Rule 100300 (Lvl 12)"
    Z->>A: "7. Dispatch AR (STDIN JSON) [MTTD + Dispatch: 1.02 s]"
    A->>A: "8. netsh advfirewall: Allow .99.10 (1514,1515,8000), Block All [<= 2.22 s]"
    A->>A: "9. procdump64 -ma 1364 (227.74 MiB) + 29 files -> ZIP (81.46 MiB) + SHA-256"
    A->>D: "10. HTTP POST :8000 -> SHA-256 VERIFIED -> YARA -> /var/dfir_evidence/"
    D->>D: "11. Send Telegram alert (sent) [Alert -> Custody: 22.80 s]"
```
