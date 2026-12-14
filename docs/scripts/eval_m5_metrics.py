import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


SUPPRESSED_ET_SIDS = {"2033355", "2071744", "2047866"}


def parse_iso_timestamp(ts: str) -> datetime | None:
    if not ts:
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    m = re.match(r"^(.*T\d{2}:\d{2}:\d{2}(?:\.\d+)?)([+-]\d{2})(\d{2})$", cleaned)
    if m:
        cleaned = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def parse_windows_from_resources(path: Path) -> dict[str, datetime]:
    windows: dict[str, datetime] = {}
    if not path.is_file():
        return windows
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^(ATTACK_START|BENIGN_START|BENIGN_END)=(.+)$", line.strip())
        if m:
            dt = parse_iso_timestamp(m.group(2))
            if dt:
                windows[m.group(1)] = dt
    return windows


def split_records_by_window(records: list[dict], windows: dict[str, datetime]) -> dict[str, list[dict]]:
    benign_start = windows.get("BENIGN_START")
    if not benign_start:
        return {"attack": list(records), "benign": []}
    benign_end = windows.get("BENIGN_END")
    attack: list[dict] = []
    benign: list[dict] = []
    for r in records:
        dt = parse_iso_timestamp(str(r.get("timestamp", "")))
        if not dt:
            continue
        if dt < benign_start:
            attack.append(r)
        elif benign_end is None or dt <= benign_end:
            benign.append(r)
    return {"attack": attack, "benign": benign}


def load_jsonl_safe(path: Path) -> tuple[list[dict], int]:
    if not path.is_file():
        return [], 0
    records: list[dict] = []
    bad_lines = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            bad_lines += 1
    return records, bad_lines


def analyze_suricata(eve_records: list[dict]) -> dict:
    alerts = [r for r in eve_records if r.get("event_type") == "alert"]
    sid_counts: Counter[str] = Counter()
    sid_names: dict[str, str] = {}
    custom_count = 0
    et_count = 0
    ja3_ja4_count = 0

    for r in alerts:
        alert = r.get("alert") or {}
        sid = str(alert.get("signature_id", "unknown"))
        sig = str(alert.get("signature", ""))
        sid_counts[sid] += 1
        sid_names[sid] = sig
        if sid.isdigit() and 9000000 <= int(sid) <= 9999999:
            custom_count += 1
        else:
            et_count += 1
        tls = r.get("tls") or {}
        if tls.get("ja3") or tls.get("ja4"):
            ja3_ja4_count += 1

    suppressed_candidates = sum(sid_counts.get(sid, 0) for sid in SUPPRESSED_ET_SIDS)

    return {
        "total_alerts": len(alerts),
        "custom_alerts": custom_count,
        "et_alerts": et_count,
        "tls_fingerprint_alerts": ja3_ja4_count,
        "suppressed_candidates": suppressed_candidates,
        "sid_counts": sid_counts,
        "sid_names": sid_names,
    }


def analyze_wazuh(wazuh_records: list[dict]) -> dict:
    rule_counts: Counter[str] = Counter()
    rule_meta: dict[str, tuple[int, str]] = {}
    mitre_counts: Counter[str] = Counter()
    ar_triggers: list[dict] = []
    latencies_ms: list[float] = []
    surviving_suppressed_et = 0

    for r in wazuh_records:
        rule = r.get("rule") or {}
        rid = str(rule.get("id", "unknown"))
        level = int(rule.get("level", 0))
        desc = str(rule.get("description", ""))
        rule_counts[rid] += 1
        rule_meta[rid] = (level, desc)

        mitre = (rule.get("mitre") or {}).get("id") or []
        for mid in mitre:
            mitre_counts[str(mid)] += 1

        if rid in ("100100", "100300"):
            ar_triggers.append(
                {
                    "timestamp": r.get("timestamp"),
                    "rule_id": rid,
                    "agent": (r.get("agent") or {}).get("name"),
                    "description": desc,
                }
            )

        data = r.get("data") or {}
        if data.get("event_type") == "alert":
            sid = str((data.get("alert") or {}).get("signature_id", ""))
            if sid in SUPPRESSED_ET_SIDS:
                surviving_suppressed_et += 1
            if data.get("timestamp"):
                t_waz = parse_iso_timestamp(str(r.get("timestamp", "")))
                t_eve = parse_iso_timestamp(str(data.get("timestamp", "")))
                if t_waz and t_eve:
                    latencies_ms.append((t_waz - t_eve).total_seconds() * 1000.0)

    return {
        "total_alerts": len(wazuh_records),
        "rule_counts": rule_counts,
        "rule_meta": rule_meta,
        "mitre_counts": mitre_counts,
        "ar_triggers": ar_triggers,
        "latencies_ms": latencies_ms,
        "surviving_suppressed_et": surviving_suppressed_et,
    }


def parse_triage_log(log_path: Path) -> list[dict]:
    if not log_path.is_file():
        return []

    sessions: list[dict] = []
    current: dict | None = None
    line_re = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[(\w+)\] (.*)$")

    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        msg = m.group(3)

        if "AutoDFIR Active Response wrapper invoked." in msg:
            if current:
                sessions.append(current)
            current = {"start": ts, "marks": {}}
        elif current is not None:
            if "Applied selective containment policy" in msg:
                current["marks"]["contain_done"] = ts
            elif "ProcDump succeeded" in msg or "skipping memory dump" in msg:
                current["marks"]["procdump_done"] = ts
            elif "Computed SHA-256" in msg:
                current["marks"]["package_done"] = ts
            elif "Upload succeeded" in msg:
                current["marks"]["upload_done"] = ts
            elif "AutoDFIR triage completed successfully" in msg:
                current["marks"]["end"] = ts
                current["status"] = "completed"
            elif "Alert parsed:" in msg:
                rm = re.search(r"RuleId=(\S+)\s+PID=(\S+)", msg)
                if rm:
                    current["rule_id"] = rm.group(1)
                    current["pid"] = rm.group(2)

    if current:
        sessions.append(current)
    return sessions


def load_custody_reports(evidence_dir: Path) -> list[dict]:
    reports: list[dict] = []
    for p in sorted(evidence_dir.glob("custody*.json")):
        try:
            reports.append(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            continue
    return reports


def compute_custody_mttr(wazuh_records: list[dict], custody_reports: list[dict]) -> list[dict]:
    results: list[dict] = []
    for c in custody_reports:
        rid = str(c.get("rule_id", ""))
        pid = str(c.get("target_pid", ""))
        trigger = None
        for r in wazuh_records:
            if str((r.get("rule") or {}).get("id", "")) != rid:
                continue
            ed = ((r.get("data") or {}).get("win") or {}).get("eventdata") or {}
            if str(ed.get("processId", "")) == pid:
                trigger = r
                break

        alert_to_custody_s: float | None = None
        mttd_dispatch_s: float | None = None
        netsh_allow_done_s: float | None = None

        if trigger:
            t_waz = parse_iso_timestamp(str(trigger.get("timestamp", "")))
            t_rcv = parse_iso_timestamp(str(c.get("received_utc", "")))
            if t_waz and t_rcv:
                alert_to_custody_s = (t_rcv - t_waz).total_seconds()

            t_sys = parse_iso_timestamp(
                str((((trigger.get("data") or {}).get("win") or {}).get("system") or {}).get("systemTime", ""))
            )
            if t_sys:
                dispatch_deltas: list[float] = []
                netsh_deltas: list[float] = []
                for r in wazuh_records:
                    sub_id = str((r.get("rule") or {}).get("id", ""))
                    if sub_id not in ("92052", "92043"):
                        continue
                    sub_t = parse_iso_timestamp(
                        str((((r.get("data") or {}).get("win") or {}).get("system") or {}).get("systemTime", ""))
                    )
                    if not sub_t:
                        continue
                    delta = (sub_t - t_sys).total_seconds()
                    if 0.0 <= delta <= 10.0:
                        if sub_id == "92052":
                            dispatch_deltas.append(delta)
                        elif sub_id == "92043":
                            netsh_deltas.append(delta)
                if dispatch_deltas:
                    mttd_dispatch_s = min(dispatch_deltas)
                if netsh_deltas:
                    netsh_allow_done_s = max(netsh_deltas)

        dmp_bytes = next(
            (int(item.get("size_bytes", 0)) for item in (c.get("yara_results") or []) if str(item.get("file", "")).endswith(".dmp")),
            0,
        )
        matched_summary: defaultdict[str, list[str]] = defaultdict(list)
        for item in c.get("yara_results") or []:
            if item.get("matched_rules"):
                matched_summary[str(item.get("file", ""))].extend(item["matched_rules"])

        results.append(
            {
                "case_id": c.get("case_id", ""),
                "rule_id": rid,
                "target_pid": pid,
                "mttd_dispatch_s": mttd_dispatch_s,
                "netsh_allow_done_s": netsh_allow_done_s,
                "alert_to_custody_s": alert_to_custody_s,
                "dmp_mib": dmp_bytes / (1024 * 1024) if dmp_bytes else 0.0,
                "zip_mib": int(c.get("archive_size_bytes", 0)) / (1024 * 1024),
                "integrity_status": c.get("integrity_status", "UNKNOWN"),
                "telegram_status": c.get("telegram_status", "unknown"),
                "yara_summary": ", ".join(f"{f}: {'/'.join(rs)}" for f, rs in matched_summary.items()) or "No matches",
            }
        )
    return results


def build_report(evidence_dir: Path) -> str:
    eve_records, eve_bad = load_jsonl_safe(evidence_dir / "eve_m5.jsonl")
    waz_records, waz_bad = load_jsonl_safe(evidence_dir / "wazuh_m5.jsonl")
    windows = parse_windows_from_resources(evidence_dir / "resources_m5.txt")
    s_stats = analyze_suricata(eve_records)
    w_stats = analyze_wazuh(waz_records)
    triage_sessions = parse_triage_log(evidence_dir / "triage_execution.log")
    custody_reports = load_custody_reports(evidence_dir)
    custody_mttr = compute_custody_mttr(waz_records, custody_reports)

    suppressed_100219 = max(0, s_stats["suppressed_candidates"] - w_stats["surviving_suppressed_et"])
    suppressed_pct = (suppressed_100219 / s_stats["total_alerts"] * 100.0) if s_stats["total_alerts"] else 0.0

    lines: list[str] = [
        "# Kết quả Đánh giá Định lượng Mốc 5 (AutoDFIR-SOAR)",
        "",
        f"- Thư mục bằng chứng: `{evidence_dir}`",
        f"- Suricata `eve_m5.jsonl`: `{s_stats['total_alerts']}` alerts (`custom={s_stats['custom_alerts']}`, `et_open={s_stats['et_alerts']}`, `tls_fp={s_stats['tls_fingerprint_alerts']}`, `bad_lines={eve_bad}`)",
        f"- Wazuh `wazuh_m5.jsonl`: `{w_stats['total_alerts']}` alerts (`bad_lines={waz_bad}`)",
        "",
    ]

    if "BENIGN_START" in windows:
        eve_win = split_records_by_window(eve_records, windows)
        waz_win = split_records_by_window(waz_records, windows)
        s_atk = analyze_suricata(eve_win["attack"])
        w_atk = analyze_wazuh(waz_win["attack"])
        s_ben = analyze_suricata(eve_win["benign"])
        w_ben = analyze_wazuh(waz_win["benign"])
        benign_ar = w_ben["rule_counts"].get("100100", 0) + w_ben["rule_counts"].get("100300", 0)
        benign_corr = w_ben["rule_counts"].get("100301", 0) + w_ben["rule_counts"].get("100300", 0)
        benign_100101 = w_ben["rule_counts"].get("100101", 0)
        lines.extend(
            [
                "## 0. Phân tách Cửa sổ Thời gian (Attack vs Benign Baseline)",
                "",
                "| Cửa sổ | Suricata Alerts | Wazuh Alerts | Rule `100101` | AR Trigger (`100100`/`100300`) |",
                "| :--- | :---: | :---: | :---: | :---: |",
                f"| Attack (`< BENIGN_START`) | {s_atk['total_alerts']} (`custom={s_atk['custom_alerts']}`) | {w_atk['total_alerts']} | {w_atk['rule_counts'].get('100101', 0)} | {w_atk['rule_counts'].get('100100', 0) + w_atk['rule_counts'].get('100300', 0)} |",
                f"| Benign Baseline (`>= BENIGN_START`) | {s_ben['total_alerts']} | {w_ben['total_alerts']} | {benign_100101} | {benign_ar} (`corr={benign_corr}`) |",
                "",
            ]
        )

    lines.extend(
        [
            "## 1. Phân bố Cảnh báo Suricata theo SID",
            "",
            "| SID | Số lượng | Signature |",
            "| :--- | :---: | :--- |",
        ]
    )

    for sid, cnt in s_stats["sid_counts"].most_common():
        lines.append(f"| `{sid}` | {cnt} | {s_stats['sid_names'].get(sid, '')} |")

    lines.extend(
        [
            "",
            "## 2. Phân bố Cảnh báo Wazuh theo Rule ID",
            "",
            "| Rule ID | Level | Số lượng | Mô tả gần nhất |",
            "| :--- | :---: | :---: | :--- |",
        ]
    )
    for rid, cnt in w_stats["rule_counts"].most_common():
        lvl, desc = w_stats["rule_meta"].get(rid, (0, ""))
        lines.append(f"| `{rid}` | {lvl} | {cnt} | {desc} |")

    lines.extend(["", "## 3. Độ trễ NIDS -> SIEM & Hiệu quả Tương quan"])
    if w_stats["latencies_ms"]:
        lats = w_stats["latencies_ms"]
        lines.append(
            f"- Độ trễ Suricata -> Wazuh (`{len(lats)}` mẫu): "
            f"Min=`{min(lats):.0f} ms`, Avg=`{sum(lats)/len(lats):.0f} ms`, Max=`{max(lats):.0f} ms`"
        )
    else:
        lines.append("- Độ trễ Suricata -> Wazuh: chưa có mẫu đối chiếu.")

    low_host = sum(w_stats["rule_counts"].get(r, 0) for r in ("100101", "100102", "100103"))
    nids_mid = sum(w_stats["rule_counts"].get(r, 0) for r in ("100201", "100202", "100203", "100204", "100205", "100206", "100207", "100208", "100209"))
    corr_ar = w_stats["rule_counts"].get("100300", 0)
    direct_ar = w_stats["rule_counts"].get("100100", 0)
    lines.append(f"- Cảnh báo Host trung gian (`100101–100103`): `{low_host}`")
    lines.append(
        f"- Cảnh báo NIDS đã chuẩn hóa (`100201–100209`): `{nids_mid}` "
        f"(đã triệt nhiễu qua `100219` level 0: `{suppressed_100219}/{s_stats['suppressed_candidates']}`, giảm `{suppressed_pct:.1f}%` tổng alert NIDS)"
    )
    lines.append(f"- Số lần kích hoạt Active Response: trực tiếp `100100` = `{direct_ar}`, tương quan `100300` = `{corr_ar}`")

    lines.extend(["", "## 4. Phân rã Thời gian Phản ứng (MTTR) & Chain of Custody"])
    if triage_sessions:
        lines.append("| Phiên | Rule | PID | T_contain (s) | T_acquire (s) | T_upload (s) | Tổng AR (s) |")
        lines.append("| :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for idx, sess in enumerate(triage_sessions, 1):
            st = sess["start"]
            mk = sess["marks"]
            t_con = f"{(mk['contain_done'] - st).total_seconds():.1f}" if "contain_done" in mk else "-"
            t_acq = (
                f"{(mk['package_done'] - mk['contain_done']).total_seconds():.1f}"
                if "package_done" in mk and "contain_done" in mk
                else "-"
            )
            t_up = (
                f"{(mk['upload_done'] - mk['package_done']).total_seconds():.1f}"
                if "upload_done" in mk and "package_done" in mk
                else "-"
            )
            t_tot = f"{(mk['end'] - st).total_seconds():.1f}" if "end" in mk else "-"
            lines.append(
                f"| #{idx} | `{sess.get('rule_id', '-')}` | `{sess.get('pid', '-')}` | {t_con} | {t_acq} | {t_up} | **{t_tot}** |"
            )

    if custody_mttr:
        verified = sum(1 for c in custody_mttr if c.get("integrity_status") == "VERIFIED")
        lines.append(f"- Chain of Custody (`SHA-256 VERIFIED`): `{verified}/{len(custody_mttr)}` gói chứng cứ")
        lines.append("")
        lines.append("| Case ID | Rule | PID | MTTD + Dispatch (s) | `netsh` Allow Xong (s) | Alert -> Custody (s) | DMP / ZIP (MiB) | SHA-256 / Telegram |")
        lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for item in custody_mttr:
            d_str = f"{item['mttd_dispatch_s']:.2f}" if item["mttd_dispatch_s"] is not None else "-"
            n_str = f"{item['netsh_allow_done_s']:.2f}" if item["netsh_allow_done_s"] is not None else "-"
            c_str = f"{item['alert_to_custody_s']:.2f}" if item["alert_to_custody_s"] is not None else "-"
            lines.append(
                f"| `{item['case_id']}` | `{item['rule_id']}` | `{item['target_pid']}` | {d_str} | {n_str} | **{c_str}** | {item['dmp_mib']:.2f} / {item['zip_mib']:.2f} | `{item['integrity_status']}` / `{item['telegram_status']}` |"
            )
        for item in custody_mttr:
            lines.append(f"  - YARA `{item['case_id']}`: [{item['yara_summary']}]")
    else:
        lines.append("- Chưa có tệp `custody*.json`.")

    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Compute M5 detection, correlation, and MTTR metrics.")
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path(r"d:\AutoDFIR-SOAR\m5_evidence"),
        help="Directory containing eve_m5.jsonl, wazuh_m5.jsonl, triage_execution.log, and custody_*.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional Markdown file path to save the computed report",
    )
    args = parser.parse_args()

    report = build_report(args.evidence_dir)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
