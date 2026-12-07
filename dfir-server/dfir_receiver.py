import asyncio
import hashlib
import html
import json
import logging
import os
import re
import stat
import sys
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import yara
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
import uvicorn

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _resolve_yara_path() -> Path:
    raw_path = os.getenv("YARA_RULES_PATH", str(BASE_DIR / "yara-rules" / "rules.yar")).strip()
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = (BASE_DIR / candidate).resolve()
    return candidate


EVIDENCE_DIR = Path(os.getenv("EVIDENCE_DIR", "/var/dfir_evidence")).resolve()
YARA_RULES_PATH = _resolve_yara_path()
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
DFIR_HOST = os.getenv("DFIR_HOST", "0.0.0.0").strip()
DFIR_PORT = int(os.getenv("DFIR_PORT", "8000"))
DFIR_LOG_FILE = Path(os.getenv("DFIR_LOG_FILE", str(EVIDENCE_DIR / "dfir_receiver.log")))
CHUNK_SIZE = 1024 * 1024
YARA_SCAN_TIMEOUT = 60


def _configure_logging() -> logging.Logger:
    log = logging.getLogger("autodfir.receiver")
    log.setLevel(logging.INFO)
    log.handlers.clear()

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s - %(message)s")

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    log.addHandler(stream_handler)

    for candidate_log in (DFIR_LOG_FILE, BASE_DIR / "dfir_receiver.log"):
        try:
            candidate_log.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(candidate_log, encoding="utf-8")
            file_handler.setFormatter(formatter)
            log.addHandler(file_handler)
            break
        except OSError:
            continue

    return log


logger = _configure_logging()


def _sanitize_token(value: str, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (value or "").strip())
    return cleaned or fallback


def _compile_yara_rules(rules_path: Path) -> tuple[yara.Rules | None, str, str | None]:
    if not rules_path.is_file():
        err = f"YARA rules file not found: {rules_path}"
        logger.error(err)
        return None, "missing", err

    try:
        compiled = yara.compile(filepath=str(rules_path))
        logger.info("Compiled YARA rules successfully from %s", rules_path)
        return compiled, "loaded", None
    except Exception as exc:
        err = f"YARA compilation failed: {exc}"
        logger.exception(err)
        return None, "error", err


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        logger.info("Evidence storage directory ready: %s", EVIDENCE_DIR)
    except OSError as exc:
        logger.error("Could not prepare EVIDENCE_DIR %s: %s", EVIDENCE_DIR, exc)

    rules, status, err = _compile_yara_rules(YARA_RULES_PATH)
    app.state.yara_rules = rules
    app.state.yara_status = status
    app.state.yara_error = err
    yield


app = FastAPI(title="AutoDFIR Evidence Receiver", version="1.0.0", lifespan=lifespan)


def _safe_extract_zip(zip_path: Path, extract_dir: Path) -> list[Path]:
    extract_root = extract_dir.resolve()
    extract_root.mkdir(parents=True, exist_ok=True)
    extracted_files: list[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                raise ValueError(f"Refusing symlink entry inside archive: {info.filename}")

            member_path = Path(info.filename)
            if member_path.is_absolute():
                raise ValueError(f"Refusing absolute path inside archive: {info.filename}")

            target_path = (extract_root / member_path).resolve()
            if not target_path.is_relative_to(extract_root):
                raise ValueError(f"Zip Slip path traversal detected: {info.filename}")

            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                while True:
                    buf = src.read(CHUNK_SIZE)
                    if not buf:
                        break
                    dst.write(buf)
            extracted_files.append(target_path)

    return extracted_files


def _scan_extracted_artifacts(
    yara_rules: yara.Rules | None,
    extracted_files: list[Path],
    extract_dir: Path,
) -> list[dict[str, Any]]:
    if yara_rules is None:
        return []

    findings: list[dict[str, Any]] = []
    target_names = {"alert.json", "triage_summary.txt"}

    for file_path in extracted_files:
        suffix = file_path.suffix.lower()
        name_lower = file_path.name.lower()
        if suffix != ".dmp" and name_lower not in target_names:
            continue

        rel_path = str(file_path.relative_to(extract_dir.resolve()))
        try:
            matches = yara_rules.match(filepath=str(file_path), timeout=YARA_SCAN_TIMEOUT)
            matched_rules = [m.rule for m in matches]
            findings.append(
                {
                    "file": rel_path,
                    "size_bytes": file_path.stat().st_size,
                    "matched_rules": matched_rules,
                    "scan_status": "matched" if matched_rules else "clean",
                }
            )
        except Exception as exc:
            logger.error("YARA scan error on %s: %s", file_path, exc)
            findings.append(
                {
                    "file": rel_path,
                    "size_bytes": file_path.stat().st_size if file_path.exists() else 0,
                    "matched_rules": [],
                    "scan_status": f"error: {exc}",
                }
            )

    return findings


def _process_archive_sync(
    zip_path: Path,
    extract_dir: Path,
    yara_rules: yara.Rules | None,
) -> tuple[list[Path], list[dict[str, Any]]]:
    extracted = _safe_extract_zip(zip_path, extract_dir)
    yara_results = _scan_extracted_artifacts(yara_rules, extracted, extract_dir)
    return extracted, yara_results


def _build_telegram_html(report: dict[str, Any]) -> str:
    yara_lines = []
    for item in report["yara_results"]:
        file_esc = html.escape(item["file"])
        if item["matched_rules"]:
            rules_esc = html.escape(", ".join(item["matched_rules"]))
            yara_lines.append(f"- <code>{file_esc}</code>: <b>{rules_esc}</b>")
        else:
            status_esc = html.escape(item["scan_status"])
            yara_lines.append(f"- <code>{file_esc}</code>: {status_esc}")

    if not yara_lines:
        yara_block = f"<i>{html.escape(report['yara_note'])}</i>"
    else:
        yara_block = "\n".join(yara_lines)

    return (
        "<b>AutoDFIR Incident Triage Report</b>\n"
        f"<b>Case ID:</b> <code>{html.escape(report['case_id'])}</code>\n"
        f"<b>Hostname:</b> <code>{html.escape(report['hostname'])}</code>\n"
        f"<b>Rule ID:</b> <code>{html.escape(report['rule_id'])}</code>\n"
        f"<b>Target PID:</b> <code>{html.escape(report['target_pid'])}</code>\n"
        f"<b>Chain of Custody (SHA-256):</b> <b>{html.escape(report['integrity_status'])}</b>\n"
        f"<b>Server SHA-256:</b> <code>{html.escape(report['server_sha256'])}</code>\n"
        f"<b>Evidence Path:</b> <code>{html.escape(report['case_dir'])}</code>\n"
        "<b>YARA Scan Results:</b>\n"
        f"{yara_block}"
    )


def _build_plain_report(report: dict[str, Any]) -> str:
    lines = [
        "=== AutoDFIR Incident Triage Report ===",
        f"Case ID          : {report['case_id']}",
        f"Hostname         : {report['hostname']}",
        f"Rule ID          : {report['rule_id']}",
        f"Target PID       : {report['target_pid']}",
        f"SHA-256 Status   : {report['integrity_status']}",
        f"Client SHA-256   : {report['client_sha256']}",
        f"Server SHA-256   : {report['server_sha256']}",
        f"Evidence Path    : {report['case_dir']}",
        f"YARA Engine      : {report['yara_note']}",
    ]
    for item in report["yara_results"]:
        rules_str = ", ".join(item["matched_rules"]) if item["matched_rules"] else item["scan_status"]
        lines.append(f"  - {item['file']} ({item['size_bytes']} bytes): {rules_str}")
    return "\n".join(lines)


async def _send_telegram_notification(report: dict[str, Any]) -> str:
    plain_text = _build_plain_report(report)
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        logger.info("Telegram credentials not configured. Report logged locally:\n%s", plain_text)
        return "logged_only_no_credentials"

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": _build_telegram_html(report),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, json=payload)
            if resp.is_success:
                logger.info("Telegram notification sent for case %s", report["case_id"])
                return "sent"
            logger.error(
                "Telegram API returned HTTP %s for case %s: %s\n%s",
                resp.status_code,
                report["case_id"],
                resp.text,
                plain_text,
            )
            return f"failed_http_{resp.status_code}"
    except Exception as exc:
        logger.error("Telegram delivery failed for case %s: %s\n%s", report["case_id"], exc, plain_text)
        return f"failed_exception: {exc}"


@app.get("/health")
async def health_check() -> JSONResponse:
    evidence_writable = False
    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        evidence_writable = os.access(EVIDENCE_DIR, os.W_OK)
    except OSError:
        evidence_writable = False

    yara_status = getattr(app.state, "yara_status", "unknown")
    overall = "ok" if (yara_status == "loaded" and evidence_writable) else "degraded"

    return JSONResponse(
        status_code=200,
        content={
            "status": overall,
            "evidence_dir": str(EVIDENCE_DIR),
            "evidence_dir_writable": evidence_writable,
            "yara_status": yara_status,
            "yara_rules_path": str(YARA_RULES_PATH),
            "yara_error": getattr(app.state, "yara_error", None),
            "telegram_configured": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID),
        },
    )


@app.post("/upload")
async def upload_evidence(
    file: UploadFile = File(...),
    sha256: str = Form(...),
    hostname: str = Form(...),
    rule_id: str = Form(...),
    target_pid: str = Form("unknown"),
) -> JSONResponse:
    safe_host = _sanitize_token(hostname, "unknown-host")
    safe_rule = _sanitize_token(rule_id, "unknown-rule")
    safe_pid = _sanitize_token(target_pid, "unknown")
    utc_now = datetime.now(timezone.utc)
    case_id = f"Case_{safe_host}_{utc_now.strftime('%Y%m%d_%H%M%S')}_{uuid4().hex[:6]}"
    case_dir = EVIDENCE_DIR / case_id
    zip_path = case_dir / f"{case_id}.zip"
    extract_dir = case_dir / "extracted"

    try:
        case_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.exception("Failed creating case directory %s", case_dir)
        raise HTTPException(status_code=500, detail=f"Storage error: {exc}") from exc

    hasher = hashlib.sha256()
    bytes_received = 0
    try:
        with zip_path.open("wb") as out_fp:
            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                out_fp.write(chunk)
                hasher.update(chunk)
                bytes_received += len(chunk)
    except Exception as exc:
        logger.exception("Failed receiving upload stream for %s", case_id)
        raise HTTPException(status_code=500, detail=f"Upload stream error: {exc}") from exc
    finally:
        await file.close()

    server_sha256 = hasher.hexdigest().lower()
    client_sha256 = sha256.strip().lower()
    integrity_status = "VERIFIED" if server_sha256 == client_sha256 else "MISMATCH"

    if integrity_status == "MISMATCH":
        logger.warning(
            "Chain of Custody SHA-256 MISMATCH for %s (client=%s server=%s)",
            case_id,
            client_sha256,
            server_sha256,
        )
    else:
        logger.info("Chain of Custody SHA-256 VERIFIED for %s (%s)", case_id, server_sha256)

    yara_rules = getattr(app.state, "yara_rules", None)
    yara_status = getattr(app.state, "yara_status", "unloaded")

    try:
        extracted_files, yara_results = await asyncio.to_thread(
            _process_archive_sync, zip_path, extract_dir, yara_rules
        )
    except zipfile.BadZipFile as exc:
        logger.error("Invalid ZIP archive uploaded for %s: %s", case_id, exc)
        raise HTTPException(status_code=400, detail=f"Invalid ZIP archive: {exc}") from exc
    except ValueError as exc:
        logger.error("Unsafe archive rejected for %s: %s", case_id, exc)
        raise HTTPException(status_code=400, detail=f"Unsafe ZIP archive: {exc}") from exc
    except Exception as exc:
        logger.exception("Extraction/YARA processing failed for %s", case_id)
        raise HTTPException(status_code=500, detail=f"Processing error: {exc}") from exc

    yara_note = (
        "scanned"
        if yara_rules is not None
        else f"skipped (yara_status={yara_status})"
    )

    report: dict[str, Any] = {
        "case_id": case_id,
        "received_utc": utc_now.isoformat(),
        "hostname": safe_host,
        "rule_id": safe_rule,
        "target_pid": safe_pid,
        "original_filename": file.filename,
        "archive_size_bytes": bytes_received,
        "client_sha256": client_sha256,
        "server_sha256": server_sha256,
        "integrity_status": integrity_status,
        "case_dir": str(case_dir),
        "zip_path": str(zip_path),
        "extracted_file_count": len(extracted_files),
        "yara_note": yara_note,
        "yara_results": yara_results,
    }

    telegram_status = await _send_telegram_notification(report)
    report["telegram_status"] = telegram_status

    try:
        metadata_path = case_dir / "custody_metadata.json"
        metadata_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except OSError as exc:
        logger.warning("Failed writing custody_metadata.json for %s: %s", case_id, exc)

    return JSONResponse(status_code=200, content=report)


if __name__ == "__main__":
    uvicorn.run(app, host=DFIR_HOST, port=DFIR_PORT)
