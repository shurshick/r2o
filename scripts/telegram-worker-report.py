#!/usr/bin/env python3
"""Сверка локальной выгрузки R2O и событий Cloudflare по CF-Ray."""
import argparse
import json
from pathlib import Path
import re


def ray(value):
    if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{16}(?:-[a-zA-Z]{3})?", value):
        return value[:16].lower()
    return None


def numbers(row, keys):
    return {k: row[k] for k in keys if type(row.get(k)) is int and row[k] >= 0}


def worker_event(record):
    meta = record.get("$metadata") or {}
    source = record.get("source", record)
    if not isinstance(meta, dict) or not isinstance(source, dict):
        return None, None
    if isinstance(source.get("message"), dict):
        source = source["message"]
    session = source.get("event") == "d2o_tg_session_end"
    key = ray(meta.get("rayId"))
    if session:
        explicit = ray(source.get("ray"))
        if explicit and key and explicit != key:
            return None, None
        key = explicit or key
    workers = record.get("$workers") or {}
    result = {}
    if isinstance(workers, dict) and workers.get("eventType") == "fetch":
        outcome = workers.get("outcome")
        if outcome in ("ok", "canceled", "responseStreamDisconnected", "exception",
                       "exceededCpu", "exceededMemory"):
            result["outcome"] = outcome
    if session:
        result.update(numbers(source, ("http", "port", "duration_ms", "ws_code", "peer_ws_code",
                                       "bytes_to_tcp", "bytes_to_ws", "tcp_pending_bytes")))
        if source.get("reason") in (
            "ws_peer_close", "tcp_write_error", "tcp_queue_full", "ws_peer_disconnected",
            "tcp_close_timeout", "ws_error", "tcp_eof_with_pending_writes", "tcp_eof",
            "ws_not_open", "ws_send_error", "tcp_read_error", "tcp_socket_error",
            "tcp_open_timeout", "tcp_open_error", "tcp_early_eof", "tcp_early_read_error", "ws_setup_error",
        ):
            result["reason"] = source["reason"]
    return key, result


def compare(sessions, records):
    # Never join by timestamp, domain, DC or requestId. Overlapping exports are common.
    index = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        key, event = worker_event(record)
        if key and event:
            events = index.setdefault(key, [])
            if event not in events:
                events.append(event)
    rows = []
    for session in sessions:
        if not isinstance(session, dict) or session.get("route") != "cloudflare_worker":
            continue
        key = ray(session.get("cf_ray"))
        row = numbers(session, ("id", "worker", "dc", "ended_at_ms", "bytes_from_clients",
                                "bytes_from_upstreams", "ws_close_code"))
        row.update(cf_ray=key, matches=index.get(key, []))
        if type(session.get("is_media")) is bool:
            row["is_media"] = session["is_media"]
        if session.get("timeout") in ("first_response", "media_response", "no_byte_progress"):
            row["timeout"] = session["timeout"]
        rows.append(row)
    return {"worker_rays": len(index), "matched_sessions": sum(bool(r["matches"]) for r in rows),
            "sessions": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("diagnostics", type=Path)
    parser.add_argument("logs", nargs="+", type=Path)
    args = parser.parse_args()

    def records():
        for path in args.logs:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(data, list):
                parser.error("Нужен JSON-массив событий Worker")
            yield from data

    report = json.loads(args.diagnostics.read_text(encoding="utf-8-sig"))
    if not isinstance(report, dict) or not isinstance(report.get("telegram_sessions"), list):
        parser.error("В выгрузке нет telegram_sessions. Скачайте свежий отчёт при работающем прокси.")
    print(json.dumps(compare(report["telegram_sessions"], records()), indent=2))


if __name__ == "__main__":
    main()
