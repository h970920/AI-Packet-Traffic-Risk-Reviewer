from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Tuple
import csv
import io
import ipaddress


@dataclass
class LogRecord:
    source: str
    timestamp: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    src_port: str = ""
    dst_port: str = ""
    protocol: str = ""
    action: str = ""
    host: str = ""
    uri: str = ""
    bytes_sent: int = 0
    raw: Dict[str, Any] | None = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _as_int(value: Any) -> int:
    try:
        return int(str(value).strip())
    except Exception:
        return 0


def _pick(row: Dict[str, Any], *keys: str) -> str:
    lowered = {str(k).lower(): v for k, v in row.items()}
    for key in keys:
        if key.lower() in lowered and lowered[key.lower()] not in (None, ""):
            return str(lowered[key.lower()]).strip()
    return ""


def parse_zeek_log(text: str, source_name: str = "zeek") -> List[LogRecord]:
    """Parse common Zeek TSV logs: conn.log, dns.log, http.log.

    Handles Zeek header lines beginning with #fields. If no Zeek header is found,
    tries tab-separated values with a best-effort header from the first line.
    """
    lines = [line.rstrip("\n") for line in text.splitlines() if line.strip()]
    fields: List[str] = []
    records: List[LogRecord] = []
    data_lines: List[str] = []
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif not line.startswith("#"):
            data_lines.append(line)
    if not fields and data_lines:
        fields = data_lines.pop(0).split("\t")

    for line in data_lines:
        parts = line.split("\t")
        row = {fields[i]: parts[i] if i < len(parts) else "" for i in range(len(fields))}
        rec = LogRecord(
            source=source_name,
            timestamp=_pick(row, "ts"),
            src_ip=_pick(row, "id.orig_h", "src", "srcip", "src_ip"),
            dst_ip=_pick(row, "id.resp_h", "dst", "dstip", "dst_ip"),
            src_port=_pick(row, "id.orig_p", "srcport", "src_port"),
            dst_port=_pick(row, "id.resp_p", "dstport", "dst_port"),
            protocol=_pick(row, "proto"),
            action=_pick(row, "conn_state", "action"),
            host=_pick(row, "query", "host"),
            uri=_pick(row, "uri"),
            bytes_sent=_as_int(_pick(row, "orig_bytes", "request_body_len", "sentbyte", "sent_bytes")),
            raw=row,
        )
        records.append(rec)
    return records


def parse_fortigate_csv(text: str, source_name: str = "fortigate") -> List[LogRecord]:
    """Parse FortiGate traffic log CSV exported from GUI or normalized CSV."""
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample)
    except Exception:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    records: List[LogRecord] = []
    for row in reader:
        rec = LogRecord(
            source=source_name,
            timestamp=_pick(row, "date", "time", "eventtime", "itime"),
            src_ip=_pick(row, "srcip", "src_ip", "src"),
            dst_ip=_pick(row, "dstip", "dst_ip", "dst"),
            src_port=_pick(row, "srcport", "src_port", "sport"),
            dst_port=_pick(row, "dstport", "dst_port", "dport", "service"),
            protocol=_pick(row, "proto", "protocol"),
            action=_pick(row, "action", "policytype"),
            host=_pick(row, "hostname", "url", "domain", "dstname"),
            uri=_pick(row, "url", "uri"),
            bytes_sent=_as_int(_pick(row, "sentbyte", "sent_bytes", "bytes_sent")),
            raw=row,
        )
        records.append(rec)
    return records


def summarize_logs(records: List[LogRecord]) -> Dict[str, Any]:
    def top(values: List[str], limit: int = 15):
        counts: Dict[str, int] = {}
        for v in values:
            if v:
                counts[v] = counts.get(v, 0) + 1
        return [{"value": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)[:limit]]

    return {
        "log_records": len(records),
        "top_log_sources": top([r.src_ip for r in records]),
        "top_log_destinations": top([r.dst_ip for r in records]),
        "top_log_ports": top([str(r.dst_port) for r in records]),
        "top_log_hosts": top([r.host for r in records], 30),
        "actions": top([r.action for r in records]),
    }


def correlate_packets_with_logs(packet_ips: List[str], packet_hosts: List[str], records: List[LogRecord]) -> Dict[str, Any]:
    ips = {x for x in packet_ips if x}
    hosts = {x.lower().strip(".") for x in packet_hosts if x}
    matched = []
    for r in records:
        host = (r.host or "").lower().strip(".")
        if r.src_ip in ips or r.dst_ip in ips or host in hosts:
            matched.append(r.to_dict())
    return {
        "matched_count": len(matched),
        "matched_records": matched[:200],
    }
