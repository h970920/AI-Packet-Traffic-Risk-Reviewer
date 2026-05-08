from __future__ import annotations

from datetime import datetime
from typing import Dict, Any, List
import csv
import html
import io
import json

from .risk_engine import RiskFinding, risk_level


def build_markdown_report(summary: Dict[str, Any], findings: List[RiskFinding], score: int, ai_summary: str, log_summary: Dict[str, Any] | None = None) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md = []
    md.append("# AI Packet Traffic Risk Reviewer Pro Report")
    md.append("")
    md.append(f"- Generated: {now}")
    md.append(f"- Risk Score: **{score}/100**")
    md.append(f"- Risk Level: **{risk_level(score)}**")
    md.append(f"- Total Packets: {summary.get('total_packets', 0)}")
    md.append(f"- Duration: {summary.get('duration_seconds', 0)} sec")
    md.append(f"- Total Bytes: {summary.get('total_bytes', 0)}")
    md.append(f"- Total Payload Bytes: {summary.get('total_payload_bytes', 0)}")
    md.append("")
    md.append("## Executive / Analyst Summary")
    md.append(ai_summary)
    md.append("")
    md.append("## Key Statistics")
    for key in ["protocols", "services", "top_sources", "top_destinations", "top_conversations", "top_destination_ports", "directions", "dns_queries", "http_hosts", "tls_sni", "tls_ja3"]:
        md.append(f"### {key}")
        values = summary.get(key, [])
        if not values:
            md.append("- None")
        else:
            for item in values[:25]:
                md.append(f"- {item.get('value')}: {item.get('count')}")
        md.append("")

    if log_summary:
        md.append("## Firewall / Zeek Log Summary")
        for key, value in log_summary.items():
            md.append(f"### {key}")
            if isinstance(value, list):
                for item in value[:20]:
                    md.append(f"- {item.get('value')}: {item.get('count')}")
            else:
                md.append(f"- {value}")
            md.append("")

    md.append("## Risk Findings")
    for i, finding in enumerate(findings, 1):
        md.append(f"### {i}. [{finding.severity}] {finding.title}")
        md.append(f"- Category: {finding.category}")
        md.append(f"- Confidence: {finding.confidence}")
        if finding.mitre:
            md.append(f"- MITRE ATT&CK: {finding.mitre}")
        md.append(f"- Description: {finding.description}")
        md.append(f"- Evidence: {finding.evidence}")
        md.append(f"- Recommendation: {finding.recommendation}")
        if finding.playbook:
            md.append(f"- Playbook: {finding.playbook}")
        md.append("")
    md.append("## Incident Triage Checklist")
    md.extend([
        "- [ ] 캡처 시간대와 사용자/자산 정보를 확인한다.",
        "- [ ] 방화벽 세션 로그에서 동일 출발지/목적지 흐름을 확대 조회한다.",
        "- [ ] EDR/백신 콘솔에서 동일 시간대 프로세스·탐지 이력을 확인한다.",
        "- [ ] DNS/프록시 로그로 도메인 질의와 웹 접근을 교차 검증한다.",
        "- [ ] 외부 IP·도메인 평판을 조회하고 필요 시 임시 차단한다.",
        "- [ ] 정상 업무 트래픽으로 확인되면 예외 기준과 근거를 문서화한다.",
    ])
    md.append("")
    md.append("## Disclaimer")
    md.append("This tool provides heuristic analysis for security operations support. It does not replace formal incident response, EDR telemetry, firewall logs, or expert forensic review.")
    return "\n".join(md)


def build_html_report(summary: Dict[str, Any], findings: List[RiskFinding], score: int, ai_summary: str) -> str:
    md = build_markdown_report(summary, findings, score, ai_summary)
    # Lightweight HTML without external dependency.
    rows = "".join(
        f"<tr><td>{html.escape(f.severity)}</td><td>{html.escape(f.category)}</td><td>{html.escape(f.title)}</td><td>{html.escape(f.evidence)}</td><td>{html.escape(f.recommendation)}</td></tr>"
        for f in findings
    )
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><title>AI Packet Risk Report</title>
<style>
body{{font-family:Arial,'Noto Sans KR',sans-serif;background:#0b1020;color:#eef3ff;margin:0;padding:32px}}
.card{{background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.14);border-radius:18px;padding:20px;margin:14px 0}}
table{{width:100%;border-collapse:collapse;background:rgba(255,255,255,.04)}}td,th{{border-bottom:1px solid rgba(255,255,255,.12);padding:10px;text-align:left;vertical-align:top}}th{{color:#9cc7ff}}
pre{{white-space:pre-wrap;line-height:1.55}}
.badge{{display:inline-block;padding:8px 12px;border-radius:999px;background:#1f6feb;color:white;font-weight:700}}
</style></head><body>
<h1>AI Packet Traffic Risk Reviewer Pro Report</h1>
<div class="card"><span class="badge">Risk {score}/100 · {html.escape(risk_level(score))}</span><p>Total packets: {summary.get('total_packets', 0)} · Duration: {summary.get('duration_seconds', 0)}s</p></div>
<div class="card"><h2>Analyst Summary</h2><pre>{html.escape(ai_summary)}</pre></div>
<div class="card"><h2>Risk Findings</h2><table><thead><tr><th>Severity</th><th>Category</th><th>Title</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>{rows}</tbody></table></div>
<div class="card"><h2>Raw Summary JSON</h2><pre>{html.escape(json.dumps(summary, ensure_ascii=False, indent=2))}</pre></div>
</body></html>"""


def records_to_csv(records: List[Dict[str, Any]]) -> str:
    if not records:
        return ""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=list(records[0].keys()))
    writer.writeheader()
    writer.writerows(records)
    return out.getvalue()
