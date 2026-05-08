from __future__ import annotations

from typing import Dict, Any, List
import json
import urllib.request
import urllib.error

from .risk_engine import RiskFinding, risk_level


def build_prompt(summary: Dict[str, Any], findings: List[RiskFinding], score: int) -> str:
    data = {
        "summary": summary,
        "risk_score": score,
        "risk_level": risk_level(score),
        "findings": [f.to_dict() for f in findings],
    }
    return f"""
You are a senior network security analyst. Write a concise Korean analysis report for a PCAP traffic review.
Focus on: key traffic flow, suspicious behaviors, likely causes, and practical next steps for IT/security operators.
Avoid exaggeration. If evidence is weak, clearly say it is heuristic.

Data:
{json.dumps(data, ensure_ascii=False, indent=2)}
""".strip()


def local_rule_based_summary(summary: Dict[str, Any], findings: List[RiskFinding], score: int) -> str:
    lines = []
    lines.append(f"분석 결과 전체 위험 점수는 {score}/100이며, 위험 등급은 {risk_level(score)}입니다.")
    lines.append(f"총 {summary.get('total_packets', 0)}개 패킷, 약 {summary.get('duration_seconds', 0)}초 구간의 트래픽을 분석했습니다.")

    protocols = summary.get("protocols", [])[:5]
    if protocols:
        lines.append("주요 프로토콜은 " + ", ".join([f"{x['value']}({x['count']})" for x in protocols]) + " 순으로 확인되었습니다.")

    top_src = summary.get("top_sources", [])[:3]
    top_dst = summary.get("top_destinations", [])[:3]
    if top_src:
        lines.append("주요 출발지 IP는 " + ", ".join([x["value"] for x in top_src]) + "입니다.")
    if top_dst:
        lines.append("주요 목적지 IP는 " + ", ".join([x["value"] for x in top_dst]) + "입니다.")

    lines.append("\n주요 탐지 결과:")
    for f in findings[:7]:
        lines.append(f"- [{f.severity}] {f.title}: {f.description} 근거: {f.evidence}")

    lines.append("\n권장 후속 조치:")
    for f in findings[:5]:
        lines.append(f"- {f.recommendation}")

    lines.append("\n주의: 본 도구의 탐지는 룰/휴리스틱 기반 보조 분석이며, 실제 침해 여부는 방화벽 로그, EDR, DNS 로그, 단말 프로세스 정보와 함께 교차 검증해야 합니다.")
    return "\n".join(lines)


def ollama_summary(summary: Dict[str, Any], findings: List[RiskFinding], score: int, model: str = "llama3.1") -> str:
    prompt = build_prompt(summary, findings, score)
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        "http://localhost:11434/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            body = json.loads(res.read().decode("utf-8"))
            return body.get("response", "").strip() or local_rule_based_summary(summary, findings, score)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, Exception):
        return local_rule_based_summary(summary, findings, score)
