from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.pcap_parser import analyze_pcap_bytes
from app.risk_engine import detect_risks, calculate_risk_score, risk_level
from app.ai_engine import ollama_summary, local_rule_based_summary
from app.report import build_markdown_report, build_html_report, records_to_csv
from app.sample_data import build_sample_pcap
from app.log_parsers import parse_zeek_log, parse_fortigate_csv, summarize_logs, correlate_packets_with_logs


st.set_page_config(page_title="AI Packet Traffic Risk Reviewer Pro", page_icon="🛡️", layout="wide")

CUSTOM_CSS = """
<style>
:root { --card-bg: rgba(255,255,255,0.06); --card-border: rgba(255,255,255,0.12); }
.stApp { background: radial-gradient(circle at top left, #152238 0, #0b1020 35%, #070a12 100%); color: #eef3ff; }
.block-container { padding-top: 2.2rem; }
.metric-card { padding: 18px 20px; border-radius: 20px; background: linear-gradient(135deg, rgba(88,166,255,0.16), rgba(255,255,255,0.04)); border: 1px solid var(--card-border); box-shadow: 0 18px 50px rgba(0,0,0,0.25); min-height: 112px; }
.metric-title { font-size: 0.82rem; opacity: .72; margin-bottom: 8px; }
.metric-value { font-size: 1.55rem; font-weight: 800; letter-spacing: -0.04em; overflow-wrap:anywhere; }
.hero { padding: 28px; border-radius: 26px; background: linear-gradient(135deg, rgba(70, 120, 255, .24), rgba(51, 214, 159, .12)); border: 1px solid rgba(255,255,255,.14); margin-bottom: 18px; }
.hero h1 { margin: 0; font-size: 2.2rem; letter-spacing: -0.06em; }
.hero p { opacity: .78; font-size: 1.02rem; margin-top: 10px; }
.finding { padding: 16px 18px; border-radius: 18px; border: 1px solid rgba(255,255,255,.12); background: rgba(255,255,255,.055); margin-bottom: 12px; }
.small-muted { opacity: .65; font-size: .85rem; }
.badge { display:inline-block; padding:4px 10px; border-radius:999px; background:rgba(88,166,255,.22); border:1px solid rgba(88,166,255,.35); margin-right:6px; font-size:.82rem; }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

APP_MODE = os.getenv("APP_MODE", "local").strip().lower()
DEMO_MODE = APP_MODE in {"demo", "web", "cloud"}

if DEMO_MODE:
    st.warning(
        "Demo Mode: 이 웹 데모는 포트폴리오 시연용입니다. "
        "보안상 실제 업무용 PCAP/FortiGate/Zeek 로그 업로드는 비활성화되어 있으며, "
        "민감한 패킷 분석은 GitHub의 Local Windows Version을 사용해 로컬 환경에서 실행하세요."
    )

st.markdown(
    """
<div class="hero">
  <h1>AI Packet Traffic Risk Reviewer Pro</h1>
  <p>PCAP/PCAPNG, Zeek 로그, FortiGate CSV를 함께 분석해 IOC, TLS SNI/JA3, 의심 DNS, 포트스캔, Beaconing, 외부 노출 위험을 실무 관점으로 요약합니다. Local Version은 실제 분석용, Web Demo는 샘플 데이터 시연용으로 분리했습니다.</p>
</div>
""",
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("분석 입력")
    if DEMO_MODE:
        st.success("Web Demo Mode: 샘플 PCAP 기반으로만 시연합니다.")
        use_sample = True
        uploaded = None
        fortigate_file = None
        zeek_file = None
        st.caption("실제 PCAP/로그 업로드 기능은 Local Windows Version에서 사용할 수 있습니다.")
    else:
        use_sample = st.toggle("샘플 PCAP으로 시연", value=True)
        uploaded = st.file_uploader("PCAP/PCAPNG 파일 업로드", type=["pcap", "pcapng"])
        fortigate_file = st.file_uploader("선택: FortiGate Traffic Log CSV", type=["csv"], key="fg")
        zeek_file = st.file_uploader("선택: Zeek conn/dns/http.log", type=["log", "txt", "tsv"], key="zeek")

    st.header("환경 설정")
    internal_networks_text = st.text_area(
        "내부망 CIDR",
        value="10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",
        help="한 줄에 하나씩 입력하세요. 예: 10.10.33.0/24",
    )
    threat_ips_text = st.text_area("선택: 위협 IP IOC", value="", help="한 줄에 하나씩 입력")
    threat_domains_text = st.text_area("선택: 위협 도메인 IOC", value="api.suspicious-c2.xyz", help="한 줄에 하나씩 입력")
    bad_tlds_text = st.text_input("감시 TLD", value="tk,top,xyz,ru,cn,zip,mov,click,quest")

    st.header("AI 요약")
    if DEMO_MODE:
        use_ollama = False
        ollama_model = "local-rule-based"
        st.caption("Web Demo에서는 Ollama 로컬 LLM 연동을 비활성화하고 내장 룰 기반 요약을 사용합니다.")
    else:
        use_ollama = st.toggle("Ollama 로컬 AI 요약 사용", value=False)
        ollama_model = st.text_input("Ollama 모델명", value="llama3.1")
        st.caption("Ollama가 없으면 자동으로 내장 룰 기반 요약을 사용합니다.")

internal_networks = [x.strip() for x in internal_networks_text.splitlines() if x.strip()]
threat_ips = [x.strip() for x in threat_ips_text.splitlines() if x.strip()]
threat_domains = [x.strip() for x in threat_domains_text.splitlines() if x.strip()]
bad_tlds = [x.strip() for x in bad_tlds_text.split(",") if x.strip()]

pcap_bytes = None
source_name = ""
if uploaded is not None:
    pcap_bytes = uploaded.getvalue()
    source_name = uploaded.name
elif use_sample:
    pcap_bytes = build_sample_pcap()
    source_name = "suspicious_traffic_sample.pcap"

if not pcap_bytes:
    st.info("좌측에서 샘플 PCAP을 켜거나 .pcap/.pcapng 파일을 업로드하세요.")
    st.stop()

log_records = []
try:
    if fortigate_file is not None:
        log_records.extend(parse_fortigate_csv(fortigate_file.getvalue().decode("utf-8-sig", errors="replace")))
    if zeek_file is not None:
        log_records.extend(parse_zeek_log(zeek_file.getvalue().decode("utf-8-sig", errors="replace")))
except Exception as exc:
    st.warning(f"로그 파일 파싱 중 일부 오류가 발생했습니다: {exc}")

try:
    analysis = analyze_pcap_bytes(pcap_bytes, internal_networks=internal_networks)
    findings = detect_risks(analysis.packets, threat_ips=threat_ips, threat_domains=threat_domains, bad_tlds=bad_tlds)
    score = calculate_risk_score(findings)
    ai_summary = ollama_summary(analysis.summary, findings, score, ollama_model) if use_ollama else local_rule_based_summary(analysis.summary, findings, score)
except Exception as exc:
    st.error(f"분석 중 오류가 발생했습니다: {exc}")
    st.stop()

summary = analysis.summary
level = risk_level(score)
log_summary = summarize_logs(log_records) if log_records else {}
correlation = correlate_packets_with_logs(summary.get("ioc_ips", []), summary.get("ioc_hosts", []), log_records) if log_records else {}

cols = st.columns(6)
metrics = [
    ("파일", source_name),
    ("패킷 수", f"{summary.get('total_packets', 0):,}"),
    ("분석 구간", f"{summary.get('duration_seconds', 0)}s"),
    ("위험 점수", f"{score}/100"),
    ("위험 등급", level),
    ("로그 매칭", f"{correlation.get('matched_count', 0):,}" if correlation else "-"),
]
for col, (title, value) in zip(cols, metrics):
    with col:
        st.markdown(f"<div class='metric-card'><div class='metric-title'>{title}</div><div class='metric-value'>{value}</div></div>", unsafe_allow_html=True)

if analysis.warnings:
    for w in analysis.warnings:
        st.warning(w)

st.divider()

tabs = st.tabs(["AI 요약", "위험 탐지", "트래픽 통계", "TLS/DNS/IOC", "로그 상관분석", "패킷 테이블", "리포트 다운로드"])

with tabs[0]:
    st.subheader("분석 요약")
    st.markdown(ai_summary)
    st.markdown("""
<span class='badge'>PCAP/PCAPNG</span><span class='badge'>TLS SNI</span><span class='badge'>JA3-like</span><span class='badge'>IOC Matching</span><span class='badge'>MITRE Mapping</span><span class='badge'>Runbook</span>
""", unsafe_allow_html=True)

with tabs[1]:
    st.subheader("Risk Findings")
    for f in findings:
        st.markdown(
            f"""
<div class="finding">
  <b>[{f.severity}] {f.title}</b><br />
  <span class="small-muted">Category: {f.category} / Confidence: {f.confidence} / Score Weight: {f.score}</span><br />
  <span class="small-muted">MITRE: {f.mitre or '-'}</span><br /><br />
  {f.description}<br />
  <span class="small-muted">Evidence: {f.evidence}</span><br /><br />
  <b>Recommendation</b>: {f.recommendation}<br />
  <b>Playbook</b>: <span class="small-muted">{f.playbook}</span>
</div>
""",
            unsafe_allow_html=True,
        )

with tabs[2]:
    c1, c2 = st.columns(2)
    with c1:
        st.subheader("프로토콜 분포")
        df_proto = pd.DataFrame(summary.get("protocols", []))
        if not df_proto.empty:
            st.bar_chart(df_proto.set_index("value"))
        st.subheader("서비스 분포")
        df_services = pd.DataFrame(summary.get("services", []))
        if not df_services.empty:
            st.bar_chart(df_services.set_index("value"))
        st.subheader("상위 출발지")
        st.dataframe(pd.DataFrame(summary.get("top_sources", [])), use_container_width=True)
    with c2:
        st.subheader("목적지 포트")
        df_ports = pd.DataFrame(summary.get("top_destination_ports", []))
        if not df_ports.empty:
            st.bar_chart(df_ports.set_index("value"))
        st.subheader("타임라인")
        df_timeline = pd.DataFrame(summary.get("timeline", []))
        if not df_timeline.empty:
            st.line_chart(df_timeline.set_index("bucket"))
        st.subheader("상위 목적지")
        st.dataframe(pd.DataFrame(summary.get("top_destinations", [])), use_container_width=True)

    st.subheader("상위 Conversation")
    st.dataframe(pd.DataFrame(summary.get("top_conversations", [])), use_container_width=True)

with tabs[3]:
    c1, c2, c3 = st.columns(3)
    with c1:
        st.subheader("DNS Query")
        st.dataframe(pd.DataFrame(summary.get("dns_queries", [])), use_container_width=True, height=360)
        st.subheader("DNS QType")
        st.dataframe(pd.DataFrame(summary.get("dns_qtypes", [])), use_container_width=True)
    with c2:
        st.subheader("HTTP Host")
        st.dataframe(pd.DataFrame(summary.get("http_hosts", [])), use_container_width=True, height=360)
        st.subheader("TLS SNI")
        st.dataframe(pd.DataFrame(summary.get("tls_sni", [])), use_container_width=True)
    with c3:
        st.subheader("TLS JA3-like")
        st.dataframe(pd.DataFrame(summary.get("tls_ja3", [])), use_container_width=True, height=260)
        st.subheader("IOC 후보")
        st.json({"hosts": summary.get("ioc_hosts", [])[:100], "ips": summary.get("ioc_ips", [])[:100]})

with tabs[4]:
    st.subheader("FortiGate / Zeek 로그 상관분석")
    if not log_records:
        st.info("좌측에서 FortiGate CSV 또는 Zeek 로그를 업로드하면 PCAP에서 추출한 IP/도메인과 매칭합니다.")
    else:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("#### 로그 요약")
            st.json(log_summary)
        with c2:
            st.markdown("#### PCAP IOC와 로그 매칭")
            st.metric("Matched Records", correlation.get("matched_count", 0))
        st.dataframe(pd.DataFrame(correlation.get("matched_records", [])), use_container_width=True, height=460)

with tabs[5]:
    records = [p.to_dict() for p in analysis.packets]
    df_packets = pd.DataFrame(records)
    filter_ip = st.text_input("IP/Host/Protocol 빠른 필터", value="")
    if filter_ip and not df_packets.empty:
        mask = df_packets.astype(str).apply(lambda col: col.str.contains(filter_ip, case=False, na=False)).any(axis=1)
        df_packets = df_packets[mask]
    st.dataframe(df_packets, use_container_width=True, height=560)

with tabs[6]:
    records = [p.to_dict() for p in analysis.packets]
    report_md = build_markdown_report(summary, findings, score, ai_summary, log_summary=log_summary)
    report_html = build_html_report(summary, findings, score, ai_summary)
    st.download_button("Markdown 조사 리포트 다운로드", report_md, file_name="ai_packet_risk_report_pro.md", mime="text/markdown")
    st.download_button("HTML 리포트 다운로드", report_html, file_name="ai_packet_risk_report_pro.html", mime="text/html")
    st.download_button("패킷 CSV 다운로드", records_to_csv(records), file_name="packet_records_pro.csv", mime="text/csv")
    st.download_button(
        "분석 JSON 다운로드",
        json.dumps({"summary": summary, "score": score, "level": level, "findings": [f.to_dict() for f in findings], "log_summary": log_summary, "correlation": correlation}, ensure_ascii=False, indent=2),
        file_name="analysis_result_pro.json",
        mime="application/json",
    )
