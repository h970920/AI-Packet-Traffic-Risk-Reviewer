from app.sample_data import build_sample_pcap
from app.pcap_parser import analyze_pcap_bytes
from app.risk_engine import detect_risks, calculate_risk_score, risk_level


def test_risk_detection_on_sample():
    analysis = analyze_pcap_bytes(build_sample_pcap())
    findings = detect_risks(analysis.packets)
    titles = [f.title for f in findings]
    assert any("포트 스캔" in t for t in titles)
    assert any("평문" in t for t in titles)
    assert any("DNS" in t for t in titles)
    score = calculate_risk_score(findings)
    assert score >= 50
    assert risk_level(score) in {"High", "Critical"}
