from app.sample_data import build_sample_pcap
from app.pcap_parser import analyze_pcap_bytes


def test_sample_pcap_parse():
    data = build_sample_pcap()
    analysis = analyze_pcap_bytes(data)
    assert analysis.summary["total_packets"] >= 20
    protocols = {x["value"] for x in analysis.summary["protocols"]}
    assert "DNS" in protocols
    assert "HTTP" in protocols
    assert any(p.dns_query for p in analysis.packets)
    assert any(p.http_host for p in analysis.packets)
    assert any(p.tls_sni for p in analysis.packets)
    assert any(p.tls_ja3 for p in analysis.packets)
