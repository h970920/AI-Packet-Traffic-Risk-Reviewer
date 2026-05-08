from app.log_parsers import parse_zeek_log, parse_fortigate_csv, correlate_packets_with_logs


def test_parse_zeek_dns_log():
    text = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\n1.0\tC1\t10.0.0.5\t53000\t8.8.8.8\t53\tudp\texample.com\n"
    rows = parse_zeek_log(text)
    assert len(rows) == 1
    assert rows[0].src_ip == "10.0.0.5"
    assert rows[0].host == "example.com"


def test_parse_fortigate_csv_and_correlate():
    text = "date,srcip,dstip,dstport,action,hostname\n2026-05-08,10.0.0.5,1.1.1.1,443,accept,api.example.com\n"
    rows = parse_fortigate_csv(text)
    assert len(rows) == 1
    assert rows[0].dst_ip == "1.1.1.1"
    corr = correlate_packets_with_logs(["1.1.1.1"], ["api.example.com"], rows)
    assert corr["matched_count"] == 1
