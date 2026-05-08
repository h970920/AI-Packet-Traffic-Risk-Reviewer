"""Packet/capture parser for AI Packet Traffic Risk Reviewer Pro.

Design goals:
- No hard dependency on Wireshark/tshark so the demo runs on a normal laptop.
- Supports classic PCAP and a practical subset of PCAPNG Enhanced Packet Blocks.
- Parses Ethernet + IPv4 + TCP/UDP/ICMP, DNS questions, HTTP request metadata,
  TLS ClientHello SNI, and a lightweight JA3-like fingerprint.

This is not a forensic-grade parser; it is a security-operations triage parser for
portfolio/demo use. For production IR, correlate with Zeek, firewall, EDR and DNS logs.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict, List, Tuple, Optional, Any
from collections import defaultdict
import hashlib
import ipaddress
import struct
import statistics
import math


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    length: int = 0
    payload_length: int = 0
    tcp_flags: str = ""
    dns_query: str = ""
    dns_qtype: str = ""
    http_host: str = ""
    http_uri: str = ""
    http_method: str = ""
    tls_sni: str = ""
    tls_ja3: str = ""
    tls_version: str = ""
    direction: str = "unknown"
    service: str = ""
    conversation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PcapAnalysis:
    packets: List[PacketRecord]
    summary: Dict[str, Any]
    warnings: List[str]


PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

QTYPE_MAP = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}

TLS_VERSION_MAP = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
GREASE_VALUES = {0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA}


def _read_capture_packets(data: bytes) -> Tuple[List[Tuple[float, bytes]], List[str]]:
    if len(data) < 24:
        raise ValueError("캡처 파일이 너무 작거나 손상되었습니다.")
    warnings: List[str] = []
    magic = data[:4]
    if magic in PCAP_MAGIC:
        return _read_pcap_packets(data), warnings
    if magic == b"\x0a\x0d\x0d\x0a":
        packets, pcapng_warnings = _read_pcapng_packets(data)
        warnings.extend(pcapng_warnings)
        return packets, warnings
    raise ValueError("지원하지 않는 파일 형식입니다. .pcap 또는 기본 .pcapng 파일을 업로드해주세요.")


def _read_pcap_packets(data: bytes) -> List[Tuple[float, bytes]]:
    endian, ts_div = PCAP_MAGIC[data[:4]]
    offset = 24
    packets: List[Tuple[float, bytes]] = []
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if incl_len <= 0 or offset + incl_len > len(data):
            break
        packets.append((ts_sec + ts_frac / ts_div, data[offset:offset + incl_len]))
        offset += incl_len
    return packets


def _read_pcapng_packets(data: bytes) -> Tuple[List[Tuple[float, bytes]], List[str]]:
    """Read a practical subset of PCAPNG.

    Supports Section Header, Interface Description and Enhanced Packet Blocks.
    Assumes Ethernet link type. Timestamp resolution defaults to microseconds.
    """
    offset = 0
    endian = "<"
    interface_ts_res = defaultdict(lambda: 1_000_000)
    interface_link_type = defaultdict(lambda: 1)
    packets: List[Tuple[float, bytes]] = []
    warnings: List[str] = []

    while offset + 12 <= len(data):
        block_type = struct.unpack(endian + "I", data[offset:offset + 4])[0]
        block_len = struct.unpack(endian + "I", data[offset + 4:offset + 8])[0]
        if block_len < 12 or offset + block_len > len(data):
            break
        body = data[offset + 8:offset + block_len - 4]

        if block_type == 0x0A0D0D0A:  # Section Header Block
            if len(body) >= 4:
                bom = body[:4]
                if bom == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                elif bom == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
        elif block_type == 0x00000001:  # Interface Description Block
            if len(body) >= 8:
                idx = len(interface_link_type)
                link_type = struct.unpack(endian + "H", body[:2])[0]
                interface_link_type[idx] = link_type
                if link_type != 1:
                    warnings.append(f"PCAPNG interface {idx} linktype={link_type}는 Ethernet이 아니므로 일부 패킷이 누락될 수 있습니다.")
        elif block_type == 0x00000006:  # Enhanced Packet Block
            if len(body) >= 20:
                iface_id, ts_high, ts_low, cap_len, _orig_len = struct.unpack(endian + "IIIII", body[:20])
                frame = body[20:20 + cap_len]
                if interface_link_type[iface_id] == 1:
                    ts_raw = (ts_high << 32) | ts_low
                    ts = ts_raw / interface_ts_res[iface_id]
                    packets.append((ts, frame))
        offset += block_len

    if not packets:
        warnings.append("PCAPNG에서 Enhanced Packet Block을 찾지 못했거나 Ethernet 캡처가 아닙니다.")
    return packets, warnings


def _ip_to_str(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def _in_internal_networks(ip: str, networks: List[str]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip)
        for net in networks:
            try:
                if ip_obj in ipaddress.ip_network(net, strict=False):
                    return True
            except Exception:
                continue
        return ip_obj.is_private
    except Exception:
        return False


def _parse_tcp_flags(value: int) -> str:
    flags = []
    mapping = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]
    for bit, name in mapping:
        if value & bit:
            flags.append(name)
    return ",".join(flags)


def _decode_dns_name(payload: bytes, offset: int = 12) -> Tuple[str, int]:
    labels = []
    jumps = 0
    visited = set()
    original_offset = offset
    consumed = 0
    jumped = False
    while offset < len(payload) and jumps < 20:
        if offset in visited:
            break
        visited.add(offset)
        length = payload[offset]
        if length == 0:
            if not jumped:
                consumed = offset - original_offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(payload):
                break
            pointer = ((length & 0x3F) << 8) | payload[offset + 1]
            if not jumped:
                consumed = offset - original_offset + 2
            offset = pointer
            jumped = True
            jumps += 1
            continue
        offset += 1
        if offset + length > len(payload):
            break
        labels.append(payload[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), consumed


def _parse_dns_question(payload: bytes) -> Tuple[str, str]:
    if len(payload) < 12:
        return "", ""
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if qdcount < 1:
        return "", ""
    name, consumed = _decode_dns_name(payload, 12)
    qtype = ""
    qtype_offset = 12 + consumed
    if consumed and qtype_offset + 4 <= len(payload):
        qtype_num = struct.unpack("!H", payload[qtype_offset:qtype_offset + 2])[0]
        qtype = QTYPE_MAP.get(qtype_num, str(qtype_num))
    return name, qtype


def _parse_http(payload: bytes) -> Tuple[str, str, str]:
    if not payload:
        return "", "", ""
    text = payload[:4096].decode("latin-1", errors="ignore")
    first_line = text.split("\r\n", 1)[0]
    methods = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ")
    if not first_line.startswith(methods):
        return "", "", ""
    parts = first_line.split()
    method = parts[0] if parts else ""
    uri = parts[1] if len(parts) >= 2 else ""
    host = ""
    for line in text.split("\r\n"):
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    return method, host, uri


def _u16_list(raw: bytes) -> List[int]:
    return [struct.unpack("!H", raw[i:i + 2])[0] for i in range(0, len(raw) - 1, 2)]


def _clean_ja3_values(values: List[int]) -> str:
    return "-".join(str(v) for v in values if v not in GREASE_VALUES)


def _parse_tls_client_hello(payload: bytes) -> Tuple[str, str, str]:
    """Return (sni, ja3_hash, tls_version)."""
    if len(payload) < 11 or payload[0] != 0x16:  # TLS handshake record
        return "", "", ""
    record_version = struct.unpack("!H", payload[1:3])[0]
    record_len = struct.unpack("!H", payload[3:5])[0]
    if len(payload) < 5 + record_len or payload[5] != 0x01:  # ClientHello
        return "", "", TLS_VERSION_MAP.get(record_version, hex(record_version))

    hs_len = int.from_bytes(payload[6:9], "big")
    body = payload[9:9 + hs_len]
    if len(body) < 38:
        return "", "", TLS_VERSION_MAP.get(record_version, hex(record_version))
    client_version = struct.unpack("!H", body[0:2])[0]
    pos = 2 + 32
    if pos >= len(body):
        return "", "", TLS_VERSION_MAP.get(client_version, hex(client_version))
    session_id_len = body[pos]
    pos += 1 + session_id_len
    if pos + 2 > len(body):
        return "", "", TLS_VERSION_MAP.get(client_version, hex(client_version))
    cipher_len = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    ciphers = _u16_list(body[pos:pos + cipher_len])
    pos += cipher_len
    if pos >= len(body):
        ja3 = f"{client_version},{_clean_ja3_values(ciphers)},,,"
        return "", hashlib.md5(ja3.encode()).hexdigest(), TLS_VERSION_MAP.get(client_version, hex(client_version))
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        ja3 = f"{client_version},{_clean_ja3_values(ciphers)},,,"
        return "", hashlib.md5(ja3.encode()).hexdigest(), TLS_VERSION_MAP.get(client_version, hex(client_version))
    ext_len = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    end = min(len(body), pos + ext_len)
    ext_types: List[int] = []
    elliptic_curves: List[int] = []
    ec_point_formats: List[int] = []
    sni = ""
    while pos + 4 <= end:
        etype = struct.unpack("!H", body[pos:pos + 2])[0]
        elen = struct.unpack("!H", body[pos + 2:pos + 4])[0]
        pos += 4
        edata = body[pos:pos + elen]
        pos += elen
        ext_types.append(etype)
        if etype == 0 and len(edata) >= 5:  # server_name
            list_len = struct.unpack("!H", edata[:2])[0]
            p = 2
            while p + 3 <= min(len(edata), 2 + list_len):
                name_type = edata[p]
                name_len = struct.unpack("!H", edata[p + 1:p + 3])[0]
                p += 3
                if name_type == 0 and p + name_len <= len(edata):
                    sni = edata[p:p + name_len].decode("utf-8", errors="replace")
                    break
                p += name_len
        elif etype == 10 and len(edata) >= 2:  # supported_groups
            glen = struct.unpack("!H", edata[:2])[0]
            elliptic_curves = _u16_list(edata[2:2 + glen])
        elif etype == 11 and len(edata) >= 1:
            plen = edata[0]
            ec_point_formats = list(edata[1:1 + plen])

    ja3 = f"{client_version},{_clean_ja3_values(ciphers)},{_clean_ja3_values(ext_types)},{_clean_ja3_values(elliptic_curves)},{'-'.join(str(x) for x in ec_point_formats)}"
    return sni, hashlib.md5(ja3.encode()).hexdigest(), TLS_VERSION_MAP.get(client_version, hex(client_version))


def _service_name(protocol: str, dst_port: Optional[int]) -> str:
    mapping = {21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 3389: "RDP"}
    if protocol in ("DNS", "HTTP", "TLS"):
        return protocol
    if dst_port in mapping:
        return mapping[dst_port]
    return protocol


def _parse_packet(ts: float, frame: bytes, internal_networks: List[str]) -> Optional[PacketRecord]:
    if len(frame) < 14:
        return None
    ether_type = struct.unpack("!H", frame[12:14])[0]
    if ether_type == 0x8100 and len(frame) >= 18:  # VLAN tag
        ether_type = struct.unpack("!H", frame[16:18])[0]
        ip_start = 18
    else:
        ip_start = 14
    if ether_type != 0x0800:
        return None

    if len(frame) < ip_start + 20:
        return None
    version_ihl = frame[ip_start]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(frame) < ip_start + ihl:
        return None

    total_len = struct.unpack("!H", frame[ip_start + 2:ip_start + 4])[0]
    proto_num = frame[ip_start + 9]
    src_ip = _ip_to_str(frame[ip_start + 12:ip_start + 16])
    dst_ip = _ip_to_str(frame[ip_start + 16:ip_start + 20])
    payload_start = ip_start + ihl
    ip_payload = frame[payload_start:ip_start + total_len] if total_len else frame[payload_start:]

    protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, f"IP-{proto_num}")
    record = PacketRecord(timestamp=ts, src_ip=src_ip, dst_ip=dst_ip, protocol=protocol, length=len(frame), payload_length=len(ip_payload))

    src_internal = _in_internal_networks(src_ip, internal_networks)
    dst_internal = _in_internal_networks(dst_ip, internal_networks)
    if src_internal and not dst_internal:
        record.direction = "internal_to_external"
    elif not src_internal and dst_internal:
        record.direction = "external_to_internal"
    elif src_internal and dst_internal:
        record.direction = "internal"
    else:
        record.direction = "external"

    if proto_num == 6 and len(ip_payload) >= 20:
        src_port, dst_port = struct.unpack("!HH", ip_payload[:4])
        data_offset = (ip_payload[12] >> 4) * 4
        flags = ip_payload[13]
        tcp_payload = ip_payload[data_offset:] if len(ip_payload) >= data_offset else b""
        record.src_port = src_port
        record.dst_port = dst_port
        record.payload_length = len(tcp_payload)
        record.tcp_flags = _parse_tcp_flags(flags)
        method, host, uri = _parse_http(tcp_payload)
        if method or host or uri:
            record.protocol = "HTTP"
            record.http_method = method
            record.http_host = host
            record.http_uri = uri
        else:
            sni, ja3, tls_version = _parse_tls_client_hello(tcp_payload)
            if sni or ja3:
                record.protocol = "TLS"
                record.tls_sni = sni
                record.tls_ja3 = ja3
                record.tls_version = tls_version
    elif proto_num == 17 and len(ip_payload) >= 8:
        src_port, dst_port, udp_len = struct.unpack("!HHH", ip_payload[:6])
        udp_payload = ip_payload[8:udp_len] if udp_len and udp_len <= len(ip_payload) else ip_payload[8:]
        record.src_port = src_port
        record.dst_port = dst_port
        record.payload_length = len(udp_payload)
        if src_port == 53 or dst_port == 53:
            record.protocol = "DNS"
            record.dns_query, record.dns_qtype = _parse_dns_question(udp_payload)

    record.service = _service_name(record.protocol, record.dst_port)
    if record.src_port and record.dst_port:
        record.conversation = f"{record.src_ip}:{record.src_port} → {record.dst_ip}:{record.dst_port}"
    else:
        record.conversation = f"{record.src_ip} → {record.dst_ip}"
    return record


def analyze_pcap_bytes(data: bytes, internal_networks: Optional[List[str]] = None) -> PcapAnalysis:
    internal_networks = internal_networks or ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    raw_packets, warnings = _read_capture_packets(data)
    packets: List[PacketRecord] = []

    for ts, frame in raw_packets:
        parsed = _parse_packet(ts, frame, internal_networks)
        if parsed:
            packets.append(parsed)

    if not packets:
        warnings.append("분석 가능한 IPv4/TCP/UDP 패킷을 찾지 못했습니다.")

    return PcapAnalysis(packets=packets, summary=build_summary(packets), warnings=warnings)


def build_summary(packets: List[PacketRecord]) -> Dict[str, Any]:
    def top_counts(values: List[Any], limit: int = 10) -> List[Dict[str, Any]]:
        counts: Dict[str, int] = {}
        for v in values:
            if v in (None, ""):
                continue
            counts[str(v)] = counts.get(str(v), 0) + 1
        return [{"value": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)[:limit]]

    timestamps = [p.timestamp for p in packets]
    duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0
    ports = [p.dst_port for p in packets if p.dst_port]
    packet_lengths = [p.length for p in packets]
    payload_lengths = [p.payload_length for p in packets]
    conversations = [p.conversation for p in packets]

    # per-minute-ish timeline; for short captures, use relative seconds.
    timeline_counts: Dict[str, int] = {}
    if timestamps:
        start = min(timestamps)
        bucket = 60 if duration >= 300 else 1
        for p in packets:
            rel = int((p.timestamp - start) // bucket) * bucket
            label = f"+{rel}s" if bucket == 1 else f"+{rel//60}m"
            timeline_counts[label] = timeline_counts.get(label, 0) + 1

    host_iocs = sorted({x for p in packets for x in [p.dns_query, p.http_host, p.tls_sni] if x})[:500]
    external_destinations = sorted({p.dst_ip for p in packets if p.direction == "internal_to_external"})[:500]

    return {
        "total_packets": len(packets),
        "duration_seconds": round(duration, 3),
        "total_bytes": sum(packet_lengths),
        "total_payload_bytes": sum(payload_lengths),
        "avg_packet_size": round(statistics.mean(packet_lengths), 2) if packet_lengths else 0,
        "max_packet_size": max(packet_lengths) if packet_lengths else 0,
        "protocols": top_counts([p.protocol for p in packets]),
        "services": top_counts([p.service for p in packets], 20),
        "top_sources": top_counts([p.src_ip for p in packets]),
        "top_destinations": top_counts([p.dst_ip for p in packets]),
        "top_conversations": top_counts(conversations, 20),
        "top_destination_ports": top_counts(ports, 20),
        "directions": top_counts([p.direction for p in packets]),
        "dns_queries": top_counts([p.dns_query for p in packets if p.dns_query], 50),
        "dns_qtypes": top_counts([p.dns_qtype for p in packets if p.dns_qtype], 20),
        "http_hosts": top_counts([p.http_host for p in packets if p.http_host], 50),
        "tls_sni": top_counts([p.tls_sni for p in packets if p.tls_sni], 50),
        "tls_ja3": top_counts([p.tls_ja3 for p in packets if p.tls_ja3], 50),
        "external_destinations": external_destinations,
        "ioc_hosts": host_iocs,
        "ioc_ips": external_destinations,
        "timeline": [{"bucket": k, "count": v} for k, v in timeline_counts.items()],
    }
