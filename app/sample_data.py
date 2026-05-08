from __future__ import annotations

import struct
import time
from typing import List


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def _ethernet() -> bytes:
    return b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)


def _ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1) -> bytes:
    ver_ihl = 0x45
    tos = 0
    total = 20 + len(payload)
    flags_frag = 0
    ttl = 64
    header = struct.pack("!BBHHHBBH4s4s", ver_ihl, tos, total, ident, flags_frag, ttl, proto, 0, _ip_bytes(src), _ip_bytes(dst))
    csum = _checksum(header)
    return struct.pack("!BBHHHBBH4s4s", ver_ihl, tos, total, ident, flags_frag, ttl, proto, csum, _ip_bytes(src), _ip_bytes(dst)) + payload


def _tcp(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    seq = 1
    ack = 0
    data_offset = 5 << 4
    window = 8192
    urg = 0
    tcp_header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, flags, window, 0, urg)
    pseudo = _ip_bytes(src_ip) + _ip_bytes(dst_ip) + struct.pack("!BBH", 0, 6, len(tcp_header) + len(payload))
    csum = _checksum(pseudo + tcp_header + payload)
    tcp_header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, flags, window, csum, urg)
    return tcp_header + payload


def _udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = _ip_bytes(src_ip) + _ip_bytes(dst_ip) + struct.pack("!BBH", 0, 17, length)
    csum = _checksum(pseudo + header + payload)
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def _dns_query(domain: str) -> bytes:
    txid = 0x1234
    flags = 0x0100
    qdcount = 1
    header = struct.pack("!HHHHHH", txid, flags, qdcount, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def _tls_client_hello_sni(server_name: str) -> bytes:
    # Minimal TLS ClientHello with SNI. Good enough for the built-in parser demo.
    client_version = b"\x03\x03"
    random = b"R" * 32
    session_id = b""
    ciphers = b"\x13\x01\x13\x02\xc0\x2f\x00\x9c"
    compression = b"\x00"
    name = server_name.encode()
    server_name_ext_body = struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name
    server_name_ext = struct.pack("!HH", 0, len(server_name_ext_body)) + server_name_ext_body
    supported_groups_body = struct.pack("!H", 4) + struct.pack("!HH", 23, 29)
    supported_groups_ext = struct.pack("!HH", 10, len(supported_groups_body)) + supported_groups_body
    ec_formats_body = b"\x01\x00"
    ec_formats_ext = struct.pack("!HH", 11, len(ec_formats_body)) + ec_formats_body
    extensions = server_name_ext + supported_groups_ext + ec_formats_ext
    body = (
        client_version + random + bytes([len(session_id)]) + session_id +
        struct.pack("!H", len(ciphers)) + ciphers +
        bytes([len(compression)]) + compression +
        struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _frame(src: str, dst: str, proto: int, l4_payload: bytes, ident: int) -> bytes:
    return _ethernet() + _ipv4(src, dst, proto, l4_payload, ident)


def build_sample_pcap() -> bytes:
    frames: List[bytes] = []
    ident = 1
    # Normal DNS
    udp = _udp("10.10.33.24", "8.8.8.8", 53000, 53, _dns_query("example.com"))
    frames.append(_frame("10.10.33.24", "8.8.8.8", 17, udp, ident)); ident += 1
    # Suspicious DNS
    domain = "a" * 32 + "." + "b" * 32 + ".xyz"
    udp = _udp("10.10.33.24", "8.8.8.8", 53001, 53, _dns_query(domain))
    frames.append(_frame("10.10.33.24", "8.8.8.8", 17, udp, ident)); ident += 1
    # Cleartext HTTP
    http = b"GET /login HTTP/1.1\r\nHost: legacy.example.local\r\nUser-Agent: Demo\r\n\r\n"
    tcp = _tcp("10.10.33.24", "93.184.216.34", 49152, 80, 0x18, http)
    frames.append(_frame("10.10.33.24", "93.184.216.34", 6, tcp, ident)); ident += 1
    # TLS ClientHello with SNI and JA3-like fingerprint
    tls = _tls_client_hello_sni("api.suspicious-c2.xyz")
    tcp = _tcp("10.10.33.24", "104.21.10.10", 49153, 443, 0x18, tls)
    frames.append(_frame("10.10.33.24", "104.21.10.10", 6, tcp, ident)); ident += 1

    # Port scan style SYNs
    for port in [21,22,23,25,53,80,110,139,143,389,443,445,3389]:
        tcp = _tcp("10.10.33.24", "10.10.36.233", 40000 + port % 1000, port, 0x02)
        frames.append(_frame("10.10.33.24", "10.10.36.233", 6, tcp, ident)); ident += 1
    # Direct IP web connections
    for i in range(12):
        dst = f"1.1.1.{i+1}"
        tcp = _tcp("10.10.33.24", dst, 50000 + i, 443, 0x02)
        frames.append(_frame("10.10.33.24", dst, 6, tcp, ident)); ident += 1

    pcap = bytearray()
    pcap += struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    base = int(time.time())
    for idx, frame in enumerate(frames):
        pcap += struct.pack("<IIII", base + idx // 3, (idx % 3) * 100000, len(frame), len(frame))
        pcap += frame
    return bytes(pcap)


if __name__ == "__main__":
    with open("sample_data/suspicious_traffic_sample.pcap", "wb") as f:
        f.write(build_sample_pcap())
