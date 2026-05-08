from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Iterable, Optional
from collections import defaultdict
import ipaddress
import math
import re
import statistics

from .pcap_parser import PacketRecord


@dataclass
class RiskFinding:
    severity: str
    category: str
    title: str
    description: str
    evidence: str
    recommendation: str
    score: int
    confidence: str = "Medium"
    mitre: str = ""
    playbook: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


DEFAULT_BAD_TLDS = {"tk", "top", "xyz", "ru", "cn", "zip", "mov", "click", "quest"}
DEFAULT_CLEAR_PORTS = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP"}
DEFAULT_HIGH_RISK_PORTS = {445: "SMB", 3389: "RDP", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch"}


def _is_public_ip(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return not (obj.is_private or obj.is_loopback or obj.is_multicast or obj.is_reserved or obj.is_link_local)
    except Exception:
        return False


def _normalize_iocs(items: Optional[Iterable[str]]) -> set[str]:
    return {str(x).strip().lower() for x in (items or []) if str(x).strip()}


def calculate_risk_score(findings: List[RiskFinding]) -> int:
    if not findings:
        return 5
    weighted = sum(f.score for f in findings)
    # Cap, but let multiple criticals quickly approach 100.
    return max(5, min(100, weighted))


def risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _domain_entropy(domain: str) -> float:
    s = domain.split(".")[0].lower()
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def _is_suspicious_domain(domain: str, bad_tlds: set[str]) -> bool:
    q = domain.lower().strip(".")
    labels = q.split(".")
    if not labels:
        return False
    tld = labels[-1]
    first = labels[0]
    return (
        len(q) > 80
        or len(first) > 28
        or _domain_entropy(q) > 3.8 and len(first) >= 16
        or bool(re.search(r"[a-z0-9]{24,}", first))
        or tld in bad_tlds
    )


def detect_risks(
    packets: List[PacketRecord],
    threat_ips: Optional[Iterable[str]] = None,
    threat_domains: Optional[Iterable[str]] = None,
    bad_tlds: Optional[Iterable[str]] = None,
) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    threat_ips_set = _normalize_iocs(threat_ips)
    threat_domains_set = _normalize_iocs(threat_domains)
    bad_tld_set = _normalize_iocs(bad_tlds) or DEFAULT_BAD_TLDS

    by_src_dst_ports = defaultdict(set)
    by_src_public_dst = defaultdict(set)
    by_src_syn = defaultdict(int)
    cleartext = []
    suspicious_dns = []
    direct_ip_web = defaultdict(int)
    inbound = []
    inbound_sensitive = []
    ioc_hits = []
    tls_without_sni = defaultdict(int)
    sni_mismatch = []
    outbound_payload = defaultdict(int)
    times_by_pair = defaultdict(list)
    repeated_dns = defaultdict(int)

    for p in packets:
        if p.dst_port:
            by_src_dst_ports[(p.src_ip, p.dst_ip)].add(p.dst_port)
        if _is_public_ip(p.dst_ip):
            by_src_public_dst[p.src_ip].add(p.dst_ip)
        if p.protocol in ("TCP", "HTTP", "TLS") and "SYN" in p.tcp_flags and "ACK" not in p.tcp_flags:
            by_src_syn[p.src_ip] += 1
        if p.dst_port in DEFAULT_CLEAR_PORTS or p.protocol == "HTTP":
            cleartext.append(p)
        if p.dns_query:
            q = p.dns_query.lower().strip(".")
            repeated_dns[(p.src_ip, q)] += 1
            if _is_suspicious_domain(q, bad_tld_set):
                suspicious_dns.append(q)
        if p.direction == "internal_to_external" and _is_public_ip(p.dst_ip) and p.dst_port in (80, 443) and not p.dns_query:
            direct_ip_web[p.src_ip] += 1
        if p.direction == "external_to_internal":
            inbound.append(p)
            if p.dst_port in DEFAULT_HIGH_RISK_PORTS:
                inbound_sensitive.append(p)
        if p.direction == "internal_to_external":
            outbound_payload[p.src_ip] += p.payload_length
        if p.dst_port == 443 and p.protocol == "TCP" and p.payload_length == 0:
            tls_without_sni[p.src_ip] += 1
        if p.tls_sni and p.dst_ip and p.tls_sni.replace(".", "").isdigit():
            sni_mismatch.append(p)
        for host in [p.dns_query, p.http_host, p.tls_sni]:
            if host and host.lower().strip(".") in threat_domains_set:
                ioc_hits.append(f"domain={host} src={p.src_ip} dst={p.dst_ip}")
        if p.dst_ip.lower() in threat_ips_set or p.src_ip.lower() in threat_ips_set:
            ioc_hits.append(f"ip={p.src_ip}->{p.dst_ip} port={p.dst_port}")
        if p.dst_port:
            key = (p.src_ip, p.dst_ip, p.dst_port)
            times_by_pair[key].append(p.timestamp)

    for (src, dst), ports in by_src_dst_ports.items():
        if len(ports) >= 8:
            findings.append(RiskFinding(
                severity="High",
                category="Reconnaissance",
                title="포트 스캔 의심",
                description=f"{src}에서 {dst} 대상으로 짧은 캡처 내 다수 포트 접근이 확인되었습니다.",
                evidence=f"destination_ports={sorted(list(ports))[:40]}, unique_count={len(ports)}",
                recommendation="해당 단말의 프로세스/EDR 로그를 확인하고, 내부망 스캔 허용 기준과 방화벽 정책을 점검하세요.",
                score=25,
                confidence="High",
                mitre="T1046 Network Service Discovery",
                playbook="1) 출발지 단말 사용자/프로세스 확인 2) EDR 탐지 이력 조회 3) 방화벽 세션 로그에서 동일 시간대 확대 조회 4) 승인된 취약점 진단 여부 확인",
            ))

    for src, dsts in by_src_public_dst.items():
        if len(dsts) >= 20:
            findings.append(RiskFinding(
                severity="Medium",
                category="External Communication",
                title="다수 외부 IP 통신",
                description=f"{src}에서 다수의 외부 IP로 연결을 시도했습니다.",
                evidence=f"unique_public_destinations={len(dsts)}",
                recommendation="정상 브라우징/업데이트 트래픽인지 확인하고, DNS/프록시 로그 및 목적지 ASN/평판을 비교하세요.",
                score=15,
                confidence="Medium",
                mitre="T1105 Ingress Tool Transfer / T1071 Application Layer Protocol",
                playbook="1) 상위 목적지 IP 평판 조회 2) DNS 질의 존재 여부 확인 3) 사용자 행위와 업무시간 비교 4) 반복 목적지 차단 검토",
            ))

    for src, count in by_src_syn.items():
        if count >= 30:
            findings.append(RiskFinding(
                severity="Medium",
                category="Connection Pattern",
                title="SYN 요청 과다",
                description=f"{src}에서 SYN 패킷이 과도하게 관측되었습니다.",
                evidence=f"syn_count={count}",
                recommendation="세션 성공률, RST 응답, 동일 시간대 방화벽 로그를 확인하세요.",
                score=15,
                confidence="Medium",
                mitre="T1046 Network Service Discovery",
                playbook="1) SYN/RST 비율 확인 2) 단말 네트워크 도구 실행 여부 확인 3) 동일 패턴 반복 시 격리/차단",
            ))

    if cleartext:
        sample = cleartext[:8]
        findings.append(RiskFinding(
            severity="Medium",
            category="Cleartext Protocol",
            title="평문 프로토콜 사용 탐지",
            description="암호화되지 않은 프로토콜 또는 HTTP 통신이 관측되었습니다.",
            evidence=", ".join([f"{p.src_ip}->{p.dst_ip}:{p.dst_port}/{p.protocol}" for p in sample]),
            recommendation="가능하면 HTTPS/SSH/SFTP/LDAPS 등 암호화 프로토콜로 전환하고, 계정정보 전송 여부를 점검하세요.",
            score=12,
            confidence="High",
            mitre="T1040 Network Sniffing",
            playbook="1) HTTP URI/Host 확인 2) 계정정보·토큰 노출 여부 확인 3) 서비스 암호화 전환 계획 수립",
        ))

    if suspicious_dns:
        findings.append(RiskFinding(
            severity="High",
            category="DNS",
            title="의심 DNS Query 탐지",
            description="길이가 길거나 난독화된 형태 또는 위험 TLD의 DNS Query가 확인되었습니다.",
            evidence=", ".join(sorted(set(suspicious_dns))[:12]),
            recommendation="DNS 터널링 또는 악성코드 C2 가능성을 검토하고, 도메인 평판 조회 및 단말 점검을 수행하세요.",
            score=22,
            confidence="Medium",
            mitre="T1071.004 Application Layer Protocol: DNS",
            playbook="1) 해당 도메인 평판 조회 2) 동일 도메인 반복 질의 추적 3) DNS 서버 로그와 단말 프로세스 연계 4) 임시 차단 검토",
        ))

    for src, count in direct_ip_web.items():
        if count >= 10:
            findings.append(RiskFinding(
                severity="Medium",
                category="C2 Heuristic",
                title="DNS 없이 직접 IP 기반 웹 통신 다수",
                description=f"{src}에서 외부 IP의 80/443 포트로 직접 연결하는 패턴이 반복되었습니다.",
                evidence=f"direct_ip_web_connections={count}",
                recommendation="정상 앱 통신인지 확인하고, 목적지 IP 평판 및 프로세스 연결 정보를 확인하세요.",
                score=18,
                confidence="Medium",
                mitre="T1071.001 Web Protocols",
                playbook="1) netstat/EDR로 프로세스 매핑 2) 목적지 IP 평판 조회 3) 동일 주기 반복 여부 확인 4) 필요 시 egress 정책 제한",
            ))

    if inbound_sensitive:
        sample = inbound_sensitive[:10]
        findings.append(RiskFinding(
            severity="High",
            category="Inbound Exposure",
            title="외부에서 내부 고위험 서비스 접근 탐지",
            description="외부 IP에서 내부망의 SMB/RDP/DB 등 민감 서비스 포트로 접근하는 흐름이 관측되었습니다.",
            evidence=", ".join([f"{p.src_ip}->{p.dst_ip}:{p.dst_port}" for p in sample]),
            recommendation="공개 의도 여부를 확인하고, NAT/VIP/방화벽 정책 및 접근 허용 대역을 즉시 점검하세요.",
            score=25,
            confidence="High",
            mitre="T1021 Remote Services",
            playbook="1) VIP/NAT 정책 확인 2) 허용 출발지 제한 3) 성공 로그인 로그 확인 4) 외부 노출 필요 없으면 즉시 차단",
        ))
    elif len(inbound) >= 10:
        findings.append(RiskFinding(
            severity="Medium",
            category="Inbound Exposure",
            title="외부에서 내부로 유입되는 통신 관측",
            description="외부 IP에서 내부 대역으로 들어오는 통신이 다수 관측되었습니다.",
            evidence=f"external_to_internal_packets={len(inbound)}",
            recommendation="공개 서비스 여부, NAT/VIP 정책, 접근 허용 범위가 의도된 것인지 점검하세요.",
            score=15,
            confidence="Medium",
            mitre="T1190 Exploit Public-Facing Application",
            playbook="1) 외부 공개 서비스 목록과 대조 2) WAF/방화벽 로그 확인 3) 불필요 인바운드 차단",
        ))

    if ioc_hits:
        findings.append(RiskFinding(
            severity="Critical",
            category="Threat Intelligence",
            title="사용자 제공 IOC 매칭",
            description="업로드/입력한 위협 IP 또는 도메인과 일치하는 트래픽이 확인되었습니다.",
            evidence="; ".join(ioc_hits[:20]),
            recommendation="해당 단말과 목적지를 우선 조사하고, 방화벽/EDR/DNS 차단 정책 적용 여부를 검토하세요.",
            score=35,
            confidence="High",
            mitre="T1071 Command and Control",
            playbook="1) IOC 출처와 유효기간 확인 2) 동일 IOC 과거 로그 조회 3) 단말 격리 판단 4) 차단 및 재발 탐지 룰 등록",
        ))

    # Beaconing heuristic: same src/dst/port intervals with low variance.
    beacon_evidence = []
    for (src, dst, port), times in times_by_pair.items():
        if len(times) >= 6:
            times = sorted(times)
            intervals = [b - a for a, b in zip(times, times[1:])]
            if len(intervals) >= 5 and statistics.mean(intervals) > 0:
                avg = statistics.mean(intervals)
                stdev = statistics.pstdev(intervals)
                if avg >= 1 and stdev / avg < 0.25:
                    beacon_evidence.append(f"{src}->{dst}:{port} avg_interval={avg:.1f}s count={len(times)}")
    if beacon_evidence:
        findings.append(RiskFinding(
            severity="Medium",
            category="Beaconing",
            title="주기적 통신 Beaconing 의심",
            description="동일 목적지로 일정한 간격의 반복 통신이 관측되었습니다.",
            evidence="; ".join(beacon_evidence[:10]),
            recommendation="정상 에이전트/업데이트 주기인지 확인하고, 목적지 평판과 프로세스 정보를 교차 확인하세요.",
            score=18,
            confidence="Medium",
            mitre="T1071 Command and Control",
            playbook="1) 목적지 평판 조회 2) 에이전트/업데이트 서버 여부 확인 3) 24시간 로그에서 반복성 확인",
        ))

    repeated = [f"{src} {domain} count={count}" for (src, domain), count in repeated_dns.items() if count >= 10]
    if repeated:
        findings.append(RiskFinding(
            severity="Low",
            category="DNS",
            title="동일 DNS Query 반복",
            description="동일 출발지에서 같은 도메인을 반복 질의했습니다.",
            evidence="; ".join(repeated[:10]),
            recommendation="DNS 실패/재시도, 에이전트 설정 오류, C2 재접속 시도 가능성을 구분하세요.",
            score=8,
            confidence="Low",
            mitre="T1071.004 Application Layer Protocol: DNS",
            playbook="1) NXDOMAIN 여부 확인 2) DNS 서버 응답 로그 확인 3) 애플리케이션 재시도 설정 확인",
        ))

    if not findings and packets:
        findings.append(RiskFinding(
            severity="Low",
            category="Baseline",
            title="명확한 고위험 징후 없음",
            description="현재 내장 룰 기준으로 명확한 고위험 패턴은 확인되지 않았습니다.",
            evidence=f"analyzed_packets={len(packets)}",
            recommendation="캡처 시간이 짧을 수 있으므로 방화벽/EDR/DNS 로그와 함께 교차 확인하세요.",
            score=5,
            confidence="Medium",
            mitre="",
            playbook="1) 캡처 시간 확대 2) 방화벽/EDR 로그와 교차 확인 3) 업무 기준 정상 트래픽 베이스라인 수립",
        ))

    return findings
