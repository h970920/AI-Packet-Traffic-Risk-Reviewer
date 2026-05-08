# AI Packet Traffic Risk Reviewer Pro

PCAP/PCAPNG 파일을 업로드하면 네트워크 트래픽 흐름, 프로토콜/포트 통계, DNS/HTTP/TLS 흔적, IOC 매칭, 의심 패턴을 분석하고 보안 운영 관점의 리포트를 생성하는 AI 보조 패킷 분석 도구입니다.

> 포트폴리오 목적: Wireshark처럼 패킷을 직접 열람하는 도구가 아니라, 보안/IT 인프라 운영자가 PCAP 파일을 빠르게 이해하고 초기 위험 판단을 할 수 있도록 돕는 분석 대시보드입니다.


## 운영 방식: Local Version + Web Demo Version

이 프로젝트는 민감한 패킷 파일을 외부 서버에 업로드하지 않도록 **실무용 Local Version**과 **포트폴리오용 Web Demo Version**을 분리했습니다.

| 구분 | 목적 | 실행 파일 | 실제 PCAP 업로드 | Ollama 연동 | 권장 용도 |
|---|---|---|---:|---:|---|
| Local Windows Version | 실제 분석 | `app/main.py` 또는 `run_app.bat` | 가능 | 가능 | 사내/개인 로컬 분석 |
| Web Demo Version | 포트폴리오 시연 | `streamlit_app.py` 또는 `run_demo.bat` | 비활성화 | 비활성화 | 샘플 데이터 기반 공개 데모 |

웹 데모에서는 샘플 PCAP만 분석되며, 실제 업무용 PCAP/FortiGate/Zeek 로그 업로드는 비활성화됩니다. 이 구조는 보안 민감 데이터를 외부 서버에 올리지 않는 운영 원칙을 보여주기 위한 설계입니다.

## Pro 버전 주요 기능

- PCAP 및 기본 PCAPNG 업로드 기반 트래픽 분석
- IPv4 / TCP / UDP / ICMP / DNS / HTTP / TLS ClientHello 기본 파싱
- TLS SNI 추출
- JA3-like TLS ClientHello Fingerprint 추출
- Source/Destination IP 통계
- 프로토콜, 서비스, 목적지 포트 분포
- DNS Query / QType / HTTP Host / URI 추출
- 내부망 → 외부망 / 외부망 → 내부망 통신 흐름 식별
- 포트 스캔 의심 탐지
- 평문 프로토콜 사용 탐지
- 의심 DNS Query 탐지
- DNS 없이 직접 IP 기반 웹 통신 탐지
- 외부 → 내부 고위험 포트 접근 탐지
- Beaconing 의심 패턴 탐지
- 사용자 입력 IOC IP/Domain 매칭
- MITRE ATT&CK 매핑
- Finding별 실무 Playbook 제공
- FortiGate Traffic Log CSV 상관분석
- Zeek conn.log / dns.log / http.log 상관분석
- 위험 점수 및 위험 등급 산정
- Ollama 연동 기반 로컬 AI 요약 옵션
- Markdown / HTML / CSV / JSON 리포트 다운로드

## 기술 스택

- Python
- Streamlit
- Pandas
- 내장 PCAP/PCAPNG Parser
- Rule-based Risk Engine
- Optional: Ollama Local LLM

## 실행 방법

```bash
pip install -r requirements.txt
streamlit run app/main.py
```

Windows에서는 아래 파일을 실행해도 됩니다.

```text
run_app.bat
```

## 웹 데모 모드 실행

포트폴리오 시연용 Demo Mode는 실제 업로드 기능을 비활성화하고 샘플 PCAP만 사용합니다.

```bash
streamlit run streamlit_app.py
```

Windows에서는 아래 파일을 실행해도 됩니다.

```text
run_demo.bat
```

Streamlit Community Cloud 배포 시에는 main file을 아래처럼 지정합니다.

```text
streamlit_app.py
```

## 테스트 방법

```bash
pytest -q
```

Windows에서는 아래 파일을 실행해도 됩니다.

```text
run_tests.bat
```

## Ollama 연동 선택사항

로컬 AI 요약을 사용하려면 Ollama를 설치한 뒤 모델을 내려받습니다.

```bash
ollama pull llama3.1
ollama serve
```

이후 앱 좌측 사이드바에서 `Ollama 로컬 AI 요약 사용`을 켜면 됩니다.
Ollama가 없거나 호출에 실패하면 자동으로 내장 룰 기반 요약을 사용합니다.

## 실무형 사용 시나리오

### 1. 장애/침해 의심 PCAP 1차 분석

1. 방화벽, 단말, 서버에서 캡처한 PCAP/PCAPNG 업로드
2. 내부망 CIDR 입력
3. AI 요약과 Risk Findings 확인
4. IOC 후보 IP/Domain 확인
5. Markdown 또는 HTML 리포트 다운로드

### 2. FortiGate 로그와 PCAP 교차검증

1. PCAP 업로드
2. FortiGate Traffic Log CSV 업로드
3. `로그 상관분석` 탭에서 PCAP IOC와 로그 매칭 확인
4. 같은 출발지/목적지/도메인이 방화벽 로그에 남았는지 확인

### 3. Zeek 로그 기반 보강 분석

1. Zeek `conn.log`, `dns.log`, `http.log` 중 하나를 업로드
2. PCAP에서 추출한 IP/도메인과 로그 레코드 매칭
3. DNS/HTTP/Connection 로그의 장기 흔적을 함께 검토

## 프로젝트 구조

```text
ai-packet-traffic-risk-reviewer/
├─ app/
│  ├─ main.py              # Streamlit UI
│  ├─ pcap_parser.py       # PCAP/PCAPNG 파서, DNS/HTTP/TLS 추출
│  ├─ risk_engine.py       # 위험 탐지 룰, MITRE/Playbook 매핑
│  ├─ log_parsers.py       # FortiGate CSV / Zeek 로그 파서
│  ├─ ai_engine.py         # Ollama/룰 기반 요약
│  ├─ report.py            # Markdown/HTML/CSV 리포트
│  └─ sample_data.py       # 샘플 PCAP 생성
├─ tests/
│  ├─ test_parser.py
│  ├─ test_risk_engine.py
│  └─ test_log_parsers.py
├─ streamlit_app.py      # Streamlit Cloud Web Demo 진입점
├─ DEPLOYMENT.md         # GitHub/Streamlit 배포 가이드
├─ run_app.bat           # Windows Local Version 실행
├─ run_demo.bat          # Windows Demo Mode 실행
├─ requirements.txt
└─ README.md
```

## 탐지 룰 설명

| 룰 | 설명 |
|---|---|
| 포트 스캔 의심 | 동일 출발지/목적지 조합에서 다수 포트 접근 시 탐지 |
| 다수 외부 IP 통신 | 내부 단말이 여러 외부 IP로 연결 시 탐지 |
| SYN 요청 과다 | SYN 패킷이 과도하게 발생한 출발지 탐지 |
| 평문 프로토콜 사용 | HTTP, FTP, Telnet 등 암호화되지 않은 통신 탐지 |
| 의심 DNS Query | 길거나 난독화된 형태, 일부 위험 TLD Query 탐지 |
| 직접 IP 기반 웹 통신 | DNS Query 없이 외부 IP 80/443 통신이 반복되는 패턴 탐지 |
| 외부 노출 민감 서비스 | 외부에서 내부 SMB/RDP/DB 포트 접근 시 탐지 |
| Beaconing 의심 | 동일 목적지로 일정 간격 반복 통신 시 탐지 |
| IOC 매칭 | 사용자가 입력한 위협 IP/Domain과 트래픽 매칭 |


## 포트폴리오 사이트 연결 방식

기존 포트폴리오 사이트의 카드 버튼은 아래처럼 연결하는 것을 권장합니다.

```text
OPEN  -> Streamlit Web Demo URL
CODE  -> GitHub Repository URL
PDF   -> Runbook PDF URL
```

소개 문구에는 다음 보안 설계를 함께 강조할 수 있습니다.

> 민감한 PCAP 파일을 외부 서버에 업로드하지 않도록 로컬 Windows 환경에서 실행되는 분석 도구로 설계했으며, 공개 웹 데모는 샘플 데이터 기반으로만 제공합니다.

## 포트폴리오 소개 문구

AI Packet Traffic Risk Reviewer Pro는 PCAP/PCAPNG 기반 네트워크 패킷 데이터를 분석해 통신 흐름, 프로토콜, 포트, DNS/HTTP/TLS 흔적과 IOC를 시각화하고 AI 기반 보안 위험 요약 리포트를 생성하는 패킷 분석 보조 도구입니다. FortiGate·Zeek 로그 상관분석과 MITRE 기반 Runbook을 제공해 보안 운영자의 초기 침해 징후 분석을 지원합니다.

## 주의사항

이 도구는 보안 운영 보조 및 포트폴리오 목적의 휴리스틱 분석 도구입니다. 실제 침해 여부 판단에는 방화벽 로그, EDR, DNS 로그, 프록시 로그, 단말 프로세스 정보 등과 함께 교차 검증이 필요합니다.
