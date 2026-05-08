# Portfolio Card Copy

## Card Title

AI Packet Traffic Risk Reviewer Pro

## Short Description

PCAP/PCAPNG 기반 네트워크 트래픽을 분석해 IP·Port·Protocol·DNS·HTTP·TLS 흐름과 IOC 후보를 추출하고, 룰 기반 탐지 및 AI 요약 리포트를 제공하는 보안 분석 도구입니다. 민감한 패킷 파일은 로컬 Windows 환경에서 분석하도록 설계했으며, 웹 데모는 샘플 데이터 기반으로 제공합니다.

## Button Mapping

```text
OPEN  -> Streamlit Web Demo URL
CODE  -> GitHub Repository URL
PDF   -> Runbook PDF URL
```

## Tech Stack

Python, Streamlit, Pandas, Custom PCAP Parser, Rule-based Detection Engine, FortiGate/Zeek Log Correlation, Ollama Optional

## Security Design Message

민감한 PCAP 파일을 외부 서버에 업로드하지 않도록 Local Version과 Web Demo Version을 분리했습니다. 공개 Web Demo에서는 실제 파일 업로드 기능을 비활성화하고 샘플 PCAP만 분석합니다.
