# Deployment Guide

이 프로젝트는 보안상 **Local Version**과 **Web Demo Version**을 분리합니다.

## 1. GitHub 업로드

```bash
git init
git add .
git commit -m "Initial commit: AI Packet Traffic Risk Reviewer Pro"
git branch -M main
git remote add origin https://github.com/<YOUR_ID>/ai-packet-traffic-risk-reviewer.git
git push -u origin main
```

## 2. Local Windows Version

실제 PCAP/FortiGate/Zeek 로그 분석은 로컬에서 실행합니다.

```bash
pip install -r requirements.txt
streamlit run app/main.py
```

Windows에서는 `run_app.bat`를 실행합니다.

## 3. Portfolio Web Demo Version

Streamlit Community Cloud에서 아래 파일을 main file로 지정합니다.

```text
streamlit_app.py
```

`streamlit_app.py`는 `APP_MODE=demo`를 강제로 설정합니다. 따라서 공개 웹 데모에서는 실제 파일 업로드와 Ollama 연동이 비활성화되고, 샘플 PCAP 기반 시연만 가능합니다.

## 4. Portfolio Button Mapping

```text
OPEN  -> Streamlit Web Demo URL
CODE  -> GitHub Repository URL
PDF   -> Runbook PDF URL
```

## 5. Demo Banner Message

웹 데모 화면 상단에는 다음 보안 안내가 표시됩니다.

> Demo Mode: 이 웹 데모는 포트폴리오 시연용입니다. 보안상 실제 업무용 PCAP/FortiGate/Zeek 로그 업로드는 비활성화되어 있으며, 민감한 패킷 분석은 GitHub의 Local Windows Version을 사용해 로컬 환경에서 실행하세요.
