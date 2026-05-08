@echo off
cd /d %~dp0
set APP_MODE=demo
python -m pip install -r requirements.txt
python -m streamlit run streamlit_app.py
pause
