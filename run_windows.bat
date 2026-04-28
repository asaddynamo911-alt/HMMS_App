@echo off
cd /d C:\HMMS_App
IF NOT EXIST venv (
  python -m venv venv
)
call venv\Scripts\activate
pip install -r requirements.txt
python app.py
pause
