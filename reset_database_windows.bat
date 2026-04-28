@echo off
cd /d C:\HMMS_App
call venv\Scripts\activate
python app.py --reset-db
pause
