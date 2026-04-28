#!/bin/bash
cd "$HOME/Documents/HMMS_App" || exit 1
if [ ! -d "venv" ]; then
  python3 -m venv venv
fi
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
