#!/bin/bash
cd "$HOME/Documents/HMMS_App" || exit 1
source venv/bin/activate
python3 app.py --reset-db
