# Hostel and Mess Management System (HMMS)

A complete local database-driven Hostel and Mess Management System built with Flask and SQLite. It includes student registration, room and bed allocation, meal plan management, daily meal recording, fee ledger generation, payment tracking, complaint ticketing, role-based access control, booking/time-slot management, progress milestones, reports, and seed data.

## 1. Recommended folder locations

### macOS
Save/extract this project folder here:

```bash
/Users/YOUR_MAC_USERNAME/Documents/HMMS_App
```

Example:

```bash
cd ~/Documents/HMMS_App
```

### Windows
Save/extract this project folder here:

```powershell
C:\HMMS_App
```

Example:

```powershell
cd C:\HMMS_App
```

## 2. Install Python

Install Python 3.10 or newer.

Check installation:

```bash
python3 --version
```

On Windows:

```powershell
python --version
```

## 3. Create virtual environment

### macOS

```bash
cd ~/Documents/HMMS_App
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Windows

```powershell
cd C:\HMMS_App
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## 4. Run the app

### macOS

```bash
python3 app.py
```

### Windows

```powershell
python app.py
```

Open your browser and go to:

```text
http://127.0.0.1:5000
```

## 5. Demo login accounts

| Role | Email | Password |
|---|---|---|
| Admin/Warden | admin@hmms.local | admin123 |
| Accounts Staff | accounts@hmms.local | accounts123 |
| Mess Manager | mess@hmms.local | mess123 |
| Student | student1@hmms.local | student123 |
| Student | student2@hmms.local | student123 |

## 6. Reset database

To recreate the database with seed data:

```bash
python app.py --reset-db
```

On Windows:

```powershell
python app.py --reset-db
```

## 7. Main modules

- Secure login and role-based dashboard
- Student profile registration
- Room, bed and allocation management
- Allocation history tracking
- Meal plans and daily meal consumption logging
- Fee ledger generation and payment recording
- Complaint ticketing system with status history
- Booking details and time-slot allocation
- Project/service progress milestone tracker
- Reports dashboard with occupancy, fees, meals and complaints
- Audit log for important actions

## 8. Notes

This app is designed for local dissertation/project demonstration. It uses SQLite, so no external database installation is required.
