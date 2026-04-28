import os, sqlite3, sys
from datetime import datetime, date
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
import hashlib, hmac, secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'hmms.db')
app = Flask(__name__)
app.secret_key = 'change-this-local-demo-secret-key'

ROLES = ['ADMIN','ACCOUNTS','MESS','STUDENT']

def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 120000).hex()
    return f'pbkdf2_sha256${salt}${digest}'

def check_password(stored, password):
    try:
        method, salt, digest = stored.split('$', 2)
        if method != 'pbkdf2_sha256': return False
        new_digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 120000).hex()
        return hmac.compare_digest(digest, new_digest)
    except Exception:
        return False


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def execute(sql, params=()):
    db = get_db(); cur = db.execute(sql, params); db.commit(); return cur

def query(sql, params=()):
    return get_db().execute(sql, params).fetchall()

def one(sql, params=()):
    return get_db().execute(sql, params).fetchone()

def log_action(action, details=''):
    uid = session.get('user_id')
    execute('INSERT INTO audit_log(user_id, action, details, created_at) VALUES(?,?,?,?)',
            (uid, action, details, datetime.now().isoformat(timespec='seconds')))

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get('user_id'):
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper

def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get('user_id'):
                return redirect(url_for('login'))
            if session.get('role') not in roles:
                flash('Access denied for your role.', 'error')
                return redirect(url_for('dashboard'))
            return fn(*args, **kwargs)
        return wrapper
    return deco

@app.context_processor
def inject_user():
    return dict(current_user=session)

SCHEMA = r'''
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('ADMIN','ACCOUNTS','MESS','STUDENT')),
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS students(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER UNIQUE,
 student_no TEXT NOT NULL UNIQUE,
 full_name TEXT NOT NULL,
 program TEXT,
 phone TEXT,
 emergency_contact TEXT,
 created_at TEXT NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS rooms(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 room_no TEXT NOT NULL UNIQUE,
 floor TEXT,
 capacity INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS beds(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 room_id INTEGER NOT NULL,
 bed_no TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'AVAILABLE' CHECK(status IN ('AVAILABLE','OCCUPIED','MAINTENANCE')),
 UNIQUE(room_id, bed_no),
 FOREIGN KEY(room_id) REFERENCES rooms(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS allocations(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 student_id INTEGER NOT NULL,
 bed_id INTEGER NOT NULL,
 start_date TEXT NOT NULL,
 end_date TEXT,
 status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','ENDED','CANCELLED')),
 approved_by INTEGER,
 notes TEXT,
 created_at TEXT NOT NULL,
 FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE,
 FOREIGN KEY(bed_id) REFERENCES beds(id) ON DELETE CASCADE,
 FOREIGN KEY(approved_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_active_student_alloc ON allocations(student_id) WHERE status='ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS ux_active_bed_alloc ON allocations(bed_id) WHERE status='ACTIVE';
CREATE TABLE IF NOT EXISTS allocation_history(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 allocation_id INTEGER NOT NULL,
 event TEXT NOT NULL,
 remarks TEXT,
 changed_by INTEGER,
 created_at TEXT NOT NULL,
 FOREIGN KEY(allocation_id) REFERENCES allocations(id) ON DELETE CASCADE,
 FOREIGN KEY(changed_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS meal_plans(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL UNIQUE,
 breakfast_rate REAL NOT NULL,
 lunch_rate REAL NOT NULL,
 dinner_rate REAL NOT NULL,
 monthly_base REAL NOT NULL DEFAULT 0,
 active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS meal_consumption(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 student_id INTEGER NOT NULL,
 meal_plan_id INTEGER NOT NULL,
 meal_date TEXT NOT NULL,
 meal_type TEXT NOT NULL CHECK(meal_type IN ('BREAKFAST','LUNCH','DINNER')),
 recorded_by INTEGER,
 created_at TEXT NOT NULL,
 UNIQUE(student_id, meal_date, meal_type),
 FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE,
 FOREIGN KEY(meal_plan_id) REFERENCES meal_plans(id),
 FOREIGN KEY(recorded_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS fee_ledgers(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 student_id INTEGER NOT NULL,
 period TEXT NOT NULL,
 hostel_fee REAL NOT NULL DEFAULT 0,
 mess_fee REAL NOT NULL DEFAULT 0,
 adjustments REAL NOT NULL DEFAULT 0,
 total_amount REAL NOT NULL,
 status TEXT NOT NULL DEFAULT 'UNPAID' CHECK(status IN ('UNPAID','PARTIAL','PAID')),
 generated_by INTEGER,
 created_at TEXT NOT NULL,
 UNIQUE(student_id, period),
 FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE,
 FOREIGN KEY(generated_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS payments(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ledger_id INTEGER NOT NULL,
 amount REAL NOT NULL CHECK(amount > 0),
 method TEXT NOT NULL,
 reference_no TEXT,
 recorded_by INTEGER,
 created_at TEXT NOT NULL,
 FOREIGN KEY(ledger_id) REFERENCES fee_ledgers(id) ON DELETE CASCADE,
 FOREIGN KEY(recorded_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS complaints(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 student_id INTEGER NOT NULL,
 category TEXT NOT NULL,
 priority TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(priority IN ('LOW','MEDIUM','HIGH','URGENT')),
 title TEXT NOT NULL,
 description TEXT NOT NULL,
 assigned_to INTEGER,
 current_status TEXT NOT NULL DEFAULT 'SUBMITTED',
 created_at TEXT NOT NULL,
 FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE,
 FOREIGN KEY(assigned_to) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS complaint_updates(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 complaint_id INTEGER NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('SUBMITTED','UNDER_REVIEW','IN_PROGRESS','RESOLVED','CLOSED','REJECTED')),
 remarks TEXT,
 updated_by INTEGER,
 created_at TEXT NOT NULL,
 FOREIGN KEY(complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
 FOREIGN KEY(updated_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS bookings(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 student_id INTEGER NOT NULL,
 booking_type TEXT NOT NULL,
 requested_date TEXT NOT NULL,
 time_slot TEXT NOT NULL,
 details TEXT,
 status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','APPROVED','REJECTED','COMPLETED')),
 handled_by INTEGER,
 created_at TEXT NOT NULL,
 UNIQUE(student_id, requested_date, time_slot, booking_type),
 FOREIGN KEY(student_id) REFERENCES students(id) ON DELETE CASCADE,
 FOREIGN KEY(handled_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS milestones(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 description TEXT,
 progress INTEGER NOT NULL DEFAULT 0 CHECK(progress BETWEEN 0 AND 100),
 status TEXT NOT NULL DEFAULT 'NOT_STARTED' CHECK(status IN ('NOT_STARTED','IN_PROGRESS','DONE','BLOCKED')),
 due_date TEXT,
 updated_by INTEGER,
 created_at TEXT NOT NULL,
 FOREIGN KEY(updated_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER,
 action TEXT NOT NULL,
 details TEXT,
 created_at TEXT NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
);
'''


def init_db(reset=False):
    if reset and os.path.exists(DB_PATH): os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.execute('PRAGMA foreign_keys=ON')
    conn.executescript(SCHEMA)
    c = conn.cursor()
    if c.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0:
        now = datetime.now().isoformat(timespec='seconds')
        users = [
            ('System Admin','admin@hmms.local','admin123','ADMIN'),
            ('Accounts Officer','accounts@hmms.local','accounts123','ACCOUNTS'),
            ('Mess Manager','mess@hmms.local','mess123','MESS'),
            ('Ali Khan','student1@hmms.local','student123','STUDENT'),
            ('Sara Ahmed','student2@hmms.local','student123','STUDENT')]
        for n,e,p,r in users:
            c.execute('INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)',(n,e,hash_password(p),r,now))
        c.execute('INSERT INTO students(user_id,student_no,full_name,program,phone,emergency_contact,created_at) VALUES(?,?,?,?,?,?,?)',(4,'STU-001','Ali Khan','BS Computer Science','03000000001','Father: 03001111111',now))
        c.execute('INSERT INTO students(user_id,student_no,full_name,program,phone,emergency_contact,created_at) VALUES(?,?,?,?,?,?,?)',(5,'STU-002','Sara Ahmed','BBA','03000000002','Brother: 03002222222',now))
        for room_no,floor,cap in [('A-101','Ground',2),('A-102','Ground',2),('B-201','First',3)]:
            c.execute('INSERT INTO rooms(room_no,floor,capacity) VALUES(?,?,?)',(room_no,floor,cap)); rid=c.lastrowid
            for i in range(1,cap+1): c.execute('INSERT INTO beds(room_id,bed_no,status) VALUES(?,?,?)',(rid,f'B{i}','AVAILABLE'))
        c.execute('INSERT INTO meal_plans(name,breakfast_rate,lunch_rate,dinner_rate,monthly_base) VALUES(?,?,?,?,?)',('Standard Plan',120,220,220,1500))
        c.execute('INSERT INTO meal_plans(name,breakfast_rate,lunch_rate,dinner_rate,monthly_base) VALUES(?,?,?,?,?)',('Economy Plan',90,180,180,1000))
        c.execute('INSERT INTO milestones(title,description,progress,status,due_date,updated_by,created_at) VALUES(?,?,?,?,?,?,?)',('Requirement Analysis','Confirm student, hostel, mess, accounts and complaint requirements.',100,'DONE',str(date.today()),1,now))
        c.execute('INSERT INTO milestones(title,description,progress,status,due_date,updated_by,created_at) VALUES(?,?,?,?,?,?,?)',('Database Implementation','Create normalized SQLite schema with constraints and audit records.',100,'DONE',str(date.today()),1,now))
        c.execute('INSERT INTO milestones(title,description,progress,status,due_date,updated_by,created_at) VALUES(?,?,?,?,?,?,?)',('User Acceptance Testing','Run real-life tests for allocation, meals, fees and complaints.',65,'IN_PROGRESS',str(date.today()),1,now))
        conn.commit()
    conn.close()

@app.route('/')
def index():
    return redirect(url_for('dashboard') if session.get('user_id') else url_for('login'))

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower(); password = request.form['password']
        user = one('SELECT * FROM users WHERE email=? AND active=1',(email,))
        if user and check_password(user['password_hash'], password):
            session.clear(); session.update(user_id=user['id'], name=user['name'], role=user['role'], email=user['email'])
            log_action('LOGIN', f'{email} logged in')
            return redirect(url_for('dashboard'))
        flash('Invalid email or password.', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear(); return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    stats = {
        'students': one('SELECT COUNT(*) c FROM students')['c'],
        'rooms': one('SELECT COUNT(*) c FROM rooms')['c'],
        'occupied': one("SELECT COUNT(*) c FROM beds WHERE status='OCCUPIED'")['c'],
        'complaints': one("SELECT COUNT(*) c FROM complaints WHERE current_status NOT IN ('CLOSED','REJECTED')")['c'],
        'unpaid': one("SELECT COALESCE(SUM(total_amount - COALESCE((SELECT SUM(amount) FROM payments p WHERE p.ledger_id=fee_ledgers.id),0)),0) c FROM fee_ledgers WHERE status!='PAID'")['c']
    }
    milestones = query('SELECT * FROM milestones ORDER BY id DESC LIMIT 6')
    recent = query('SELECT a.*, u.name FROM audit_log a LEFT JOIN users u ON a.user_id=u.id ORDER BY a.id DESC LIMIT 8')
    return render_template('dashboard.html', stats=stats, milestones=milestones, recent=recent)

@app.route('/students', methods=['GET','POST'])
@login_required
@roles_required('ADMIN')
def students():
    if request.method == 'POST':
        now=datetime.now().isoformat(timespec='seconds')
        name=request.form['full_name']; email=request.form['email'].strip().lower(); password=request.form.get('password') or 'student123'
        try:
            cur=execute('INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)',(name,email,hash_password(password),'STUDENT',now))
            execute('INSERT INTO students(user_id,student_no,full_name,program,phone,emergency_contact,created_at) VALUES(?,?,?,?,?,?,?)',
                    (cur.lastrowid,request.form['student_no'],name,request.form['program'],request.form['phone'],request.form['emergency_contact'],now))
            log_action('CREATE_STUDENT', name); flash('Student created successfully.', 'success')
        except sqlite3.IntegrityError as e: flash('Could not create student. Duplicate email or student number.', 'error')
        return redirect(url_for('students'))
    rows=query('SELECT s.*, u.email FROM students s LEFT JOIN users u ON s.user_id=u.id ORDER BY s.id DESC')
    return render_template('students.html', rows=rows)

@app.route('/rooms', methods=['GET','POST'])
@login_required
@roles_required('ADMIN')
def rooms():
    if request.method=='POST':
        try:
            cur=execute('INSERT INTO rooms(room_no,floor,capacity) VALUES(?,?,?)',(request.form['room_no'],request.form['floor'],int(request.form['capacity'])))
            for i in range(1,int(request.form['capacity'])+1): execute('INSERT INTO beds(room_id,bed_no,status) VALUES(?,?,?)',(cur.lastrowid,f'B{i}','AVAILABLE'))
            log_action('CREATE_ROOM', request.form['room_no']); flash('Room and beds created.', 'success')
        except sqlite3.IntegrityError: flash('Room number already exists.', 'error')
        return redirect(url_for('rooms'))
    rows=query('SELECT r.*, (SELECT COUNT(*) FROM beds b WHERE b.room_id=r.id AND b.status="OCCUPIED") occupied FROM rooms r ORDER BY room_no')
    return render_template('rooms.html', rows=rows)

@app.route('/allocations', methods=['GET','POST'])
@login_required
@roles_required('ADMIN')
def allocations():
    if request.method=='POST':
        now=datetime.now().isoformat(timespec='seconds')
        try:
            cur=execute('INSERT INTO allocations(student_id,bed_id,start_date,status,approved_by,notes,created_at) VALUES(?,?,?,?,?,?,?)',
                    (request.form['student_id'],request.form['bed_id'],request.form['start_date'],'ACTIVE',session['user_id'],request.form.get('notes',''),now))
            execute('UPDATE beds SET status="OCCUPIED" WHERE id=?',(request.form['bed_id'],))
            execute('INSERT INTO allocation_history(allocation_id,event,remarks,changed_by,created_at) VALUES(?,?,?,?,?)',(cur.lastrowid,'ALLOCATED',request.form.get('notes',''),session['user_id'],now))
            log_action('ALLOCATE_BED', f"student {request.form['student_id']} bed {request.form['bed_id']}"); flash('Bed allocated successfully.', 'success')
        except sqlite3.IntegrityError:
            flash('Allocation rejected. Student or bed may already have an active allocation.', 'error')
        return redirect(url_for('allocations'))
    rows=query('''SELECT a.*, s.full_name, s.student_no, r.room_no, b.bed_no FROM allocations a JOIN students s ON a.student_id=s.id JOIN beds b ON a.bed_id=b.id JOIN rooms r ON b.room_id=r.id ORDER BY a.id DESC''')
    students=query('SELECT * FROM students ORDER BY full_name')
    beds=query('SELECT b.*, r.room_no FROM beds b JOIN rooms r ON b.room_id=r.id WHERE b.status="AVAILABLE" ORDER BY r.room_no,b.bed_no')
    return render_template('allocations.html', rows=rows, students=students, beds=beds)

@app.route('/allocations/end/<int:id>')
@login_required
@roles_required('ADMIN')
def end_allocation(id):
    alloc=one('SELECT * FROM allocations WHERE id=?',(id,))
    if alloc and alloc['status']=='ACTIVE':
        now=datetime.now().isoformat(timespec='seconds')
        execute('UPDATE allocations SET status="ENDED", end_date=? WHERE id=?',(str(date.today()),id))
        execute('UPDATE beds SET status="AVAILABLE" WHERE id=?',(alloc['bed_id'],))
        execute('INSERT INTO allocation_history(allocation_id,event,remarks,changed_by,created_at) VALUES(?,?,?,?,?)',(id,'ENDED','Allocation ended',session['user_id'],now))
        log_action('END_ALLOCATION', str(id)); flash('Allocation ended.', 'success')
    return redirect(url_for('allocations'))

@app.route('/meals', methods=['GET','POST'])
@login_required
@roles_required('ADMIN','MESS')
def meals():
    if request.method=='POST':
        try:
            execute('INSERT INTO meal_consumption(student_id,meal_plan_id,meal_date,meal_type,recorded_by,created_at) VALUES(?,?,?,?,?,?)',
                    (request.form['student_id'],request.form['meal_plan_id'],request.form['meal_date'],request.form['meal_type'],session['user_id'],datetime.now().isoformat(timespec='seconds')))
            log_action('LOG_MEAL', request.form['meal_type']); flash('Meal recorded.', 'success')
        except sqlite3.IntegrityError: flash('Duplicate meal entry rejected for same student/date/type.', 'error')
        return redirect(url_for('meals'))
    rows=query('''SELECT mc.*, s.full_name, mp.name plan_name FROM meal_consumption mc JOIN students s ON mc.student_id=s.id JOIN meal_plans mp ON mc.meal_plan_id=mp.id ORDER BY mc.meal_date DESC, mc.id DESC LIMIT 80''')
    students=query('SELECT * FROM students ORDER BY full_name'); plans=query('SELECT * FROM meal_plans WHERE active=1')
    return render_template('meals.html', rows=rows, students=students, plans=plans)

@app.route('/fees', methods=['GET','POST'])
@login_required
@roles_required('ADMIN','ACCOUNTS')
def fees():
    if request.method=='POST' and request.form.get('action')=='generate':
        sid=int(request.form['student_id']); period=request.form['period']; hostel_fee=float(request.form.get('hostel_fee') or 0); adjustments=float(request.form.get('adjustments') or 0)
        meals=query('''SELECT mc.meal_type, mp.breakfast_rate, mp.lunch_rate, mp.dinner_rate, mp.monthly_base FROM meal_consumption mc JOIN meal_plans mp ON mc.meal_plan_id=mp.id WHERE mc.student_id=? AND substr(mc.meal_date,1,7)=?''',(sid,period))
        mess_fee = (meals[0]['monthly_base'] if meals else 0) + sum((m['breakfast_rate'] if m['meal_type']=='BREAKFAST' else m['lunch_rate'] if m['meal_type']=='LUNCH' else m['dinner_rate']) for m in meals)
        total=hostel_fee+mess_fee+adjustments
        try:
            execute('INSERT INTO fee_ledgers(student_id,period,hostel_fee,mess_fee,adjustments,total_amount,generated_by,created_at) VALUES(?,?,?,?,?,?,?,?)',(sid,period,hostel_fee,mess_fee,adjustments,total,session['user_id'],datetime.now().isoformat(timespec='seconds')))
            log_action('GENERATE_LEDGER', f'{sid} {period}'); flash('Fee ledger generated.', 'success')
        except sqlite3.IntegrityError: flash('Ledger already exists for this student and period.', 'error')
        return redirect(url_for('fees'))
    if request.method=='POST' and request.form.get('action')=='payment':
        lid=int(request.form['ledger_id']); amt=float(request.form['amount'])
        execute('INSERT INTO payments(ledger_id,amount,method,reference_no,recorded_by,created_at) VALUES(?,?,?,?,?,?)',(lid,amt,request.form['method'],request.form['reference_no'],session['user_id'],datetime.now().isoformat(timespec='seconds')))
        led=one('SELECT total_amount, COALESCE((SELECT SUM(amount) FROM payments WHERE ledger_id=?),0) paid FROM fee_ledgers WHERE id=?',(lid,lid))
        status='PAID' if led['paid']>=led['total_amount'] else 'PARTIAL'
        execute('UPDATE fee_ledgers SET status=? WHERE id=?',(status,lid)); log_action('RECORD_PAYMENT', f'{lid} {amt}'); flash('Payment recorded.', 'success')
        return redirect(url_for('fees'))
    ledgers=query('''SELECT fl.*, s.full_name, s.student_no, COALESCE((SELECT SUM(amount) FROM payments p WHERE p.ledger_id=fl.id),0) paid FROM fee_ledgers fl JOIN students s ON fl.student_id=s.id ORDER BY fl.id DESC''')
    students=query('SELECT * FROM students ORDER BY full_name')
    return render_template('fees.html', ledgers=ledgers, students=students)

@app.route('/complaints', methods=['GET','POST'])
@login_required
def complaints():
    if request.method=='POST' and request.form.get('action')=='create':
        st = one('SELECT * FROM students WHERE user_id=?',(session['user_id'],)) if session['role']=='STUDENT' else one('SELECT * FROM students WHERE id=?',(request.form['student_id'],))
        if not st: flash('Student profile not found.', 'error'); return redirect(url_for('complaints'))
        now=datetime.now().isoformat(timespec='seconds')
        cur=execute('INSERT INTO complaints(student_id,category,priority,title,description,current_status,created_at) VALUES(?,?,?,?,?,?,?)',(st['id'],request.form['category'],request.form['priority'],request.form['title'],request.form['description'],'SUBMITTED',now))
        execute('INSERT INTO complaint_updates(complaint_id,status,remarks,updated_by,created_at) VALUES(?,?,?,?,?)',(cur.lastrowid,'SUBMITTED','Complaint submitted',session['user_id'],now))
        log_action('SUBMIT_COMPLAINT', request.form['title']); flash('Complaint submitted.', 'success'); return redirect(url_for('complaints'))
    if session['role']=='STUDENT':
        rows=query('''SELECT c.*, s.full_name FROM complaints c JOIN students s ON c.student_id=s.id WHERE s.user_id=? ORDER BY c.id DESC''',(session['user_id'],))
    elif session['role']=='MESS':
        rows=query('''SELECT c.*, s.full_name FROM complaints c JOIN students s ON c.student_id=s.id WHERE c.category='MESS' OR c.assigned_to=? ORDER BY c.id DESC''',(session['user_id'],))
    else:
        rows=query('''SELECT c.*, s.full_name FROM complaints c JOIN students s ON c.student_id=s.id ORDER BY c.id DESC''')
    students=query('SELECT * FROM students ORDER BY full_name'); staff=query("SELECT * FROM users WHERE role IN ('ADMIN','MESS') ORDER BY name")
    return render_template('complaints.html', rows=rows, students=students, staff=staff)

@app.route('/complaints/<int:id>', methods=['GET','POST'])
@login_required
def complaint_detail(id):
    comp=one('''SELECT c.*, s.full_name, s.user_id student_user FROM complaints c JOIN students s ON c.student_id=s.id WHERE c.id=?''',(id,))
    if not comp: return redirect(url_for('complaints'))
    if session['role']=='STUDENT' and comp['student_user'] != session['user_id']:
        flash('Access denied.', 'error'); return redirect(url_for('complaints'))
    if request.method=='POST' and session['role'] in ('ADMIN','MESS'):
        status=request.form['status']; assigned=request.form.get('assigned_to') or comp['assigned_to']
        now=datetime.now().isoformat(timespec='seconds')
        execute('UPDATE complaints SET current_status=?, assigned_to=? WHERE id=?',(status,assigned,id))
        execute('INSERT INTO complaint_updates(complaint_id,status,remarks,updated_by,created_at) VALUES(?,?,?,?,?)',(id,status,request.form['remarks'],session['user_id'],now))
        log_action('UPDATE_COMPLAINT', f'{id} {status}'); flash('Complaint updated.', 'success'); return redirect(url_for('complaint_detail', id=id))
    updates=query('SELECT cu.*, u.name FROM complaint_updates cu LEFT JOIN users u ON cu.updated_by=u.id WHERE complaint_id=? ORDER BY cu.id',(id,))
    staff=query("SELECT * FROM users WHERE role IN ('ADMIN','MESS') ORDER BY name")
    return render_template('complaint_detail.html', comp=comp, updates=updates, staff=staff)

@app.route('/bookings', methods=['GET','POST'])
@login_required
def bookings():
    if request.method=='POST' and request.form.get('action')=='create':
        st=one('SELECT * FROM students WHERE user_id=?',(session['user_id'],)) if session['role']=='STUDENT' else one('SELECT * FROM students WHERE id=?',(request.form['student_id'],))
        try:
            execute('INSERT INTO bookings(student_id,booking_type,requested_date,time_slot,details,status,created_at) VALUES(?,?,?,?,?,?,?)',(st['id'],request.form['booking_type'],request.form['requested_date'],request.form['time_slot'],request.form['details'],'PENDING',datetime.now().isoformat(timespec='seconds')))
            log_action('CREATE_BOOKING', request.form['booking_type']); flash('Booking request created.', 'success')
        except Exception: flash('Booking could not be created. Duplicate slot or invalid data.', 'error')
        return redirect(url_for('bookings'))
    if request.method=='POST' and request.form.get('action')=='update' and session['role'] in ('ADMIN','MESS'):
        execute('UPDATE bookings SET status=?, handled_by=? WHERE id=?',(request.form['status'],session['user_id'],request.form['booking_id']))
        log_action('UPDATE_BOOKING', request.form['booking_id']); flash('Booking updated.', 'success'); return redirect(url_for('bookings'))
    if session['role']=='STUDENT': rows=query('''SELECT b.*, s.full_name FROM bookings b JOIN students s ON b.student_id=s.id WHERE s.user_id=? ORDER BY b.id DESC''',(session['user_id'],))
    else: rows=query('''SELECT b.*, s.full_name FROM bookings b JOIN students s ON b.student_id=s.id ORDER BY b.id DESC''')
    students=query('SELECT * FROM students ORDER BY full_name')
    slots=['08:00-09:00','09:00-10:00','10:00-11:00','12:00-13:00','15:00-16:00','17:00-18:00']
    return render_template('bookings.html', rows=rows, students=students, slots=slots)

@app.route('/milestones', methods=['GET','POST'])
@login_required
@roles_required('ADMIN')
def milestones():
    if request.method=='POST':
        if request.form.get('mid'):
            execute('UPDATE milestones SET title=?, description=?, progress=?, status=?, due_date=?, updated_by=? WHERE id=?',(request.form['title'],request.form['description'],request.form['progress'],request.form['status'],request.form['due_date'],session['user_id'],request.form['mid']))
        else:
            execute('INSERT INTO milestones(title,description,progress,status,due_date,updated_by,created_at) VALUES(?,?,?,?,?,?,?)',(request.form['title'],request.form['description'],request.form['progress'],request.form['status'],request.form['due_date'],session['user_id'],datetime.now().isoformat(timespec='seconds')))
        log_action('SAVE_MILESTONE', request.form['title']); flash('Milestone saved.', 'success'); return redirect(url_for('milestones'))
    rows=query('SELECT * FROM milestones ORDER BY id DESC')
    return render_template('milestones.html', rows=rows)

@app.route('/reports')
@login_required
@roles_required('ADMIN','ACCOUNTS','MESS')
def reports():
    meal_counts=query('SELECT meal_type, COUNT(*) c FROM meal_consumption GROUP BY meal_type')
    complaint_counts=query('SELECT current_status, COUNT(*) c FROM complaints GROUP BY current_status')
    room_status=query('SELECT status, COUNT(*) c FROM beds GROUP BY status')
    ledgers=query('SELECT period, SUM(total_amount) total, SUM(COALESCE((SELECT SUM(amount) FROM payments p WHERE p.ledger_id=fl.id),0)) paid FROM fee_ledgers fl GROUP BY period ORDER BY period DESC')
    return render_template('reports.html', meal_counts=meal_counts, complaint_counts=complaint_counts, room_status=room_status, ledgers=ledgers)

if __name__ == '__main__':
    init_db(reset='--reset-db' in sys.argv)
    app.run(debug=True)
