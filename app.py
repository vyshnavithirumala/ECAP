import os
import re
from datetime import datetime, date
from functools import wraps

from flask import (Flask, render_template, request, redirect,
                   url_for, session, jsonify, flash)
from pymongo import MongoClient
from werkzeug.security import generate_password_hash, check_password_hash
from bson.objectid import ObjectId
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'ecap-secret-2024')
ADMIN_SECRET_KEY = os.getenv('ADMIN_SECRET_KEY', 'ecap-admin-2024').strip()

# ─── MongoDB Atlas Connection ──────────────────────────────────────────────────
client = MongoClient(os.getenv('MONGO_URI'))
db = client['ecap']

users_col         = db['users']
students_col      = db['students']
faculty_col       = db['faculty']
attendance_col    = db['attendance']
marks_col         = db['marks']
notifications_col = db['notifications']

# ─── Auth Decorators ──────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get('role') not in roles:
                flash('Access denied.', 'danger')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# ─── Helpers ──────────────────────────────────────────────────────────────────
def get_attendance_summary(student_id):
    att_records = list(attendance_col.find({'student_id': student_id}))
    subjects = {}
    for r in att_records:
        subj = r['subject']
        if subj not in subjects:
            subjects[subj] = {'present': 0, 'total': 0}
        subjects[subj]['total'] += 1
        if r['status'] == 'Present':
            subjects[subj]['present'] += 1
    for subj in subjects:
        t = subjects[subj]['total']
        p = subjects[subj]['present']
        subjects[subj]['percentage'] = round((p / t) * 100, 1) if t > 0 else 0
    return subjects

# ─── Landing & Auth Routes ─────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session:
        role = session.get('role')
        if role == 'student':
            return redirect(url_for('student_dashboard'))
        elif role == 'faculty':
            return redirect(url_for('faculty_dashboard'))
        elif role == 'admin':
            return redirect(url_for('admin_dashboard'))
    return render_template('index.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        role     = request.form.get('role', '')

        user = users_col.find_one({'username': username, 'role': role})
        if user and check_password_hash(user['password'], password):
            session['user_id']  = str(user['_id'])
            session['username'] = user['username']
            session['role']     = user['role']
            session['ref_id']   = user.get('ref_id', '')
            session['name']     = user.get('name', username)
            flash(f"Welcome back, {session['name']}!", 'success')
            if role == 'student':
                return redirect(url_for('student_dashboard'))
            elif role == 'faculty':
                return redirect(url_for('faculty_dashboard'))
            elif role == 'admin':
                return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid credentials. Please check your ID, password and role.', 'danger')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('index'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('index'))

    if request.method == 'POST':
        role     = request.form.get('role', '').strip()
        uid      = request.form.get('user_id', '').strip()
        name     = request.form.get('name', '').strip()
        dept     = request.form.get('dept', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        # Validations
        if not all([role, uid, name, dept, password]):
            flash('Please fill in all required fields.', 'danger')
            return render_template('register.html')

        if password != confirm:
            flash('Passwords do not match. Please try again.', 'danger')
            return render_template('register.html')

        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'danger')
            return render_template('register.html')

        if users_col.find_one({'username': uid}):
            flash(f'ID "{uid}" is already registered. Please use a different ID or log in.', 'danger')
            return render_template('register.html')

        hashed = generate_password_hash(password)

        if role == 'student':
            year    = request.form.get('year', '').strip()
            section = request.form.get('section', '').strip()
            roll_no = request.form.get('roll_no', '').strip()
            students_col.insert_one({
                'student_id': uid, 'name': name, 'dept': dept,
                'year': year, 'section': section,
                'roll_no': roll_no, 'email': email
            })
            users_col.insert_one({
                'username': uid, 'password': hashed,
                'role': 'student', 'ref_id': uid, 'name': name
            })

        elif role == 'faculty':
            subjects_raw = request.form.get('subjects', '')
            subjects     = [s.strip() for s in subjects_raw.split(',') if s.strip()]
            faculty_col.insert_one({
                'faculty_id': uid, 'name': name, 'dept': dept,
                'subjects': subjects, 'email': email
            })
            users_col.insert_one({
                'username': uid, 'password': hashed,
                'role': 'faculty', 'ref_id': uid, 'name': name
            })

        elif role == 'admin':
            admin_key   = request.form.get('admin_key', '').strip()
            designation = request.form.get('admin_designation', '').strip()
            expected_key = os.getenv('ADMIN_SECRET_KEY', 'ecap-admin-2024').strip()
            if not admin_key or admin_key != expected_key:
                flash('Invalid Admin Secret Key. Please enter the correct key from your .env file.', 'danger')
                return render_template('register.html')
            users_col.insert_one({
                'username':    uid,
                'password':    hashed,
                'role':        'admin',
                'ref_id':      uid,
                'name':        name,
                'dept':        dept,
                'email':       email,
                'designation': designation
            })

        else:
            flash('Invalid role selected.', 'danger')
            return render_template('register.html')

        flash(f'Registration successful! Welcome, {name}. Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


# ─── Student Routes ────────────────────────────────────────────────────────────
@app.route('/student/dashboard')
@login_required
@role_required('student')
def student_dashboard():
    student       = students_col.find_one({'student_id': session['ref_id']})
    notifications = list(notifications_col.find(
        {'target': {'$in': ['all', 'student']}}).sort('date', -1).limit(5))
    att_summary   = get_attendance_summary(session['ref_id'])
    marks         = list(marks_col.find({'student_id': session['ref_id']}))
    return render_template('student/dashboard.html',
                           student=student,
                           notifications=notifications,
                           att_summary=att_summary,
                           marks=marks)


@app.route('/student/attendance')
@login_required
@role_required('student')
def student_attendance():
    subjects = get_attendance_summary(session['ref_id'])
    # Also get individual records per subject
    all_records = list(attendance_col.find({'student_id': session['ref_id']}).sort('date', -1))
    records_by_subject = {}
    for r in all_records:
        subj = r['subject']
        records_by_subject.setdefault(subj, []).append(r)
    return render_template('student/attendance.html',
                           subjects=subjects,
                           records_by_subject=records_by_subject)


@app.route('/student/marks')
@login_required
@role_required('student')
def student_marks():
    marks = list(marks_col.find({'student_id': session['ref_id']}))
    return render_template('student/marks.html', marks=marks)


@app.route('/student/profile')
@login_required
@role_required('student')
def student_profile():
    student = students_col.find_one({'student_id': session['ref_id']})
    return render_template('student/profile.html', student=student)


# ─── Faculty Routes ────────────────────────────────────────────────────────────
@app.route('/faculty/dashboard')
@login_required
@role_required('faculty')
def faculty_dashboard():
    faculty        = faculty_col.find_one({'faculty_id': session['ref_id']})
    notifications  = list(notifications_col.find(
        {'target': {'$in': ['all', 'faculty']}}).sort('date', -1).limit(5))
    total_students = students_col.count_documents({})
    att_marked     = attendance_col.count_documents({'faculty_id': session['ref_id']})
    marks_uploaded = marks_col.count_documents({'faculty_id': session['ref_id']})
    return render_template('faculty/dashboard.html',
                           faculty=faculty,
                           notifications=notifications,
                           total_students=total_students,
                           att_marked=att_marked,
                           marks_uploaded=marks_uploaded)


@app.route('/faculty/attendance', methods=['GET', 'POST'])
@login_required
@role_required('faculty')
def faculty_attendance():
    students = list(students_col.find())

    if request.method == 'POST':
        subject  = request.form.get('subject', '').strip()
        att_date = request.form.get('date', date.today().isoformat())
        saved = 0
        for student in students:
            sid    = student['student_id']
            status = request.form.get(f'status_{sid}', 'Absent')
            attendance_col.update_one(
                {'student_id': sid, 'subject': subject, 'date': att_date},
                {'$set': {
                    'student_id': sid,
                    'subject':    subject,
                    'date':       att_date,
                    'status':     status,
                    'faculty_id': session['ref_id']
                }},
                upsert=True
            )
            saved += 1
        flash(f'Attendance saved for {saved} students on {att_date}!', 'success')
        return redirect(url_for('faculty_attendance'))

    records = list(attendance_col.find(
        {'faculty_id': session['ref_id']}).sort('date', -1).limit(100))
    return render_template('faculty/attendance.html',
                           students=students,
                           records=records,
                           today=date.today().isoformat())


@app.route('/faculty/attendance/records')
@login_required
@role_required('faculty')
def faculty_attendance_records():
    """Return existing attendance records for a subject+date as JSON (for AJAX update tab)."""
    subject  = request.args.get('subject', '').strip()
    att_date = request.args.get('date', '').strip()
    if not subject or not att_date:
        return jsonify({'records': []})

    records = list(attendance_col.find({
        'faculty_id': session['ref_id'],
        'subject':    subject,
        'date':       att_date
    }))
    result = []
    for r in records:
        student = students_col.find_one({'student_id': r['student_id']}) or {}
        result.append({
            'student_id': r['student_id'],
            'name':       student.get('name', r['student_id']),
            'dept':       student.get('dept', ''),
            'status':     r.get('status', 'Absent')
        })
    return jsonify({'records': result})


@app.route('/faculty/marks', methods=['GET', 'POST'])
@login_required
@role_required('faculty')
def faculty_marks():
    students = list(students_col.find())

    if request.method == 'POST':
        student_id = request.form.get('student_id', '').strip()
        subject    = request.form.get('subject', '').strip()
        try:
            internal   = float(request.form.get('internal', 0))
            assignment = float(request.form.get('assignment', 0))
            exam       = float(request.form.get('exam', 0))
        except ValueError:
            flash('Please enter valid numeric marks.', 'danger')
            return redirect(url_for('faculty_marks'))

        marks_col.update_one(
            {'student_id': student_id, 'subject': subject},
            {'$set': {
                'student_id': student_id,
                'subject':    subject,
                'internal':   internal,
                'assignment': assignment,
                'exam':       exam,
                'total':      round(internal + assignment + exam, 2),
                'faculty_id': session['ref_id'],
                'updated_at': datetime.now().strftime('%Y-%m-%d %H:%M')
            }},
            upsert=True
        )
        flash('Marks saved successfully!', 'success')
        return redirect(url_for('faculty_marks'))

    records = list(marks_col.find({'faculty_id': session['ref_id']}))
    return render_template('faculty/marks.html', students=students, records=records)


@app.route('/faculty/students')
@login_required
@role_required('faculty')
def faculty_students():
    students = list(students_col.find())
    return render_template('faculty/students.html', students=students)


# ─── Admin Routes ──────────────────────────────────────────────────────────────
@app.route('/admin/dashboard')
@login_required
@role_required('admin')
def admin_dashboard():
    total_students      = students_col.count_documents({})
    total_faculty       = faculty_col.count_documents({})
    total_users         = users_col.count_documents({})
    total_notifications = notifications_col.count_documents({})
    recent_notifs       = list(notifications_col.find().sort('date', -1).limit(5))
    return render_template('admin/dashboard.html',
                           total_students=total_students,
                           total_faculty=total_faculty,
                           total_users=total_users,
                           total_notifications=total_notifications,
                           recent_notifs=recent_notifs)


@app.route('/admin/users', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def admin_users():
    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'add_student':
            sid    = request.form.get('student_id', '').strip()
            name   = request.form.get('name', '').strip()
            dept   = request.form.get('dept', '').strip()
            year   = request.form.get('year', '').strip()
            sec    = request.form.get('section', '').strip()
            roll   = request.form.get('roll_no', '').strip()
            email  = request.form.get('email', '').strip()
            pwd    = request.form.get('password', '')
            if users_col.find_one({'username': sid}):
                flash(f'User ID {sid} already exists.', 'danger')
            else:
                students_col.insert_one({'student_id': sid, 'name': name, 'dept': dept,
                                         'year': year, 'section': sec, 'roll_no': roll, 'email': email})
                users_col.insert_one({'username': sid,
                                      'password': generate_password_hash(pwd),
                                      'role': 'student', 'ref_id': sid, 'name': name})
                flash(f'Student "{name}" added successfully!', 'success')

        elif action == 'add_faculty':
            fid      = request.form.get('faculty_id', '').strip()
            name     = request.form.get('name', '').strip()
            dept     = request.form.get('dept', '').strip()
            subjects = [s.strip() for s in request.form.get('subjects', '').split(',') if s.strip()]
            email    = request.form.get('email', '').strip()
            pwd      = request.form.get('password', '')
            if users_col.find_one({'username': fid}):
                flash(f'User ID {fid} already exists.', 'danger')
            else:
                faculty_col.insert_one({'faculty_id': fid, 'name': name,
                                        'dept': dept, 'subjects': subjects, 'email': email})
                users_col.insert_one({'username': fid,
                                      'password': generate_password_hash(pwd),
                                      'role': 'faculty', 'ref_id': fid, 'name': name})
                flash(f'Faculty "{name}" added successfully!', 'success')

        elif action == 'delete_user':
            uid  = request.form.get('user_id', '')
            user = users_col.find_one({'_id': ObjectId(uid)})
            if user:
                if user['role'] == 'student':
                    students_col.delete_one({'student_id': user['ref_id']})
                    attendance_col.delete_many({'student_id': user['ref_id']})
                    marks_col.delete_many({'student_id': user['ref_id']})
                elif user['role'] == 'faculty':
                    faculty_col.delete_one({'faculty_id': user['ref_id']})
                users_col.delete_one({'_id': ObjectId(uid)})
                flash('User deleted successfully.', 'success')

        return redirect(url_for('admin_users'))

    all_users = list(users_col.find({'role': {'$ne': 'admin'}}))
    return render_template('admin/users.html', users=all_users)


@app.route('/admin/reports')
@login_required
@role_required('admin')
def admin_reports():
    students    = list(students_col.find())
    report_data = []
    for s in students:
        sid  = s['student_id']
        att  = list(attendance_col.find({'student_id': sid}))
        t    = len(att)
        p    = sum(1 for r in att if r['status'] == 'Present')
        pct  = round((p / t) * 100, 1) if t > 0 else 0
        mks  = list(marks_col.find({'student_id': sid}))
        avg  = round(sum(m.get('total', 0) for m in mks) / len(mks), 1) if mks else 0
        report_data.append({
            'name':        s.get('name', ''),
            'student_id':  sid,
            'dept':        s.get('dept', ''),
            'year':        s.get('year', ''),
            'section':     s.get('section', ''),
            'att_pct':     pct,
            'att_present': p,
            'att_total':   t,
            'avg_marks':   avg,
            'subjects':    len(mks)
        })
    return render_template('admin/reports.html', report_data=report_data)


@app.route('/admin/notifications', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def admin_notifications():
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'add':
            notifications_col.insert_one({
                'title':     request.form.get('title', '').strip(),
                'message':   request.form.get('message', '').strip(),
                'target':    request.form.get('target', 'all'),
                'date':      datetime.now().strftime('%Y-%m-%d %H:%M'),
                'posted_by': session['username']
            })
            flash('Notification posted!', 'success')
        elif action == 'delete':
            nid = request.form.get('notif_id', '')
            notifications_col.delete_one({'_id': ObjectId(nid)})
            flash('Notification removed.', 'info')
        return redirect(url_for('admin_notifications'))

    notifications = list(notifications_col.find().sort('date', -1))
    return render_template('admin/notifications.html', notifications=notifications)


# ─── AI Chatbot Route ──────────────────────────────────────────────────────────
@app.route('/chatbot', methods=['POST'])
@login_required
def chatbot():
    data    = request.get_json(silent=True) or {}
    message = data.get('message', '').lower().strip()
    if not message:
        return jsonify({'reply': 'Please type a message so I can help you!'})

    # ── Helper: build faculty context from DB ──────────────────────────────────
    def get_faculty_data(ref_id):
        return faculty_col.find_one({'faculty_id': ref_id}) or {}

    def faculty_attendance_summary(ref_id):
        records = list(attendance_col.find({'faculty_id': ref_id}))
        by_subject = {}
        for r in records:
            subj = r.get('subject', 'Unknown')
            sid  = r.get('student_id', '')
            status = r.get('status', 'Absent')
            by_subject.setdefault(subj, {'present': 0, 'absent': 0, 'students': set()})
            by_subject[subj]['students'].add(sid)
            if status == 'Present':
                by_subject[subj]['present'] += 1
            else:
                by_subject[subj]['absent'] += 1
        return by_subject

    def faculty_marks_summary(ref_id):
        records = list(marks_col.find({'faculty_id': ref_id}))
        by_subject = {}
        for r in records:
            subj = r.get('subject', 'Unknown')
            by_subject.setdefault(subj, [])
            by_subject[subj].append(r)
        return by_subject, records

    role   = session.get('role')
    ref_id = session.get('ref_id')

    # 1. Greetings
    if re.search(r'hello|hi|hey|greet', message):
        name = session.get('name', '')
        if role == 'faculty':
            faculty = get_faculty_data(ref_id)
            dept = faculty.get('dept', '')
            subs = ', '.join(faculty.get('subjects', []))
            return jsonify({'reply': (
                f"Hello <b>{name}</b>! 👋 I am your ECAP AI Assistant.<br>"
                f"Department: <b>{dept}</b><br>"
                f"Your subjects: <b>{subs or 'Not set'}</b><br><br>"
                "You can ask me about your <b>attendance records</b>, <b>marks uploaded</b>, "
                "<b>my students</b>, <b>subjects</b>, <b>profile</b>, or <b>notifications</b>."
            )})
        return jsonify({'reply': f"Hello {name}! 👋 I am ECAP AI Assistant. How can I help you today?"})

    # 2. Attendance Queries
    elif re.search(r'attendance', message):
        if role == 'student':
            summary = get_attendance_summary(ref_id)
            if not summary:
                return jsonify({'reply': '📊 No attendance records found for you yet.'})
            total_pct = sum(s['percentage'] for s in summary.values())
            avg = round(total_pct / len(summary), 1) if summary else 0
            reply_text = f"📊 Your overall average attendance is <b>{avg}%</b>.<br><br>Subject breakdown:<br>"
            for subj, d in summary.items():
                reply_text += f"• {subj}: <b>{d['percentage']}%</b> ({d['present']}/{d['total']})<br>"
            return jsonify({'reply': reply_text})

        elif role == 'faculty':
            att_summary = faculty_attendance_summary(ref_id)
            if not att_summary:
                return jsonify({'reply': '📊 You have not marked any attendance yet. Go to the <b>Attendance</b> page to get started.'})
            total_sessions = sum(v['present'] + v['absent'] for v in att_summary.values())
            reply_text = f"📊 <b>Your Attendance Records:</b><br>Total sessions marked: <b>{total_sessions}</b><br><br>"
            for subj, d in att_summary.items():
                total = d['present'] + d['absent']
                pct = round((d['present'] / total) * 100, 1) if total > 0 else 0
                reply_text += (
                    f"📚 <b>{subj}</b><br>"
                    f"&nbsp;&nbsp;• Students: <b>{len(d['students'])}</b><br>"
                    f"&nbsp;&nbsp;• Present sessions: <b>{d['present']}</b> | Absent: <b>{d['absent']}</b><br>"
                    f"&nbsp;&nbsp;• Class attendance rate: <b>{pct}%</b><br><br>"
                )
            return jsonify({'reply': reply_text})

        elif role == 'admin':
            return jsonify({'reply': '🛡️ Admin can view all attendance records in the <b>Reports</b> section.'})

    # 3. Marks Queries
    elif re.search(r'marks|result|grade|score', message):
        if role == 'student':
            marks = list(marks_col.find({'student_id': ref_id}))
            if not marks:
                return jsonify({'reply': '📝 No marks uploaded for you yet.'})
            reply_text = "📝 Here are your latest marks:<br>"
            for m in marks:
                reply_text += (
                    f"• <b>{m['subject']}</b>: Total <b>{m['total']}</b> "
                    f"(Internal: {m.get('internal',0)}, Assignment: {m.get('assignment',0)}, Exam: {m.get('exam',0)})<br>"
                )
            return jsonify({'reply': reply_text})

        elif role == 'faculty':
            by_subject, all_records = faculty_marks_summary(ref_id)
            if not by_subject:
                return jsonify({'reply': '📝 You have not uploaded any marks yet. Go to the <b>Marks</b> page to upload.'})
            reply_text = f"📝 <b>Marks Uploaded by You:</b><br>Total entries: <b>{len(all_records)}</b><br><br>"
            for subj, records in by_subject.items():
                totals = [r.get('total', 0) for r in records]
                avg = round(sum(totals) / len(totals), 1) if totals else 0
                highest = max(totals) if totals else 0
                lowest  = min(totals) if totals else 0
                reply_text += (
                    f"📚 <b>{subj}</b><br>"
                    f"&nbsp;&nbsp;• Students graded: <b>{len(records)}</b><br>"
                    f"&nbsp;&nbsp;• Class average: <b>{avg}</b><br>"
                    f"&nbsp;&nbsp;• Highest: <b>{highest}</b> | Lowest: <b>{lowest}</b><br><br>"
                )
            return jsonify({'reply': reply_text})

    # 4. My Students / Student List
    elif re.search(r'my students|student list|students i teach|enrolled students', message):
        if role == 'faculty':
            faculty = get_faculty_data(ref_id)
            subjects = faculty.get('subjects', [])
            # Get student IDs the faculty has interacted with
            student_ids = set()
            for r in attendance_col.find({'faculty_id': ref_id}, {'student_id': 1}):
                student_ids.add(r['student_id'])
            for r in marks_col.find({'faculty_id': ref_id}, {'student_id': 1}):
                student_ids.add(r['student_id'])

            if not student_ids:
                total = students_col.count_documents({})
                return jsonify({'reply': (
                    f"👥 You haven't recorded attendance or marks for any students yet.<br>"
                    f"There are <b>{total}</b> students registered in the system."
                )})

            reply_text = f"👥 <b>Students you have records for:</b> ({len(student_ids)} students)<br><br>"
            for sid in list(student_ids)[:20]:  # cap at 20 for readability
                stu = students_col.find_one({'student_id': sid})
                if stu:
                    reply_text += f"• <b>{stu.get('name', 'N/A')}</b> — ID: {sid}, Dept: {stu.get('dept','')}, Year: {stu.get('year','')}<br>"
            if len(student_ids) > 20:
                reply_text += f"<br><i>...and {len(student_ids) - 20} more. View the full list on the Students page.</i>"
            return jsonify({'reply': reply_text})

        elif role == 'student':
            count = students_col.count_documents({})
            return jsonify({'reply': f"🎒 There are <b>{count}</b> students registered in the system."})

    # 5. Subject Queries
    elif re.search(r'subject|course|teach|teaching', message):
        if role == 'faculty':
            faculty = get_faculty_data(ref_id)
            subjects = faculty.get('subjects', [])
            if not subjects:
                return jsonify({'reply': '📚 No subjects are assigned to you yet. Please contact admin.'})
            reply_text = f"📚 <b>Your Subjects ({len(subjects)}):</b><br>"
            for s in subjects:
                # count how many students have marks/attendance for this subject
                att_count = attendance_col.count_documents({'faculty_id': ref_id, 'subject': s})
                marks_count = marks_col.count_documents({'faculty_id': ref_id, 'subject': s})
                reply_text += (
                    f"<br>• <b>{s}</b><br>"
                    f"&nbsp;&nbsp;Attendance sessions: <b>{att_count}</b><br>"
                    f"&nbsp;&nbsp;Marks uploaded: <b>{marks_count}</b><br>"
                )
            return jsonify({'reply': reply_text})
        else:
            return jsonify({'reply': '📚 You can ask about subjects if you are logged in as faculty.'})

    # 6. Profile/Details
    elif re.search(r'profile|details|personal|my info|who am i', message):
        if role == 'student':
            student = students_col.find_one({'student_id': ref_id})
            if student:
                return jsonify({'reply': (
                    f"👤 <b>Your Profile:</b><br>"
                    f"Name: <b>{student.get('name')}</b><br>"
                    f"Student ID: <b>{ref_id}</b><br>"
                    f"Department: <b>{student.get('dept')}</b><br>"
                    f"Year: <b>{student.get('year')}</b><br>"
                    f"Section: <b>{student.get('section', 'N/A')}</b><br>"
                    f"Roll No: <b>{student.get('roll_no', 'N/A')}</b><br>"
                    f"Email: <b>{student.get('email', 'N/A')}</b>"
                )})
        elif role == 'faculty':
            faculty = faculty_col.find_one({'faculty_id': ref_id})
            if faculty:
                subs = ', '.join(faculty.get('subjects', []))
                att_count   = attendance_col.count_documents({'faculty_id': ref_id})
                marks_count = marks_col.count_documents({'faculty_id': ref_id})
                return jsonify({'reply': (
                    f"👨‍🏫 <b>Your Faculty Profile:</b><br>"
                    f"Name: <b>{faculty.get('name')}</b><br>"
                    f"Faculty ID: <b>{ref_id}</b><br>"
                    f"Department: <b>{faculty.get('dept')}</b><br>"
                    f"Email: <b>{faculty.get('email', 'N/A')}</b><br>"
                    f"Subjects taught: <b>{subs or 'Not assigned'}</b><br><br>"
                    f"📊 Activity Summary:<br>"
                    f"• Attendance sessions marked: <b>{att_count}</b><br>"
                    f"• Student marks uploaded: <b>{marks_count}</b>"
                )})
        elif role == 'admin':
            return jsonify({'reply': '🛡️ You are the System Administrator.'})

    # 7. Notifications
    elif re.search(r'notification|announcement|notice|update', message):
        notifs = list(notifications_col.find({'target': {'$in': ['all', role]}}).sort('date', -1).limit(3))
        if not notifs:
            return jsonify({'reply': '🔔 No new notifications for you right now.'})
        reply_text = f"🔔 <b>Latest Notifications ({len(notifs)}):</b><br><br>"
        for n in notifs:
            reply_text += f"📌 <b>{n['title']}</b><br>{n['message']}<br><small>({n['date']})</small><br><br>"
        return jsonify({'reply': reply_text})

    # 8. Student count
    elif re.search(r'student count|total students|how many students', message):
        count = students_col.count_documents({})
        return jsonify({'reply': f"🎒 There are currently <b>{count}</b> students registered in the system."})

    # 9. Help
    elif re.search(r'help|what can you do|commands', message):
        if role == 'faculty':
            return jsonify({'reply': (
                "💡 <b>As a Faculty, I can help you with:</b><br><br>"
                "• <b>attendance</b> — View your attendance records per subject<br>"
                "• <b>marks</b> — See marks you have uploaded with class averages<br>"
                "• <b>my students</b> — List students you have graded or marked<br>"
                "• <b>subjects</b> — View your assigned subjects and activity<br>"
                "• <b>profile</b> — See your full faculty profile<br>"
                "• <b>notifications</b> — Latest announcements for you<br>"
                "• <b>how many students</b> — Total student count<br>"
            )})
        return jsonify({'reply': (
            "💡 I can check your real-time <b>attendance</b>, latest <b>marks</b>, "
            "<b>notifications</b>, and <b>profile</b> details directly from the database. Just ask me!"
        )})

    # 10. Thanks / Bye
    elif re.search(r'thank|thanks|thank you', message):
        return jsonify({'reply': '😊 You are very welcome! Let me know if you need anything else.'})
    elif re.search(r'bye|goodbye|see you', message):
        return jsonify({'reply': '👋 Goodbye! Have a wonderful day.'})

    # Fallback
    if role == 'faculty':
        return jsonify({'reply': (
            "🤔 I didn't quite understand that. As a faculty, you can ask me about:<br>"
            "<b>attendance</b>, <b>marks</b>, <b>my students</b>, <b>subjects</b>, "
            "<b>profile</b>, or <b>notifications</b>. Type <b>help</b> for the full list."
        )})
    return jsonify({'reply': (
        "🤔 I'm not sure about that. Try asking about your <b>attendance</b>, <b>marks</b>, "
        "<b>notifications</b>, or <b>profile</b>."
    )})


# ─── Database Initializer (run once) ──────────────────────────────────────────
@app.route('/init-db')
def init_db():
    if users_col.find_one({'role': 'admin'}):
        return ('<h2>✅ Admin already exists. DB is already initialized.</h2>'
                '<p>Login at <a href="/login">/login</a> with username: <b>admin</b>, password: <b>admin123</b></p>')
    users_col.insert_one({
        'username': 'admin',
        'password': generate_password_hash('admin123'),
        'role':     'admin',
        'ref_id':   'admin',
        'name':     'System Administrator'
    })
    return ('<h2>✅ Database Initialized!</h2>'
            '<p>Default Admin created.</p>'
            '<p><b>Username:</b> admin &nbsp;|&nbsp; <b>Password:</b> admin123</p>'
            '<p>Go to <a href="/login">/login</a> and select the <b>Admin</b> role.</p>')


# ─── Run ───────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True)
