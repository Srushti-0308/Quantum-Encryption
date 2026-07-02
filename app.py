
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, abort
from flask_mail import Mail, Message
import sqlite3
import hashlib
import secrets
import cirq
import numpy as np
import json
from datetime import datetime
import base64
import cv2
import face_recognition
import pickle
from functools import wraps
import os
import cv2
import face_recognition
import numpy as np
import pandas as pd
import pickle
import joblib
from sklearn.model_selection import train_test_split
from keras.utils import to_categorical
from tqdm import tqdm

import train_faces as knn_train
from datetime import datetime
import time
import platform
import ftplib
import os
from io import BytesIO
# FTP Configuration for aDrive.com
FTP_CONFIG = {
    'host': 'ftp.adrive.com',  # Replace with actual aDrive FTP host
    'username': 'ssrushtisajjan#gmail.com',
    'password': 'Srushti11',
    'upload_dir': '/uploads/'  # Directory on FTP server
}

FACE_AUTH_TIMEOUT_SEC = 8          # hard stop to avoid hanging the request
FACE_AUTH_MIN_OK_FRAMES = 3        # require a few consistent detections
FACE_AUTH_FRAME_DOWNSCALE = 0.25  

# ----------------------------
# App & Email Config
# ----------------------------
app = Flask(__name__)
app.secret_key = 'your-secret-key-here'

# Email configuration (uses your existing Gmail app password)
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'poisonousplants2024@gmail.com'
app.config['MAIL_PASSWORD'] = 'wtfghdcknihmbaog'
app.config['MAIL_DEFAULT_SENDER'] = 'poisonousplants2024@gmail.com'
mail = Mail(app)

DATABASE = 'qkd.db'

# ----------------------------
# Utilities
# ----------------------------
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn
def upload_to_ftp(file_data, filename):
    """Upload file to FTP server and return the remote path"""
    try:
        ftp = ftplib.FTP(FTP_CONFIG['host'])
        ftp.login(FTP_CONFIG['username'], FTP_CONFIG['password'])
        ftp.cwd(FTP_CONFIG['upload_dir'])
        
        # Upload file
        file_obj = BytesIO(file_data)
        ftp.storbinary(f'STOR {filename}', file_obj)
        
        ftp.quit()
        return f"{FTP_CONFIG['upload_dir']}{filename}"
    except Exception as e:
        print(f"FTP Upload Error: {e}")
        return None

def download_from_ftp(remote_path):
    """Download file from FTP server"""
    try:
        ftp = ftplib.FTP(FTP_CONFIG['host'])
        ftp.login(FTP_CONFIG['username'], FTP_CONFIG['password'])
        
        # Download file
        file_obj = BytesIO()
        ftp.retrbinary(f'RETR {remote_path}', file_obj.write)
        
        ftp.quit()
        return file_obj.getvalue()
    except Exception as e:
        print(f"FTP Download Error: {e}")
        return None

def delete_from_ftp(remote_path):
    """Delete file from FTP server"""
    try:
        ftp = ftplib.FTP(FTP_CONFIG['host'])
        ftp.login(FTP_CONFIG['username'], FTP_CONFIG['password'])
        ftp.delete(remote_path)
        ftp.quit()
        return True
    except Exception as e:
        print(f"FTP Delete Error: {e}")
        return False

def bits_to_string(bits):
    """Convert list of bits to base64 string (packs bits->bytes->b64)."""
    if not bits:
        return ''
    byte_array = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte = (byte << 1) | bits[i + j]
        byte_array.append(byte)
    return base64.b64encode(byte_array).decode('utf-8')

def string_to_bits(key_string):
    """Convert base64 string back to list of bits."""
    if not key_string:
        return []
    byte_array = base64.b64decode(key_string.encode('utf-8'))
    bits = []
    for byte in byte_array:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits

# ----------------------------
# DB Init / Migrations
# ----------------------------
def init_db():
    conn = get_db_connection()
    c = conn.cursor()

    # Users
    c.execute('''CREATE TABLE IF NOT EXISTS users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  password_hash TEXT NOT NULL,
                  role TEXT NOT NULL DEFAULT 'user',
                  email TEXT UNIQUE NOT NULL,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

    # Keys
    c.execute('''CREATE TABLE IF NOT EXISTS keys
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  user_id INTEGER,
                  key_name TEXT,
                  key_value TEXT,
                  key_length INTEGER,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (user_id) REFERENCES users (id))''')

    # Messages
    c.execute('''CREATE TABLE IF NOT EXISTS messages
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  sender_id INTEGER,
                  receiver_id INTEGER,
                  encrypted_message TEXT,
              qkd_session_id INTEGER,
              message_salt TEXT,
                  iv TEXT,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (sender_id) REFERENCES users (id),
                  FOREIGN KEY (receiver_id) REFERENCES users (id))''')
    
    # File Access flow (similar to message_access)
    c.execute('''CREATE TABLE IF NOT EXISTS file_access (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER NOT NULL,
        sender_id INTEGER NOT NULL,
        receiver_id INTEGER NOT NULL,
        request_token TEXT UNIQUE,
        status TEXT NOT NULL DEFAULT 'none', -- none/requested/provided/verified/denied
        provided_key_b64 TEXT,               -- base64 of key bits as provided by sender
        attempts INTEGER DEFAULT 0,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (file_id) REFERENCES file_messages (id),
        FOREIGN KEY (sender_id) REFERENCES users (id),
        FOREIGN KEY (receiver_id) REFERENCES users (id))''')
    # In the file_messages table creation, add:
    c.execute('''CREATE TABLE IF NOT EXISTS file_messages
             (id INTEGER PRIMARY KEY AUTOINCREMENT,
              sender_id INTEGER,
              receiver_id INTEGER,
              filename TEXT NOT NULL,
              file_data BLOB,
              encrypted_data BLOB,
              file_size INTEGER,
              mime_type TEXT,
              qkd_session_id INTEGER,
              message_salt TEXT,
              iv TEXT,
              ftp_path TEXT,  -- NEW: Store FTP path instead of large BLOB
              created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
              FOREIGN KEY (sender_id) REFERENCES users (id),
              FOREIGN KEY (receiver_id) REFERENCES users (id),
              FOREIGN KEY (qkd_session_id) REFERENCES qkd_sessions (id))''')
    

    # QKD sessions
    c.execute('''CREATE TABLE IF NOT EXISTS qkd_sessions
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  alice_id INTEGER,
                  bob_id INTEGER,
                  session_id TEXT,
                  raw_key_alice TEXT,
                  raw_key_bob TEXT,
                  bases_alice TEXT,
                  bases_bob TEXT,
                  sifted_key TEXT,
                  final_key TEXT,
                  error_rate REAL,
                  status TEXT,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  FOREIGN KEY (alice_id) REFERENCES users (id),
                  FOREIGN KEY (bob_id) REFERENCES users (id))''')

    # Face-auth counters / blocking
    c.execute('''CREATE TABLE IF NOT EXISTS auth_counters (
            username TEXT PRIMARY KEY,
            failed_face_login_attempts INTEGER DEFAULT 0,
            reason TEXT,
            is_blocked INTEGER DEFAULT 0,
            last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

    # Message Access flow:
    # One row per message: receiver requests key -> sender provides -> receiver verifies + decrypts
    c.execute('''CREATE TABLE IF NOT EXISTS message_access (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            request_token TEXT UNIQUE,
            status TEXT NOT NULL DEFAULT 'none', -- none/requested/provided/verified/denied
            provided_key_b64 TEXT,               -- base64 of key bits as provided by sender
            attempts INTEGER DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (message_id) REFERENCES messages (id),
            FOREIGN KEY (sender_id) REFERENCES users (id),
            FOREIGN KEY (receiver_id) REFERENCES users (id))''')

    # Seed admin
    cur = c.execute("SELECT COUNT(1) FROM users WHERE username='admin'")
    if cur.fetchone()[0] == 0:
        c.execute("INSERT INTO users (username, password_hash, role, email) VALUES (?,?,?,?)",
                  ('admin', hash_password('admin123'), 'admin', 'admin@example.com'))

    conn.commit()
    conn.close()

init_db()

# ----------------------------
# BB84 Implementation
# ----------------------------
class BB84Protocol:
    def __init__(self, key_length=256):
        self.key_length = key_length

    def generate_random_bits(self, length):
        return [secrets.randbits(1) for _ in range(length)]

    def generate_random_bases(self, length):
        # 0: rectilinear, 1: diagonal
        return [secrets.randbits(1) for _ in range(length)]

    def encode_qubits(self, bits, bases):
        qubits = []
        for bit, basis in zip(bits, bases):
            qubit = cirq.LineQubit(0)
            circuit = cirq.Circuit()
            if bit == 1:
                circuit.append(cirq.X(qubit))
            if basis == 1:
                circuit.append(cirq.H(qubit))
            qubits.append((qubit, circuit))
        return qubits

    def measure_qubits(self, qubits, measurement_bases):
        results = []
        for (qubit, circuit), basis in zip(qubits, measurement_bases):
            if basis == 1:
                circuit.append(cirq.H(qubit))
            circuit.append(cirq.measure(qubit, key='result'))
            simulator = cirq.Simulator()
            result = simulator.run(circuit)
            results.append(int(result.measurements['result'][0][0]))
        return results

    def simulate_eavesdropping(self, qubits, eavesdrop_probability=0.3):
        eavesdropped_qubits = []
        for qubit, circuit in qubits:
            if secrets.randbelow(1000) / 1000.0 < eavesdrop_probability:
                eve_basis = secrets.randbits(1)
                temp_circuit = circuit.copy()
                if eve_basis == 1:
                    temp_circuit.append(cirq.H(qubit))
                temp_circuit.append(cirq.measure(qubit, key='eve'))
                simulator = cirq.Simulator()
                result = simulator.run(temp_circuit)

                # Intercept-resend
                new_qubit = cirq.LineQubit(0)
                new_circuit = cirq.Circuit()
                if int(result.measurements['eve'][0][0]) == 1:
                    new_circuit.append(cirq.X(new_qubit))
                if eve_basis == 1:
                    new_circuit.append(cirq.H(new_qubit))
                eavesdropped_qubits.append((new_qubit, new_circuit))
            else:
                eavesdropped_qubits.append((qubit, circuit))
        return eavesdropped_qubits

    def sift_keys(self, alice_bits, alice_bases, bob_bits, bob_bases):
        sifted_key_alice, sifted_key_bob = [], []
        for a_bit, a_basis, b_bit, b_basis in zip(alice_bits, alice_bases, bob_bits, bob_bases):
            if a_basis == b_basis:
                sifted_key_alice.append(a_bit)
                sifted_key_bob.append(b_bit)
        return sifted_key_alice, sifted_key_bob

    def calculate_error_rate(self, key1, key2):
        if len(key1) != len(key2) or len(key1) == 0:
            return 1.0
        errors = sum(1 for a, b in zip(key1, key2) if a != b)
        return errors / len(key1)

    def perform_bb84_exchange(self, with_eavesdropping=False):
        alice_bits = self.generate_random_bits(self.key_length)
        alice_bases = self.generate_random_bases(self.key_length)
        qubits = self.encode_qubits(alice_bits, alice_bases)
        if with_eavesdropping:
            qubits = self.simulate_eavesdropping(qubits)
        bob_bases = self.generate_random_bases(self.key_length)
        bob_bits = self.measure_qubits(qubits, bob_bases)
        sifted_key_alice, sifted_key_bob = self.sift_keys(alice_bits, alice_bases, bob_bits, bob_bases)
        error_rate = self.calculate_error_rate(sifted_key_alice, sifted_key_bob)
        final_key = sifted_key_alice if error_rate < 0.1 else []
        return {
            'alice_bits': alice_bits,
            'alice_bases': alice_bases,
            'bob_bits': bob_bits,
            'bob_bases': bob_bases,
            'sifted_key_alice': sifted_key_alice,
            'sifted_key_bob': sifted_key_bob,
            'final_key': final_key,
            'error_rate': error_rate,
            'key_length': len(final_key)
        }

# ----------------------------
# Face Recognition Helpers
# ----------------------------
def predict(rgb_frame, knn_clf=None, model_path="./models/trained_model.clf", distance_threshold=0.5):
    if knn_clf is None:
        with open(model_path, 'rb') as f:
            knn_clf = pickle.load(f)
    X_face_locations = face_recognition.face_locations(rgb_frame, number_of_times_to_upsample=2)
    if len(X_face_locations) == 0:
        return []
    faces_encodings = face_recognition.face_encodings(rgb_frame, known_face_locations=X_face_locations)
    closest_distances = knn_clf.kneighbors(faces_encodings, n_neighbors=1)
    are_matches = [closest_distances[0][i][0] <= distance_threshold for i in range(len(X_face_locations))]
    return [(pred, loc) if rec else ("unknown", loc)
            for pred, loc, rec in zip(knn_clf.predict(faces_encodings), X_face_locations, are_matches)]

def _open_camera():
    """Open camera more robustly on Windows (DirectShow) and elsewhere."""
    is_windows = platform.system().lower().startswith('win')
    cap = None
    try:
        if is_windows:
            cap = cv2.VideoCapture(0, cv2.CAP_DSHOW)
        else:
            cap = cv2.VideoCapture(0)
        # Try to set a sane resolution; ignore if driver won’t honor
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
    except Exception:
        pass
    return cap

def identify_faces(video_capture, expected_username=None):
    """
    Headless loop with timeout; returns list of names detected in the last good frame.
    Stops early if expected_username is seen consistently.
    """
    if video_capture is None or not video_capture.isOpened():
        return []

    start = time.time()
    good_hits = 0
    last_face_names = []

    # Only process every other frame for speed
    process_this_frame = True

    while (time.time() - start) < FACE_AUTH_TIMEOUT_SEC:
        ret, frame = video_capture.read()
        if not ret:
            time.sleep(0.05)  # brief backoff if frame not ready
            continue

        # downscale + convert BGR->RGB
        small_frame = cv2.resize(frame, (0, 0), fx=FACE_AUTH_FRAME_DOWNSCALE, fy=FACE_AUTH_FRAME_DOWNSCALE)
        rgb_frame = np.ascontiguousarray(small_frame[:, :, ::-1])

        if process_this_frame:
            predictions = predict(rgb_frame)
            face_names = [name for (name, _loc) in predictions]
            last_face_names = face_names or last_face_names

            if expected_username and expected_username in face_names:
                good_hits += 1
                if good_hits >= FACE_AUTH_MIN_OK_FRAMES:
                    break  # early success
        process_this_frame = not process_this_frame

    try:
        video_capture.release()
    except Exception:
        pass
    cv2.destroyAllWindows()
    return last_face_names

def verify_face_for_username(expected_username):
    """
    Try to verify expected_username within a short timeout without any GUI window.
    """
    cap = _open_camera()
    try:
        names = identify_faces(cap, expected_username=expected_username)
        return expected_username in names
    except Exception:
        return False
    finally:
        try:
            if cap is not None:
                cap.release()
        except Exception:
            pass
        cv2.destroyAllWindows()
# ----------------------------
# Blocking / Counters
# ----------------------------
def ensure_counter_row(username):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("INSERT OR IGNORE INTO auth_counters(username) VALUES (?)", (username,))
    conn.commit()
    conn.close()

def get_counters(username):
    ensure_counter_row(username)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT failed_face_login_attempts, is_blocked FROM auth_counters WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    return {'failed_face_login_attempts': row[0], 'is_blocked': bool(row[1])}

def reset_face_login_attempts(username):
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE auth_counters SET failed_face_login_attempts=0, last_updated=CURRENT_TIMESTAMP WHERE username=?", (username,))
    conn.commit()
    conn.close()

def inc_face_login_attempts_and_maybe_block(username, max_attempts=3):
    ensure_counter_row(username)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT failed_face_login_attempts FROM auth_counters WHERE username=?", (username,))
    cur = c.fetchone()[0] or 0
    new_val = cur + 1
    is_block = 1 if new_val >= max_attempts else 0
    c.execute(
        "UPDATE auth_counters SET failed_face_login_attempts=?, reason='Login Attempts Failed', is_blocked=?, last_updated=CURRENT_TIMESTAMP WHERE username=?",
        (new_val, is_block, username)
    )
    conn.commit()
    conn.close()
    return new_val, bool(is_block)

def block_user(username, reason='Policy violation'):
    ensure_counter_row(username)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("UPDATE auth_counters SET reason=?, is_blocked=1, last_updated=CURRENT_TIMESTAMP WHERE username=?",
              (reason, username))
    conn.commit()
    conn.close()

def list_blocked_users():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("""
        SELECT u.username, IFNULL(u.email,''), 
               IFNULL(ac.failed_face_login_attempts,0), 
               IFNULL(ac.last_updated,''), 
               IFNULL(ac.reason,'')
        FROM users u
        JOIN auth_counters ac ON ac.username = u.username
        WHERE ac.is_blocked = 1
        ORDER BY ac.last_updated DESC
    """)
    rows = c.fetchall()
    conn.close()
    return rows

def is_blocked(username):
    return get_counters(username)['is_blocked']

def unblock_user(username):
    ensure_counter_row(username)
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("""
        UPDATE auth_counters
        SET is_blocked=0, failed_face_login_attempts=0, last_updated=CURRENT_TIMESTAMP
        WHERE username=?
    """, (username,))
    conn.commit()
    conn.close()

# ----------------------------
# Auth Decorators
# ----------------------------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        if is_blocked(session["username"]):
            flash("Your account is blocked. Please contact admin.", "error")
            return redirect(url_for("logout"))
        return f(*args, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return wrapper

# ----------------------------
# Routes
# ----------------------------
@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    # NOTE: kept simple; face-enrollment flow can be extended here
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']
        conn = get_db_connection()
        try:
            conn.execute('INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
                        (username, email, hash_password(password)))
            conn.commit()
            cam = cv2.VideoCapture(0)
            img_counter = 0
            #adno = int(0)
            DIR = f"./Dataset/{username}"
            try:
                os.mkdir(DIR)
            except FileExistsError:
                img_counter = len(os.listdir(DIR))
            while True:
                ret, frame = cam.read()
                cv2.imshow("Video", frame)
                if not ret:
                    break
                k = cv2.waitKey(1)
                if k % 256 == 27:
                    break
                elif k % 256 == 32:
                    img_name = f"./Dataset/{username}/opencv_frame_{img_counter}.png"
                    cv2.imwrite(img_name, frame)
                    img_counter += 1
            cam.release()
            cv2.destroyAllWindows()
            knn_train.trainer()
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists!', 'error')
        finally:
            conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    # Username/password + face check for non-admin; admins skip face-auth
    if request.method == 'POST':
        uname = request.form['username'].strip()
        pwd = request.form['password']
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
        conn.close()

        if user:
            counters = get_counters(uname)
            if counters['is_blocked']:
                flash('Your account is blocked due to suspicious activity. Contact admin.', 'error')
                return render_template('login.html')

        if user and user['password_hash'] == hash_password(pwd):
            print("user==",user)
            print("user['password_hash']==",user['password_hash'])
            print("Entered Password hash==", hash_password(pwd))
            print("user['role']==",user['role'])

            if user['role'] == 'admin':
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['role'] = user['role']
                session['email'] = user['email']
                blocked = list_blocked_users()
                return render_template('admin_dashboard.html', blocked=blocked)
            else:
                if verify_face_for_username(uname):
                    reset_face_login_attempts(uname)
                    session['user_id'] = user['id']
                    session['username'] = user['username']
                    session['role'] = user['role']
                    session['email'] = user['email']
                    return redirect(url_for('dashboard'))
                else:
                    attempts, blocked_flag = inc_face_login_attempts_and_maybe_block(uname, max_attempts=3)
                    if blocked_flag:
                        flash('Face not matched 3 times. You are blocked as potential eavesdropper.', 'error')
                    else:
                        flash(f'Face not matched. Attempts: {attempts}/3', 'error')
                    return render_template('login.html')

        flash('Invalid login credentials.', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route("/admin")
@admin_required
def admin_dashboard():
    blocked = list_blocked_users()
    return render_template("admin_dashboard.html", blocked=blocked)

# ------------- DASHBOARD (uses your existing template) -------------
@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db_connection()

    # ----------------- KEYS -----------------
    keys = conn.execute('''
        SELECT * FROM keys 
        WHERE user_id = ? 
        ORDER BY created_at DESC
    ''', (session['user_id'],)).fetchall()

    # ----------------- MESSAGES -----------------
    messages = conn.execute('''
        SELECT m.*, u.username AS sender_name 
        FROM messages m 
        JOIN users u ON m.sender_id = u.id 
        WHERE m.receiver_id = ? 
        ORDER BY m.created_at DESC
    ''', (session['user_id'],)).fetchall()

    # ----------------- FILE MESSAGES -----------------
    file_messages = conn.execute('''
        SELECT f.*, u.username AS sender_name 
        FROM file_messages f 
        JOIN users u ON f.sender_id = u.id 
        WHERE f.receiver_id = ? 
        ORDER BY f.created_at DESC
    ''', (session['user_id'],)).fetchall()

    # ----------------- QKD SESSIONS -----------------
    qkd_sessions = conn.execute('''
        SELECT q.*, 
               (CASE WHEN q.alice_id=? 
                     THEN (SELECT username FROM users WHERE id=q.bob_id)
                     ELSE (SELECT username FROM users WHERE id=q.alice_id) END) AS partner_name
        FROM qkd_sessions q 
        WHERE (q.alice_id = ? OR q.bob_id = ?)
        ORDER BY q.created_at DESC
    ''', (session['user_id'], session['user_id'], session['user_id'])).fetchall()

    # ----------------- MESSAGE KEY REQUESTS -----------------
    key_requests_to_you = conn.execute('''
        SELECT ma.id, ma.request_token, ma.status, ma.updated_at,
               m.id AS message_id, m.encrypted_message,
               r.username AS receiver_username
        FROM message_access ma
        JOIN messages m ON m.id = ma.message_id
        JOIN users r ON r.id = ma.receiver_id
        WHERE ma.sender_id = ? 
          AND ma.status IN ('requested', 'provided')
        ORDER BY ma.updated_at DESC
    ''', (session['user_id'],)).fetchall()

    # ----------------- FILE KEY REQUESTS -----------------
    file_key_requests_to_you = conn.execute('''
        SELECT fa.id, fa.request_token, fa.status, fa.updated_at,
               f.id AS file_id, f.filename,
               r.username AS receiver_username
        FROM file_access fa
        JOIN file_messages f ON f.id = fa.file_id
        JOIN users r ON r.id = fa.receiver_id
        WHERE fa.sender_id = ? 
          AND fa.status IN ('requested', 'provided')
        ORDER BY fa.updated_at DESC
    ''', (session['user_id'],)).fetchall()

    conn.close()

    # ----------------- RENDER DASHBOARD -----------------
    return render_template(
        'dashboard.html',
        keys=keys,
        messages=messages,
        file_messages=file_messages,
        qkd_sessions=qkd_sessions,
        key_requests_to_you=key_requests_to_you,
        file_key_requests_to_you=file_key_requests_to_you
    )



# ------------- QKD EXCHANGE (emails key to sender) -------------
@app.route('/qkd_exchange', methods=['GET', 'POST'])
@login_required
def qkd_exchange():
    if request.method == 'POST':
        partner_username = request.form['partner_username'].strip()
        key_length = int(request.form.get('key_length', 256))
        with_eavesdropping = 'eavesdropping' in request.form

        conn = get_db_connection()
        partner = conn.execute('SELECT * FROM users WHERE username = ?', (partner_username,)).fetchone()
        if not partner:
            flash('User not found!', 'error')
            #conn.close()
            return redirect(url_for('qkd_exchange'))

        bb84 = BB84Protocol(key_length)
        result = bb84.perform_bb84_exchange(with_eavesdropping)
        session_id = secrets.token_hex(16)

        session_id = secrets.token_hex(16)
       # Store QKD session but DON'T save the key to keys table yet
        conn.execute('''INSERT INTO qkd_sessions 
                        (alice_id, bob_id, session_id, raw_key_alice, raw_key_bob, 
                         bases_alice, bases_bob, sifted_key, final_key, error_rate, status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (session['user_id'], partner['id'], session_id,
                     bits_to_string(result['alice_bits']),
                     bits_to_string(result['bob_bits']),
                     bits_to_string(result['alice_bases']),
                     bits_to_string(result['bob_bases']),
                     bits_to_string(result['sifted_key_alice']),
                     bits_to_string(result['final_key']),
                     result['error_rate'],
                     'completed' if result['error_rate'] < 0.1 else 'failed'))

        conn.commit()
        #conn.close()

        if result['error_rate'] < 0.1 and result['final_key']:
            key_name = f"QKD_Key_{session_id[:8]}"
            key_b64 = bits_to_string(result['final_key'])
            # Save to both users
            conn.execute('INSERT INTO keys (user_id, key_name, key_value, key_length) VALUES (?,?,?,?)',
                         (session['user_id'], key_name, key_b64, len(result['final_key'])))
            conn.execute('INSERT INTO keys (user_id, key_name, key_value, key_length) VALUES (?,?,?,?)',
                         (partner['id'], key_name, key_b64, len(result['final_key'])))

            # Email the key to the SENDER (requester) as asked
            try:
                msg = Message(
                    subject=f"[QKD] Your shared key: {key_name}",
                    recipients=[session.get('email')]
                )
                msg.body = (
                    f"QKD exchange completed successfully with @{partner['username']}.\n\n"
                    f"Key Name: {key_name}\nKey Length: {len(result['final_key'])} bits\n\n"
                    f"Key (base64 packed bits):\n{key_b64}\n\n"
                    "Keep this key secret. You may need to provide it when your partner requests access."
                )
                mail.send(msg)
            except Exception as e:
                print("Email send error:", e)

        conn.commit()
        conn.close()

        flash(f'QKD exchange completed! Error rate: {result["error_rate"]:.2%}',
              'success' if result['error_rate'] < 0.1 else 'error')
        return redirect(url_for('dashboard'))

    return render_template('qkd_exchange.html')

# ------------- SEND ENCRYPTED MESSAGE (uses your existing template) -------------
@app.route('/send_message', methods=['GET', 'POST'])
@login_required
def send_message():
    if request.method == 'POST':
        receiver_username = request.form['receiver_username'].strip()
        message_text = request.form['message']
        qkd_session_id = request.form.get('qkd_session_id')  # Changed from key_id

        conn = get_db_connection()
        receiver = conn.execute('SELECT * FROM users WHERE username=?', (receiver_username,)).fetchone()
        if not receiver:
            flash('Receiver not found!', 'error')
            conn.close()
            return redirect(url_for('send_message'))

        # Get QKD session and extract the key
        qkd_session = conn.execute('''SELECT * FROM qkd_sessions 
                                      WHERE id=? AND (alice_id=? OR bob_id=?) AND status='completed' 
                                      AND final_key IS NOT NULL''',
                                   (qkd_session_id, session['user_id'], session['user_id'])).fetchone()
        
        if not qkd_session:
            flash('Invalid QKD session or no key available!', 'error')
            conn.close()
            return redirect(url_for('send_message'))

        # Use the QKD key for this specific message
        key_bits = string_to_bits(qkd_session['final_key'])
        
        # Generate a unique message key by combining QKD key with message-specific salt
        message_salt = secrets.token_bytes(16)
        combined_key = hashlib.sha256(
            bits_to_string(key_bits).encode() + message_salt
        ).digest()
        
        # Convert to bits for XOR encryption
        message_key_bits = []
        for byte in combined_key:
            for i in range(7, -1, -1):
                message_key_bits.append((byte >> i) & 1)
        
        # Ensure key is long enough
        while len(message_key_bits) < len(message_text) * 8:
            message_key_bits.extend(message_key_bits)
        message_key_bits = message_key_bits[:len(message_text) * 8]

        # Encrypt message
        message_bits = []
        for ch in message_text:
            b = ord(ch)
            for i in range(8):
                message_bits.append((b >> (7 - i)) & 1)

        encrypted_bits = [m ^ k for m, k in zip(message_bits, message_key_bits)]
        encrypted_message = bits_to_string(encrypted_bits)
        iv = secrets.token_hex(16)

        # Save message with the message-specific salt
        cur = conn.execute('''INSERT INTO messages 
                             (sender_id, receiver_id, encrypted_message, iv, message_salt, qkd_session_id) 
                             VALUES (?,?,?,?,?,?)''',
                          (session['user_id'], receiver['id'], encrypted_message, iv, 
                           base64.b64encode(message_salt).decode(), qkd_session_id))
        message_id = cur.lastrowid

        # Initialize access row
        conn.execute('INSERT INTO message_access (message_id, sender_id, receiver_id, status) VALUES (?,?,?,?)',
                     (message_id, session['user_id'], receiver['id'], 'none'))

        # MARK QKD SESSION AS USED (optional: prevent reuse)
        conn.execute('UPDATE qkd_sessions SET status="used" WHERE id=?', (qkd_session_id,))

        conn.commit()
        conn.close()

        flash('Message encrypted and sent successfully!', 'success')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    # Show available QKD sessions instead of stored keys
    qkd_sessions = conn.execute('''SELECT q.*, 
                                  (CASE WHEN q.alice_id=? THEN (SELECT username FROM users WHERE id=q.bob_id)
                                        ELSE (SELECT username FROM users WHERE id=q.alice_id) END) as partner_name
                                  FROM qkd_sessions q 
                                  WHERE (q.alice_id = ? OR q.bob_id = ?) 
                                  AND q.status = 'completed'
                                  AND q.final_key IS NOT NULL
                                  ORDER BY q.created_at DESC''',
                               (session['user_id'], session['user_id'], session['user_id'])).fetchall()
    conn.close()
    
    return render_template('send_message.html', qkd_sessions=qkd_sessions)

# ------------- DECRYPT (with request/provide/verify flow) -------------
@app.route('/decrypt_message/<int:message_id>', methods=['GET'])
@login_required
def decrypt_message(message_id):
    conn = get_db_connection()
    message = conn.execute('''SELECT m.*, u.username as sender_name, u.id as sender_id
                              FROM messages m 
                              JOIN users u ON m.sender_id = u.id 
                              WHERE m.id=? AND m.receiver_id=?''',
                           (message_id, session['user_id'])).fetchone()
    if not message:
        conn.close()
        flash('Message not found!', 'error')
        return redirect(url_for('dashboard'))

    access = conn.execute('SELECT * FROM message_access WHERE message_id=? AND receiver_id=?',
                          (message_id, session['user_id'])).fetchone()
    conn.close()

    # Show decrypt page with current status and actions
    return render_template('decrypt_message.html', message=message, access=access)

@app.route('/request_key/<int:message_id>', methods=['POST'])
@login_required
def request_key(message_id):
    # Receiver asks the sender for the key
    conn = get_db_connection()
    row = conn.execute('SELECT m.*, s.username as sender_username, s.email as sender_email \
                        FROM messages m JOIN users s ON s.id=m.sender_id \
                        WHERE m.id=? AND m.receiver_id=?',
                       (message_id, session['user_id'])).fetchone()
    if not row:
        conn.close()
        flash('Message not found or not authorized.', 'error')
        return redirect(url_for('dashboard'))

    token = secrets.token_urlsafe(24)
    conn.execute('UPDATE message_access SET request_token=?, status="requested", updated_at=CURRENT_TIMESTAMP \
                  WHERE message_id=? AND receiver_id=?',
                 (token, message_id, session['user_id']))
    conn.commit()
    conn.close()

    # Email the sender with a link to provide the key
    try:
        link = url_for('provide_key', token=token, _external=True)
        msg = Message(
            subject=f"[QKD] Key request for message #{message_id}",
            recipients=[row['sender_email']]
        )
        msg.body = (f"User @{session['username']} has requested the decryption key for message #{message_id}.\n\n"
                    f"To provide the key, open this link:\n{link}\n\n"
                    "You can paste the base64 key (as emailed to you after QKD) or select the matching key from your vault.")
        mail.send(msg)
        flash('Request sent to sender via email.', 'success')
    except Exception as e:
        print("Email send error:", e)
        flash('Could not send email to sender (check server logs).', 'error')

    return redirect(url_for('decrypt_message', message_id=message_id))

# --- Unified "provide key" route: supports /provide_key/<token> and /provide_key?token=... ---
@app.route('/provide_key', defaults={'token': None}, methods=['GET', 'POST'])
@app.route('/provide_key/<token>', methods=['GET', 'POST'])
def provide_key(token):
    # Accept token from path OR query string
    token = (token or request.args.get('token') or '').strip()
    if not token:
        flash('Missing token.', 'error')
        return redirect(url_for('login'))

    # Fetch access row
    conn = get_db_connection()
    access = conn.execute('SELECT * FROM message_access WHERE request_token=?', (token,)).fetchone()
    if not access:
        conn.close()
        flash('Invalid or expired token.', 'error')
        return redirect(url_for('login'))

    # Fetch meta info to render and to validate sender identity
    meta = conn.execute('''SELECT m.id AS message_id,
                                  r.username AS receiver_username,
                                  s.id AS sender_id,
                                  s.username AS sender_username
                           FROM messages m
                           JOIN users r ON r.id = m.receiver_id
                           JOIN users s ON s.id = m.sender_id
                           WHERE m.id = ?''', (access['message_id'],)).fetchone()
    conn.close()

    if request.method == 'POST':
        # Must be logged in AS THE SENDER
        if 'user_id' not in session or session['user_id'] != meta['sender_id']:
            flash('Please log in as the message sender to provide a key.', 'error')
            return redirect(url_for('login'))

        provided_key_b64 = (request.form.get('provided_key_b64') or '').strip()
        if not provided_key_b64:
            flash('Key cannot be empty.', 'error')
            return redirect(request.url)

        # Save provided key
        conn = get_db_connection()
        conn.execute('''UPDATE message_access
                           SET provided_key_b64=?,
                               status="provided",
                               updated_at=CURRENT_TIMESTAMP
                         WHERE request_token=?''',
                     (provided_key_b64, token))
        conn.commit()
        conn.close()

        # Email the RECEIVER with the key (and optionally CC the sender)
        try:
            conn2 = get_db_connection()
            rec = conn2.execute('''
                SELECT u.email AS receiver_email, u.username AS receiver_username,
                       s.email AS sender_email,  s.username AS sender_username
                FROM messages m
                JOIN users u ON u.id = m.receiver_id
                JOIN users s ON s.id = m.sender_id
                WHERE m.id = ?
            ''', (meta['message_id'],)).fetchone()
            conn2.close()

            if rec and rec['receiver_email']:
                msg = Message(
                    subject=f"[QKD] Key provided for message #{meta['message_id']}",
                    recipients=[rec['receiver_email']]
                )
                msg.body = (
                    f"Hello @{rec['receiver_username']},\n\n"
                    f"@{rec['sender_username']} has provided the key for your message #{meta['message_id']}.\n\n"
                    f"Key (base64):\n{provided_key_b64}\n\n"
                    "Next step:\n"
                    "1) Open the app → Dashboard → the message → Enter Key & Face-Authenticate\n"
                    "2) Paste this key exactly and submit. Three wrong attempts will block your account.\n\n"
                    "— QKD System"
                )
                # Optional: CC sender so both have a copy
                if rec['sender_email']:
                    msg.cc = [rec['sender_email']]
                mail.send(msg)
        except Exception as e:
            print("Email-to-receiver error:", e)

        flash('Key saved and emailed to the receiver.', 'success')
        return redirect(url_for('dashboard'))

    # GET → show form
    return render_template('provide_key.html', access=access, meta=meta)



@app.route('/unlock_message/<int:message_id>', methods=['POST'])
@login_required
def unlock_message(message_id):
    entered_key_b64 = (request.form.get('entered_key_b64') or '').strip()

    conn = get_db_connection()
    message = conn.execute('''SELECT m.*, q.final_key as qkd_key 
                             FROM messages m 
                             LEFT JOIN qkd_sessions q ON m.qkd_session_id = q.id
                             WHERE m.id=? AND m.receiver_id=?''',
                          (message_id, session['user_id'])).fetchone()
    access = conn.execute('SELECT * FROM message_access WHERE message_id=? AND receiver_id=?',
                         (message_id, session['user_id'])).fetchone()

    if not message or not access:
        conn.close()
        flash('Message not found or unauthorized.', 'error')
        return redirect(url_for('dashboard'))

    # Face authentication FIRST
    if not verify_face_for_username(session['username']):
        conn.execute('UPDATE message_access SET status="denied", attempts=COALESCE(attempts,0)+1 WHERE id=?',
                    (access['id'],))
        conn.commit()
        conn.close()
        block_user(session['username'], reason='Face mismatch during protected-message unlock')
        flash('Face not matched. You are blocked.', 'error')
        return redirect(url_for('logout'))

    # Reconstruct the message-specific key
    try:
        qkd_key_bits = string_to_bits(message['qkd_key'])
        message_salt = base64.b64decode(message['message_salt'])
        
        # Recreate the combined key
        combined_key = hashlib.sha256(
            bits_to_string(qkd_key_bits).encode() + message_salt
        ).digest()
        
        message_key_bits = []
        for byte in combined_key:
            for i in range(7, -1, -1):
                message_key_bits.append((byte >> i) & 1)
        
        # Decrypt
        enc_bits = string_to_bits(message['encrypted_message'])
        decrypted_bits = [e ^ k for e, k in zip(enc_bits, message_key_bits)]
        
        plaintext = ''
        for i in range(0, min(len(decrypted_bits), 8*100), 8):
            byte = 0
            for j in range(8):
                if i + j < len(decrypted_bits):
                    byte = (byte << 1) | decrypted_bits[i + j]
            if 32 <= byte <= 126:
                plaintext += chr(byte)
            else:
                break
                
    except Exception as e:
        plaintext = ''
        print(f"Decryption error: {e}")

    conn.execute('UPDATE message_access SET status="verified", updated_at=CURRENT_TIMESTAMP WHERE id=?',
                (access['id'],))
    conn.commit()
    conn.close()

    if not plaintext:
        flash('Decryption failed!', 'error')
        return redirect(url_for('decrypt_message', message_id=message_id))

    flash('Message decrypted successfully!', 'success')
    return render_template('decrypt_message.html', message=message, access=access, decrypted_text=plaintext)

# ------------- Admin unblock -------------
@app.route("/admin/unblock", methods=["POST"])
@admin_required
def admin_unblock():
    username = request.form.get("username","").strip()
    if not username:
        flash("No username provided", "error")
        return redirect(url_for("admin_dashboard"))
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not user:
        flash("User not found", "error")
        return redirect(url_for("admin_dashboard"))
    unblock_user(username)
    flash(f"User {username} activated (unblocked).", "success")
    return redirect(url_for("admin_dashboard"))
# ------------- SEND ENCRYPTED FILE -------------
@app.route('/send_file', methods=['GET', 'POST'])
@login_required
def send_file():
    if request.method == 'POST':
        receiver_username = request.form['receiver_username'].strip()
        qkd_session_id = request.form.get('qkd_session_id')
        uploaded_file = request.files['file']

        if not uploaded_file or uploaded_file.filename == '':
            flash('No file selected!', 'error')
            return redirect(url_for('send_file'))

        conn = get_db_connection()
        receiver = conn.execute('SELECT * FROM users WHERE username=?', (receiver_username,)).fetchone()
        if not receiver:
            flash('Receiver not found!', 'error')
            conn.close()
            return redirect(url_for('send_file'))

        # Get QKD session and extract the key
        qkd_session = conn.execute('''SELECT * FROM qkd_sessions 
                                      WHERE id=? AND (alice_id=? OR bob_id=?) AND status='completed' 
                                      AND final_key IS NOT NULL''',
                                   (qkd_session_id, session['user_id'], session['user_id'])).fetchone()
        
        if not qkd_session:
            flash('Invalid QKD session or no key available!', 'error')
            conn.close()
            return redirect(url_for('send_file'))

        # Read file data
        file_data = uploaded_file.read()
        filename = uploaded_file.filename
        mime_type = uploaded_file.content_type or 'application/octet-stream'
        file_size = len(file_data)

        # Use the QKD key for this specific file
        key_bits = string_to_bits(qkd_session['final_key'])
        
        # Generate a unique file key by combining QKD key with file-specific salt
        file_salt = secrets.token_bytes(16)
        combined_key = hashlib.sha256(
            bits_to_string(key_bits).encode() + file_salt
        ).digest()
        
        # Convert to bits for XOR encryption
        file_key_bits = []
        for byte in combined_key:
            for i in range(7, -1, -1):
                file_key_bits.append((byte >> i) & 1)
        
        # Ensure key is long enough
        while len(file_key_bits) < len(file_data) * 8:
            file_key_bits.extend(file_key_bits)
        file_key_bits = file_key_bits[:len(file_data) * 8]

        # Encrypt file data
        # Encrypt file data
        file_bits = []
        for byte in file_data:
            for i in range(7, -1, -1):
                file_bits.append((byte >> i) & 1)  # Fixed: consistent bit order
        # Ensure key bits match file bits length
        if len(file_key_bits) < len(file_bits):
            # Extend key bits if needed
            extended_key = []
            while len(extended_key) < len(file_bits):
                extended_key.extend(file_key_bits)
            file_key_bits = extended_key[:len(file_bits)]
        encrypted_bits = [f ^ k for f, k in zip(file_bits, file_key_bits)]
        # Convert encrypted bits to bytes for FTP storage
        encrypted_bytes = bytearray()
        for i in range(0, len(encrypted_bits), 8):
                if i + 8 <= len(encrypted_bits):
                    byte = 0
                    for j in range(8):
                        byte = (byte << 1) | encrypted_bits[i + j]
                    encrypted_bytes.append(byte)
            # Store base64 version in DB for reference
        encrypted_data = base64.b64encode(encrypted_bytes).decode('utf-8')
        iv = secrets.token_hex(16)
        # Upload encrypted file to FTP
        encrypted_filename = f"encrypted_{secrets.token_hex(8)}_{filename}"
        ftp_path = upload_to_ftp(bytes(encrypted_bytes), encrypted_filename)

        
        if not ftp_path:
            flash('Failed to upload file to storage. Please try again.', 'error')
            conn.close()
            return redirect(url_for('send_file'))

        # Save file message with FTP path instead of storing data locally
        cur = conn.execute('''INSERT INTO file_messages 
                             (sender_id, receiver_id, filename, file_data, encrypted_data, 
                              file_size, mime_type, qkd_session_id, message_salt, iv, ftp_path) 
                             VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                          (session['user_id'], receiver['id'], filename, None, encrypted_data,
                           file_size, mime_type, qkd_session_id, 
                           base64.b64encode(file_salt).decode(), iv, ftp_path))
        file_id = cur.lastrowid

        # Initialize file access row
        conn.execute('INSERT INTO file_access (file_id, sender_id, receiver_id, status) VALUES (?,?,?,?)',
                     (file_id, session['user_id'], receiver['id'], 'none'))

        # MARK QKD SESSION AS USED
        conn.execute('UPDATE qkd_sessions SET status="used" WHERE id=?', (qkd_session_id,))

        conn.commit()
        conn.close()

        flash(f'File "{filename}" encrypted, uploaded to secure storage, and sent successfully!', 'success')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    # Show available QKD sessions
    qkd_sessions = conn.execute('''SELECT q.*, 
                                  (CASE WHEN q.alice_id=? THEN (SELECT username FROM users WHERE id=q.bob_id)
                                        ELSE (SELECT username FROM users WHERE id=q.alice_id) END) as partner_name
                                  FROM qkd_sessions q 
                                  WHERE (q.alice_id = ? OR q.bob_id = ?) 
                                  AND q.status = 'completed'
                                  AND q.final_key IS NOT NULL
                                  ORDER BY q.created_at DESC''',
                               (session['user_id'], session['user_id'], session['user_id'])).fetchall()
    conn.close()
    
    return render_template('send_file.html', qkd_sessions=qkd_sessions)
# ------------- DECRYPT FILE (with request/provide/verify flow) -------------
@app.route('/decrypt_file/<int:file_id>', methods=['GET'])
@login_required
def decrypt_file(file_id):
    conn = get_db_connection()
    file_msg = conn.execute('''SELECT f.*, u.username as sender_name, u.id as sender_id
                              FROM file_messages f 
                              JOIN users u ON f.sender_id = u.id 
                              WHERE f.id=? AND f.receiver_id=?''',
                           (file_id, session['user_id'])).fetchone()
    if not file_msg:
        conn.close()
        flash('File not found!', 'error')
        return redirect(url_for('dashboard'))

    access = conn.execute('SELECT * FROM file_access WHERE file_id=? AND receiver_id=?',
                          (file_id, session['user_id'])).fetchone()
    conn.close()

    return render_template('decrypt_file.html', file_msg=file_msg, access=access)

@app.route('/request_file_key/<int:file_id>', methods=['POST'])
@login_required
def request_file_key(file_id):
    # Receiver asks the sender for the file key
    conn = get_db_connection()
    row = conn.execute('SELECT f.*, s.username as sender_username, s.email as sender_email \
                        FROM file_messages f JOIN users s ON s.id=f.sender_id \
                        WHERE f.id=? AND f.receiver_id=?',
                       (file_id, session['user_id'])).fetchone()
    if not row:
        conn.close()
        flash('File not found or not authorized.', 'error')
        return redirect(url_for('dashboard'))

    token = secrets.token_urlsafe(24)
    conn.execute('UPDATE file_access SET request_token=?, status="requested", updated_at=CURRENT_TIMESTAMP \
                  WHERE file_id=? AND receiver_id=?',
                 (token, file_id, session['user_id']))
    conn.commit()
    conn.close()

    # Email the sender with a link to provide the key
    try:
        link = url_for('provide_file_key', token=token, _external=True)
        msg = Message(
            subject=f"[QKD] Key request for file: {row['filename']}",
            recipients=[row['sender_email']]
        )
        msg.body = (f"User @{session['username']} has requested the decryption key for file: {row['filename']}.\n\n"
                    f"To provide the key, open this link:\n{link}\n\n"
                    "You can paste the base64 key (as emailed to you after QKD) or select the matching key from your vault.")
        mail.send(msg)
        flash('Request sent to sender via email.', 'success')
    except Exception as e:
        print("Email send error:", e)
        flash('Could not send email to sender (check server logs).', 'error')

    return redirect(url_for('decrypt_file', file_id=file_id))

# ------------- PROVIDE FILE KEY -------------
@app.route('/provide_file_key', defaults={'token': None}, methods=['GET', 'POST'])
@app.route('/provide_file_key/<token>', methods=['GET', 'POST'])
def provide_file_key(token):
    token = (token or request.args.get('token') or '').strip()
    if not token:
        flash('Missing token.', 'error')
        return redirect(url_for('login'))

    conn = get_db_connection()
    access = conn.execute('SELECT * FROM file_access WHERE request_token=?', (token,)).fetchone()
    if not access:
        conn.close()
        flash('Invalid or expired token.', 'error')
        return redirect(url_for('login'))

    meta = conn.execute('''SELECT f.id AS file_id, f.filename,
                                  r.username AS receiver_username,
                                  s.id AS sender_id,
                                  s.username AS sender_username
                           FROM file_messages f
                           JOIN users r ON r.id = f.receiver_id
                           JOIN users s ON s.id = f.sender_id
                           WHERE f.id = ?''', (access['file_id'],)).fetchone()
    conn.close()

    if request.method == 'POST':
        if 'user_id' not in session or session['user_id'] != meta['sender_id']:
            flash('Please log in as the file sender to provide a key.', 'error')
            return redirect(url_for('login'))

        provided_key_b64 = (request.form.get('provided_key_b64') or '').strip()
        if not provided_key_b64:
            flash('Key cannot be empty.', 'error')
            return redirect(request.url)

        conn = get_db_connection()
        conn.execute('''UPDATE file_access
                           SET provided_key_b64=?,
                               status="provided",
                               updated_at=CURRENT_TIMESTAMP
                         WHERE request_token=?''',
                     (provided_key_b64, token))
        conn.commit()
        conn.close()

        # Email the RECEIVER
        try:
            conn2 = get_db_connection()
            rec = conn2.execute('''
                SELECT u.email AS receiver_email, u.username AS receiver_username,
                       s.email AS sender_email,  s.username AS sender_username
                FROM file_messages f
                JOIN users u ON u.id = f.receiver_id
                JOIN users s ON s.id = f.sender_id
                WHERE f.id = ?
            ''', (meta['file_id'],)).fetchone()
            conn2.close()

            if rec and rec['receiver_email']:
                msg = Message(
                    subject=f"[QKD] Key provided for file: {meta['filename']}",
                    recipients=[rec['receiver_email']]
                )
                msg.body = (
                    f"Hello @{rec['receiver_username']},\n\n"
                    f"@{rec['sender_username']} has provided the key for your file: {meta['filename']}.\n\n"
                    f"Key (base64):\n{provided_key_b64}\n\n"
                    "Next step:\n"
                    "1) Open the app → Dashboard → the file → Enter Key & Face-Authenticate\n"
                    "2) Paste this key exactly and submit. Three wrong attempts will block your account.\n\n"
                    "— QKD System"
                )
                if rec['sender_email']:
                    msg.cc = [rec['sender_email']]
                mail.send(msg)
        except Exception as e:
            print("Email-to-receiver error:", e)

        flash('Key saved and emailed to the receiver.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('provide_file_key.html', access=access, meta=meta)

@app.route('/unlock_file/<int:file_id>', methods=['POST'])
@login_required
def unlock_file(file_id):
    entered_key_b64 = (request.form.get('entered_key_b64') or '').strip()

    conn = get_db_connection()
    file_msg = conn.execute('''SELECT f.*, q.final_key as qkd_key 
                             FROM file_messages f 
                             LEFT JOIN qkd_sessions q ON f.qkd_session_id = q.id
                             WHERE f.id=? AND f.receiver_id=?''',
                          (file_id, session['user_id'])).fetchone()
    access = conn.execute('SELECT * FROM file_access WHERE file_id=? AND receiver_id=?',
                         (file_id, session['user_id'])).fetchone()

    if not file_msg or not access:
        conn.close()
        flash('File not found or unauthorized.', 'error')
        return redirect(url_for('dashboard'))

    # Face authentication FIRST
    if not verify_face_for_username(session['username']):
        conn.execute('UPDATE file_access SET status="denied", attempts=COALESCE(attempts,0)+1 WHERE id=?',
                    (access['id'],))
        conn.commit()
        conn.close()
        block_user(session['username'], reason='Face mismatch during protected-file unlock')
        flash('Face not matched. You are blocked.', 'error')
        return redirect(url_for('logout'))

    try:
        # ---------- Get encrypted data from FTP ----------
        encrypted_bytes = download_from_ftp(file_msg['ftp_path'])
        if not encrypted_bytes:
            flash('Could not download encrypted file from storage.', 'error')
            return redirect(url_for('decrypt_file', file_id=file_id))
        
        # Convert encrypted bytes to bits
        encrypted_bits = []
        for byte in encrypted_bytes:
            for i in range(7, -1, -1):
                encrypted_bits.append((byte >> i) & 1)

        # ---------- Recreate the same file key ----------
        qkd_key_bits = string_to_bits(file_msg['qkd_key'])
        file_salt = base64.b64decode(file_msg['message_salt'])

        # Recreate the combined key exactly as during encryption
        combined_key = hashlib.sha256(
            bits_to_string(qkd_key_bits).encode() + file_salt
        ).digest()

        # Generate file key bits
        file_key_bits = []
        for byte in combined_key:
            for i in range(7, -1, -1):
                file_key_bits.append((byte >> i) & 1)

        # Extend key bits to match encrypted data length
        key_length_needed = len(encrypted_bits)
        extended_key_bits = []
        while len(extended_key_bits) < key_length_needed:
            extended_key_bits.extend(file_key_bits)
        extended_key_bits = extended_key_bits[:key_length_needed]

        # ---------- XOR decrypt ----------
        if len(encrypted_bits) != len(extended_key_bits):
            flash(f'Key length mismatch: encrypted={len(encrypted_bits)}, key={len(extended_key_bits)}', 'error')
            return redirect(url_for('decrypt_file', file_id=file_id))

        decrypted_bits = [e ^ k for e, k in zip(encrypted_bits, extended_key_bits)]

        # Convert bits → bytes
        decrypted_data = bytearray()
        for i in range(0, len(decrypted_bits), 8):
            if i + 8 <= len(decrypted_bits):
                byte = 0
                for j in range(8):
                    byte = (byte << 1) | decrypted_bits[i + j]
                decrypted_data.append(byte)

    except Exception as e:
        decrypted_data = None
        print(f"File decryption error: {e}")
        import traceback
        traceback.print_exc()

    if not decrypted_data:
        flash('File decryption failed! Check if the correct key is being used.', 'error')
        return redirect(url_for('decrypt_file', file_id=file_id))

    # Update access status
    conn.execute('UPDATE file_access SET status="verified", updated_at=CURRENT_TIMESTAMP WHERE id=?',
                (access['id'],))
    conn.commit()
    conn.close()

    # ---------- Serve decrypted file ----------
    from io import BytesIO
    from flask import send_file

    return send_file(
        BytesIO(decrypted_data),
        as_attachment=True,
        download_name=file_msg['filename'],
        mimetype=file_msg['mime_type']
    )

# ----------------------------
# Main
# ----------------------------
if __name__ == '__main__':
    app.run(debug=True,use_reloader=False, threaded=True)
