import os, io, csv, json, base64, sqlite3, secrets, time, hashlib, hmac
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g, abort, Response, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = "/tmp" if os.environ.get("VERCEL") else APP_DIR
DB_PATH = os.path.join(DATA_DIR, "vault.db")
SECRET_FILE = os.path.join(DATA_DIR, ".flask_secret")

def load_or_create_secret():
    env_secret = os.environ.get("VAULT_SESSION_SECRET")
    if env_secret:
        return env_secret
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            return f.read().strip()
    new_secret = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(new_secret)
    return new_secret

app = Flask(
    __name__,
    template_folder=os.path.join(APP_DIR, "templates"),
    static_folder=os.path.join(APP_DIR, "static"),
    static_url_path="/static"
)
app.secret_key = load_or_create_secret()
app.config.update(
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

ROLES = ["Data Subject", "Authorised Staff", "Security Administrator", "Compliance Auditor"]

FAILED_ATTEMPTS = {}
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 300

def is_locked_out(key):
    record = FAILED_ATTEMPTS.get(key)
    if not record:
        return False
    count, until = record
    if time.time() < until:
        return True
    if until > 0:
        FAILED_ATTEMPTS.pop(key, None)
    return False

def record_failure(key):
    count, _ = FAILED_ATTEMPTS.get(key, [0, 0])
    count += 1
    until = time.time() + LOCKOUT_SECONDS if count >= MAX_ATTEMPTS else 0
    FAILED_ATTEMPTS[key] = [count, until]

def clear_failures(key):
    FAILED_ATTEMPTS.pop(key, None)

def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(24)
    return session["_csrf_token"]

app.jinja_env.globals["csrf_token"] = get_csrf_token

APP_CSS = """
:root {
  --bg: #070d19;
  --surface: #0d1626;
  --surface-2: #121e33;
  --border: rgba(148, 163, 184, 0.14);
  --text: #f1f5f9;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --primary: #3b82f6;
  --primary-hover: #2563eb;
  --success: #10b981;
  --danger: #ef4444;
  --warning: #f59e0b;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  min-height: 100vh;
}
a { color: #60a5fa; text-decoration: none; }
a:hover { text-decoration: underline; }

/* Auth Pages */
.auth-body {
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 100vh;
  padding: 20px;
  background: radial-gradient(circle at top, #101f3c 0%, #070d19 65%);
}
.auth-card {
  width: 100%;
  max-width: 420px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 32px 28px;
  box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
}
.auth-logo { text-align: center; margin-bottom: 24px; }
.logo-icon {
  width: 52px; height: 52px; margin: 0 auto 12px;
  background: rgba(59, 130, 246, 0.15);
  border: 1px solid rgba(59, 130, 246, 0.35);
  border-radius: 14px;
  display: flex; align-items: center; justify-content: center;
  font-size: 24px;
}
.auth-title { font-size: 22px; font-weight: 700; margin-bottom: 6px; }
.auth-subtitle { font-size: 13.5px; color: var(--text-secondary); }

/* App Shell & Sidebar */
.app-shell { display: flex; min-height: 100vh; }
.sidebar {
  width: 260px;
  background: var(--surface);
  border-right: 1px solid var(--border);
  padding: 20px 16px;
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
}
.brand {
  display: flex; align-items: center; gap: 12px;
  color: var(--text); font-weight: 700; font-size: 15px;
  margin-bottom: 24px; text-decoration: none !important;
}
.brand small { display: block; font-size: 10px; color: var(--text-muted); letter-spacing: 0.06em; margin-top: 2px; }
.brand-icon {
  width: 38px; height: 38px; border-radius: 10px;
  background: rgba(59, 130, 246, 0.15);
  border: 1px solid rgba(59, 130, 246, 0.35);
  display: flex; align-items: center; justify-content: center;
  flex-shrink: 0;
}
.brand-icon svg { width: 20px; height: 20px; fill: #38bdf8; }
.nav-section {
  font-size: 11px; font-weight: 700; text-transform: uppercase;
  letter-spacing: 0.08em; color: var(--text-muted);
  margin: 14px 0 8px 10px;
}
.side-nav { display: flex; flex-direction: column; gap: 4px; }
.side-nav a {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 12px; border-radius: 10px;
  color: var(--text-secondary); font-size: 14px; font-weight: 500;
  text-decoration: none !important; transition: 0.15s;
}
.side-nav a svg { width: 18px; height: 18px; opacity: 0.8; flex-shrink: 0; }
.side-nav a:hover { background: rgba(255, 255, 255, 0.04); color: var(--text); }
.side-nav a.active {
  background: rgba(59, 130, 246, 0.16);
  color: #60a5fa;
  border: 1px solid rgba(59, 130, 246, 0.3);
}
.sidebar-footer {
  margin-top: auto; padding-top: 16px;
  border-top: 1px solid var(--border);
}
.user-chip {
  display: flex; align-items: center; gap: 10px;
  background: var(--surface-2); padding: 10px;
  border-radius: 10px; margin-bottom: 10px;
}
.avatar {
  width: 34px; height: 34px; border-radius: 50%;
  background: #0284c7; color: #fff; font-weight: 700;
  display: flex; align-items: center; justify-content: center;
}
.user-chip b { display: block; font-size: 13.5px; }
.user-chip small { display: block; font-size: 11.5px; color: var(--text-secondary); }
.logout-btn {
  display: block; text-align: center; padding: 8px;
  border-radius: 8px; background: rgba(239, 68, 68, 0.12);
  color: #fca5a5; font-size: 13px; font-weight: 600;
}

/* Main Area */
.main-area { flex: 1; display: flex; flex-direction: column; min-width: 0; }
.topbar {
  padding: 18px 28px;
  border-bottom: 1px solid var(--border);
  background: rgba(13, 22, 38, 0.7);
  display: flex; align-items: center; justify-content: space-between;
}
.topbar h2 { font-size: 20px; font-weight: 700; }
.role-badge {
  padding: 6px 14px; border-radius: 999px; font-size: 12.5px; font-weight: 600;
  background: rgba(14, 165, 233, 0.15); color: #38bdf8;
  border: 1px solid rgba(14, 165, 233, 0.3);
}
.content { padding: 24px 28px; flex: 1; }
.app-footer {
  padding: 14px 28px; border-top: 1px solid var(--border);
  font-size: 12px; color: var(--text-muted);
  display: flex; justify-content: space-between;
}

/* Cards, Grids, Forms & Tables */
.grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 20px; }
.grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 18px; }
.grid-4, .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 20px;
  margin-bottom: 20px;
}
.card-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 16px; gap: 12px; flex-wrap: wrap; }
.card-title { font-size: 16px; font-weight: 700; }
.form-group { margin-bottom: 14px; }
.form-label { display: block; font-size: 13px; font-weight: 600; color: var(--text-secondary); margin-bottom: 6px; }
input, select, textarea {
  width: 100%; padding: 10px 12px; border-radius: 9px;
  border: 1px solid var(--border); background: var(--surface-2);
  color: var(--text); font-size: 14px; outline: none;
}
input:focus, select:focus, textarea:focus { border-color: var(--primary); }
.hint { font-size: 12px; color: var(--text-muted); margin-top: 5px; }
.btn {
  display: inline-flex; align-items: center; justify-content: center;
  padding: 10px 16px; border-radius: 9px; border: none;
  font-size: 14px; font-weight: 600; cursor: pointer; width: 100%;
  transition: 0.15s;
}
.btn-sm { padding: 7px 12px; font-size: 12.5px; width: auto; }
.btn-primary { background: var(--primary); color: #fff; }
.btn-primary:hover { background: var(--primary-hover); }
.btn-danger { background: rgba(239, 68, 68, 0.16); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }

/* Badges & Flash Messages */
.badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
.badge-success { background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.3); }
.badge-danger { background: rgba(239, 68, 68, 0.15); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.3); }
.flash { padding: 12px 16px; border-radius: 10px; margin-bottom: 16px; font-size: 13.5px; }
.flash.success { background: rgba(16, 185, 129, 0.15); border: 1px solid rgba(16, 185, 129, 0.35); color: #6ee7b7; }
.flash.error { background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.35); color: #fca5a5; }
.flash.info { background: rgba(59, 130, 246, 0.15); border: 1px solid rgba(59, 130, 246, 0.35); color: #93c5fd; }

/* Tables */
.table-wrap { width: 100%; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
th, td { text-align: left; padding: 11px 12px; border-bottom: 1px solid var(--border); }
th { font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.hierarchy-step { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 14px; margin-bottom: 12px; }

/* Mobile & Tablet Responsive Layout */
@media (max-width: 820px) {
  .app-shell { flex-direction: column; }
  .sidebar { width: 100%; border-right: none; border-bottom: 1px solid var(--border); padding: 14px 16px; }
  .brand { margin-bottom: 10px; }
  .nav-section { margin: 10px 0 6px; }
  .side-nav { flex-direction: row; flex-wrap: wrap; gap: 6px; }
  .side-nav a { width: auto; padding: 7px 11px; font-size: 13px; }
  .sidebar-footer { margin-top: 12px; padding-top: 10px; display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .topbar { padding: 14px 16px; flex-wrap: wrap; gap: 8px; }
  .content { padding: 16px; }
  .grid-2, .grid-3, .grid-4, .stats-grid { grid-template-columns: 1fr; gap: 14px; }
  .card { padding: 16px; }
  table { min-width: 520px; }
  .app-footer { padding: 12px 16px; flex-direction: column; gap: 4px; text-align: center; }
  .auth-card { margin: 12px; padding: 24px 18px; }
}
"""

app.jinja_env.globals["inline_css"] = APP_CSS

@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not token or not hmac.compare_digest(token, session.get("_csrf_token", "")):
            abort(403, description="Invalid or missing CSRF token.")

@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';"
    return response

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def b64(x): return base64.b64encode(x).decode("ascii")
def unb64(x): return base64.b64decode(x.encode("ascii"))

def derive_master(passphrase, salt):
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL,
      user_salt TEXT NOT NULL,
      user_nonce TEXT NOT NULL,
      wrapped_user_kek TEXT NOT NULL,
      admin_escrow_kek TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS key_store(
      id INTEGER PRIMARY KEY CHECK(id=1),
      salt TEXT NOT NULL,
      wrapped_kek TEXT NOT NULL,
      master_nonce TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS records(
      id INTEGER PRIMARY KEY,
      owner_id INTEGER NOT NULL,
      label TEXT NOT NULL,
      nonce TEXT NOT NULL,
      ciphertext TEXT NOT NULL,
      wrapped_dek TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY(owner_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS consents(
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL,
      purpose TEXT NOT NULL,
      granted INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit(
      id INTEGER PRIMARY KEY,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS breach_incidents(
      id INTEGER PRIMARY KEY,
      incident_type TEXT NOT NULL,
      description TEXT NOT NULL,
      detected_at TEXT NOT NULL,
      ndpc_deadline TEXT NOT NULL,
      resolved INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS benchmark_results(
      id INTEGER PRIMARY KEY,
      algorithm TEXT NOT NULL,
      runs INTEGER NOT NULL,
      payload_bytes INTEGER NOT NULL,
      avg_ms REAL NOT NULL,
      median_ms REAL NOT NULL,
      throughput_mbps REAL NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS prevent_audit_update
    BEFORE UPDATE ON audit
    BEGIN
        SELECT RAISE(ABORT, 'Security Violation: Audit logs are strictly append-only.');
    END;

    CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
    BEFORE DELETE ON audit
    BEGIN
        SELECT RAISE(ABORT, 'Security Violation: Audit logs cannot be deleted.');
    END;
    """)
    conn.commit()
    conn.close()

def audit(actor, action, detail):
    conn = db()
    clean_detail = detail[:300]
    timestamp = datetime.now(timezone.utc).isoformat()
    last_row = conn.execute("SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last_row["entry_hash"] if last_row else "0" * 64
    payload = f"{prev_hash}|{actor}|{action}|{clean_detail}|{timestamp}".encode("utf-8")
    entry_hash = hashlib.sha256(payload).hexdigest()
    conn.execute(
        "INSERT INTO audit(actor,action,detail,prev_hash,entry_hash,created_at) VALUES(?,?,?,?,?,?)",
        (actor, action, clean_detail, prev_hash, entry_hash, timestamp)
    )
    conn.commit()

def verify_audit_chain():
    rows = db().execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
    expected_prev = "0" * 64
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return False
        payload = f"{r['prev_hash']}|{r['actor']}|{r['action']}|{r['detail']}|{r['created_at']}".encode("utf-8")
        if hashlib.sha256(payload).hexdigest() != r["entry_hash"]:
            return False
        expected_prev = r["entry_hash"]
    return True

# --- GAID 2025 72-Hour Breach Notification Helper ---
def record_breach_incident(incident_type, description):
    now = datetime.now(timezone.utc)
    deadline = now + timedelta(hours=72)
    db().execute(
        "INSERT INTO breach_incidents(incident_type,description,detected_at,ndpc_deadline,resolved) VALUES(?,?,?,?,0)",
        (incident_type, description, now.isoformat(), deadline.isoformat())
    )
    db().commit()

@app.context_processor
def inject_gaid_breach_banner():
    if not session.get("user_id"):
        return dict(active_breach=None)
    incident = db().execute("SELECT * FROM breach_incidents WHERE resolved=0 ORDER BY id DESC LIMIT 1").fetchone()
    if not incident:
        return dict(active_breach=None)
    deadline_dt = datetime.fromisoformat(incident["ndpc_deadline"])
    remaining = deadline_dt - datetime.now(timezone.utc)
    hours_left = max(0, round(remaining.total_seconds() / 3600, 1))
    return dict(active_breach={
        "id": incident["id"],
        "type": incident["incident_type"],
        "description": incident["description"],
        "deadline": deadline_dt.strftime("%Y-%m-%d %H:%M UTC"),
        "hours_left": hours_left
    })

# --- Per-User & Admin Escrow Key Management ---
def generate_user_key_bundle(user_passphrase, admin_master_kek):
    user_salt = secrets.token_bytes(16)
    user_master = derive_master(user_passphrase, user_salt)
    user_kek = AESGCM.generate_key(bit_length=256)
    user_nonce = secrets.token_bytes(12)
    wrapped_user_kek = AESGCM(user_master).encrypt(user_nonce, user_kek, b"user-kek-v1")
    admin_escrow_kek = aes_key_wrap(admin_master_kek, user_kek)
    return b64(user_salt), b64(user_nonce), b64(wrapped_user_kek), b64(admin_escrow_kek)

def get_admin_kek(passphrase):
    row = db().execute("SELECT * FROM key_store WHERE id=1").fetchone()
    if not row:
        raise ValueError("Vault keys have not been initialised.")
    master = derive_master(passphrase, unb64(row["salt"]))
    try:
        return AESGCM(master).decrypt(
            unb64(row["master_nonce"]),
            unb64(row["wrapped_kek"]),
            b"vault-kek-v1"
        )
    except Exception:
        raise ValueError("Administrator vault passphrase is incorrect.")

def get_user_kek(user_id, passphrase):
    user = db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        raise ValueError("User not found.")
    user_master = derive_master(passphrase, unb64(user["user_salt"]))
    try:
        return AESGCM(user_master).decrypt(
            unb64(user["user_nonce"]),
            unb64(user["wrapped_user_kek"]),
            b"user-kek-v1"
        )
    except Exception:
        raise ValueError("Personal vault passphrase is incorrect.")

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if session.get("role") not in roles:
                audit(session.get("username", "unknown"), "ACCESS_DENIED", f"Blocked {request.path}")
                flash("You do not have permission to access that page.", "error")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)
        return wrapper
    return deco

@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"] > 0:
        flash("Initial setup has already been completed.", "info")
        return redirect(url_for("login"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        passphrase = request.form.get("passphrase", "")
        if len(username) < 3 or len(password) < 10 or len(passphrase) < 12:
            flash("Use a username (3+ characters), password (10+), and vault passphrase (12+).", "error")
        else:
            try:
                salt = secrets.token_bytes(16)
                master = derive_master(passphrase, salt)
                admin_kek = AESGCM.generate_key(bit_length=256)
                nonce = secrets.token_bytes(12)
                wrapped_kek = AESGCM(master).encrypt(nonce, admin_kek, b"vault-kek-v1")
                db().execute("INSERT INTO key_store(id,salt,wrapped_kek,master_nonce) VALUES(1,?,?,?)",
                             (b64(salt), b64(wrapped_kek), b64(nonce)))

                u_salt, u_nonce, u_wrapped, u_escrow = generate_user_key_bundle(passphrase, admin_kek)
                db().execute("""INSERT INTO users(username,password_hash,role,user_salt,user_nonce,wrapped_user_kek,admin_escrow_kek)
                             VALUES(?,?,?,?,?,?,?)""",
                             (username, generate_password_hash(password), "Security Administrator",
                              u_salt, u_nonce, u_wrapped, u_escrow))
                db().commit()
                audit(username, "INITIAL_SETUP", "Created Security Administrator and isolated key hierarchy")
                flash("Setup complete. Please sign in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                db().rollback()
                flash("That username is already in use.", "error")
    return render_template("setup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        lock_key = f"login:{request.remote_addr}:{username}"

        if is_locked_out(lock_key):
            flash("Too many failed attempts. Try again in 5 minutes.", "error")
            return render_template("login.html"), 429

        user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            clear_failures(lock_key)
            session.clear()
            session.update(user_id=user["id"], username=user["username"], role=user["role"])
            get_csrf_token()
            audit(username, "LOGIN", "Successful sign-in")
            return redirect(url_for("dashboard"))

        record_failure(lock_key)
        audit(username or "anonymous", "LOGIN_FAILED", f"Failed login attempt from {request.remote_addr}")
        flash("Incorrect username or password.", "error")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    audit(session["username"], "LOGOUT", "Signed out")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    counts = {
        "records": db().execute("SELECT COUNT(*) c FROM records").fetchone()["c"],
        "users": db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"],
        "consents": db().execute("SELECT COUNT(*) c FROM consents").fetchone()["c"],
        "events": db().execute("SELECT COUNT(*) c FROM audit").fetchone()["c"]
    }
    recent = db().execute("SELECT actor,action,created_at FROM audit ORDER BY id DESC LIMIT 6").fetchall()
    return render_template("dashboard.html", counts=counts, recent_events=recent)

@app.route("/records", methods=["GET", "POST"])
@login_required
def records():
    if request.method == "POST":
        if session["role"] not in ["Data Subject", "Authorised Staff", "Security Administrator"]:
            flash("Your role cannot create records.", "error")
            return redirect(url_for("records"))
        label = request.form.get("label", "").strip()
        payload = request.form.get("personal_data", "").strip()
        passphrase = request.form.get("vault_passphrase", "")
        if not label or not payload or not passphrase:
            flash("Complete all fields.", "error")
        else:
            try:
                user_kek = get_user_kek(session["user_id"], passphrase)
                dek = AESGCM.generate_key(bit_length=256)
                wrapped_dek = aes_key_wrap(user_kek, dek)
                nonce = secrets.token_bytes(12)
                ciphertext = AESGCM(dek).encrypt(nonce, payload.encode("utf-8"), b"record-v1")
                db().execute("""INSERT INTO records(owner_id,label,nonce,ciphertext,wrapped_dek,created_at)
                    VALUES(?,?,?,?,?,?)""",
                    (session["user_id"], label, b64(nonce), b64(ciphertext), b64(wrapped_dek),
                     datetime.now(timezone.utc).isoformat()))
                db().commit()
                audit(session["username"], "RECORD_ENCRYPTED", f"Encrypted record under isolated user KEK: {label}")
                flash("Record encrypted with your personal vault key and saved.", "success")
            except ValueError as e:
                db().rollback()
                flash(str(e), "error")
            except Exception:
                db().rollback()
                flash("Encryption failed due to an internal vault error.", "error")
        return redirect(url_for("records"))

    if session["role"] in ["Compliance Auditor", "Security Administrator", "Authorised Staff"]:
        rows = db().execute("SELECT id,owner_id,label,created_at FROM records ORDER BY id DESC").fetchall()
    else:
        rows = db().execute("SELECT id,owner_id,label,created_at FROM records WHERE owner_id=? ORDER BY id DESC",
                            (session["user_id"],)).fetchall()
    return render_template("records.html", records=rows)

@app.route("/records/<int:record_id>/view", methods=["POST"])
@login_required
def view_record(record_id):
    lock_key = f"decrypt:{session['user_id']}"
    if is_locked_out(lock_key):
        flash("Too many failed decryption attempts. Locked for 5 minutes.", "error")
        return redirect(url_for("records"))

    row = db().execute("SELECT * FROM records WHERE id=?", (record_id,)).fetchone()
    if not row:
        flash("Record not found.", "error")
        return redirect(url_for("records"))
    if session["role"] not in ["Security Administrator", "Authorised Staff"] and row["owner_id"] != session["user_id"]:
        audit(session["username"], "UNAUTHORIZED_VIEW", f"Attempted access to record ID {record_id}")
        flash("You cannot open this record.", "error")
        return redirect(url_for("records"))

    passphrase = request.form.get("vault_passphrase", "")
    try:
        if row["owner_id"] == session["user_id"]:
            kek = get_user_kek(session["user_id"], passphrase)
        else:
            admin_kek = get_admin_kek(passphrase)
            owner = db().execute("SELECT admin_escrow_kek FROM users WHERE id=?", (row["owner_id"],)).fetchone()
            kek = aes_key_unwrap(admin_kek, unb64(owner["admin_escrow_kek"]))

        dek = aes_key_unwrap(kek, unb64(row["wrapped_dek"]))
        plaintext = AESGCM(dek).decrypt(unb64(row["nonce"]), unb64(row["ciphertext"]), b"record-v1")
        clear_failures(lock_key)
        audit(session["username"], "RECORD_DECRYPTED", f"Viewed record ID {record_id}")
        return render_template("view_record.html", label=row["label"], plaintext=plaintext.decode("utf-8"))
    except Exception:
        record_failure(lock_key)
        audit(session["username"], "DECRYPT_FAILED", f"Failed decryption on record ID {record_id}")
        flash("Could not decrypt. Check your passphrase and record integrity.", "error")
        return redirect(url_for("records"))

# --- NDPA 2023 Right to Erasure: Cryptographic Erasure (Crypto-Shredding) ---
@app.route("/records/<int:record_id>/delete", methods=["POST"])
@login_required
def delete_record(record_id):
    row = db().execute("SELECT * FROM records WHERE id=?", (record_id,)).fetchone()
    if not row:
        flash("Record not found.", "error")
        return redirect(url_for("records"))
    if session["role"] != "Security Administrator" and row["owner_id"] != session["user_id"]:
        audit(session["username"], "UNAUTHORIZED_DELETE", f"Blocked deletion attempt on record ID {record_id}")
        flash("You do not have permission to erase this record.", "error")
        return redirect(url_for("records"))

    shredded_dek = b64(secrets.token_bytes(40))
    shredded_cipher = b64(secrets.token_bytes(64))
    db().execute("UPDATE records SET wrapped_dek=?, ciphertext=?, label='[CRYPTO-SHREDDED]' WHERE id=?",
                 (shredded_dek, shredded_cipher, record_id))
    db().commit()

    db().execute("DELETE FROM records WHERE id=?", (record_id,))
    db().commit()

    audit(session["username"], "CRYPTO_SHREDDED", f"NDPA Right to Erasure executed on record ID {record_id}")
    flash(f"Record #{record_id} permanently crypto-shredded under NDPA 2023 Right to Erasure.", "success")
    return redirect(url_for("records"))

@app.route("/users", methods=["GET", "POST"])
@login_required
@role_required("Security Administrator")
def users():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user_passphrase = request.form.get("user_passphrase", "")
        admin_passphrase = request.form.get("admin_passphrase", "")
        role = request.form.get("role", "")

        if role not in ROLES or len(username) < 3 or len(password) < 10 or len(user_passphrase) < 12:
            flash("Provide username (3+), login password (10+), and personal vault passphrase (12+).", "error")
        else:
            try:
                admin_kek = get_admin_kek(admin_passphrase)
                u_salt, u_nonce, u_wrapped, u_escrow = generate_user_key_bundle(user_passphrase, admin_kek)
                db().execute("""INSERT INTO users(username,password_hash,role,user_salt,user_nonce,wrapped_user_kek,admin_escrow_kek)
                             VALUES(?,?,?,?,?,?,?)""",
                             (username, generate_password_hash(password), role,
                              u_salt, u_nonce, u_wrapped, u_escrow))
                db().commit()
                audit(session["username"], "USER_CREATED", f"Created {role} account with isolated KEK: {username}")
                flash("User account and isolated key bundle created.", "success")
            except ValueError as e:
                db().rollback()
                flash(str(e), "error")
            except sqlite3.IntegrityError:
                db().rollback()
                flash("Username already exists.", "error")
    rows = db().execute("SELECT id,username,role FROM users ORDER BY id").fetchall()
    return render_template("users.html", users=rows, roles=ROLES)

@app.route("/consent", methods=["GET", "POST"])
@login_required
def consent():
    if request.method == "POST":
        purpose = request.form.get("purpose", "").strip()
        granted = 1 if request.form.get("granted") == "yes" else 0
        if purpose:
            db().execute("INSERT INTO consents(user_id,purpose,granted,created_at) VALUES(?,?,?,?)",
                         (session["user_id"], purpose, granted, datetime.now(timezone.utc).isoformat()))
            db().commit()
            audit(session["username"], "CONSENT_RECORDED", f"Consent {'granted' if granted else 'withdrawn'}: {purpose}")
            flash("Consent choice recorded.", "success")
        return redirect(url_for("consent"))

    if session["role"] in ["Security Administrator", "Compliance Auditor"]:
        rows = db().execute("""SELECT c.*,u.username FROM consents c JOIN users u ON u.id=c.user_id
                             ORDER BY c.id DESC""").fetchall()
    else:
        rows = db().execute("""SELECT c.*,u.username FROM consents c JOIN users u ON u.id=c.user_id
                             WHERE c.user_id=? ORDER BY c.id DESC""", (session["user_id"],)).fetchall()
    return render_template("consent.html", consents=rows)

@app.route("/audit")
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def audit_page():
    rows = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    chain_valid = verify_audit_chain()
    if not chain_valid:
        record_breach_incident("AUDIT_CHAIN_TAMPERED", "SHA-256 hash chain broken in audit table.")
        flash("CRITICAL: Audit log hash-chain verification failed! GAID 2025 72-hour breach timer started.", "error")
    return render_template("audit.html", events=rows, chain_valid=chain_valid)

# --- GAID 2025 Breach & Tamper Simulation + Resolution ---
@app.route("/simulate-breach", methods=["POST"])
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def simulate_breach():
    trigger_blocked = False
    try:
        db().execute("UPDATE audit SET detail='TAMPERED_BY_ATTACKER' WHERE id=(SELECT MAX(id) FROM audit)")
        db().commit()
    except sqlite3.IntegrityError:
        db().rollback()
        trigger_blocked = True

    record_breach_incident(
        "SIMULATED_INTEGRITY_ALERT",
        "Simulated unauthorized database tampering detected; NDPC notification required within 72 hours (GAID 2025)."
    )
    audit(session["username"], "BREACH_SIMULATION",
          f"Triggered GAID 2025 72h SLA alert. DB append-only trigger active: {trigger_blocked}")
    flash("GAID 2025 Breach Alert triggered! 72-hour NDPC reporting countdown is now active.", "error")
    return redirect(url_for("audit_page"))

@app.route("/resolve-breach/<int:incident_id>", methods=["POST"])
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def resolve_breach(incident_id):
    db().execute("UPDATE breach_incidents SET resolved=1 WHERE id=?", (incident_id,))
    db().commit()
    audit(session["username"], "BREACH_REPORTED", f"Incident #{incident_id} logged as reported to NDPC within 72h SLA.")
    flash("Breach incident marked as reported to NDPC and closed.", "success")
    return redirect(url_for("audit_page"))

@app.route("/key-rotation", methods=["GET", "POST"])
@login_required
@role_required("Security Administrator")
def key_rotation():
    if request.method == "POST":
        old_pass = request.form.get("old_passphrase", "")
        new_pass = request.form.get("new_passphrase", "")
        if len(new_pass) < 12:
            flash("The new vault passphrase must be at least 12 characters.", "error")
            return redirect(url_for("key_rotation"))
        try:
            old_admin_kek = get_admin_kek(old_pass)
            new_admin_kek = AESGCM.generate_key(bit_length=256)

            users_rows = db().execute("SELECT id, admin_escrow_kek FROM users").fetchall()
            escrow_updates = []
            for u in users_rows:
                raw_user_kek = aes_key_unwrap(old_admin_kek, unb64(u["admin_escrow_kek"]))
                escrow_updates.append((b64(aes_key_wrap(new_admin_kek, raw_user_kek)), u["id"]))

            salt = secrets.token_bytes(16)
            master = derive_master(new_pass, salt)
            nonce = secrets.token_bytes(12)
            wrapped_kek = AESGCM(master).encrypt(nonce, new_admin_kek, b"vault-kek-v1")

            for new_escrow, uid in escrow_updates:
                db().execute("UPDATE users SET admin_escrow_kek=? WHERE id=?", (new_escrow, uid))
            db().execute("UPDATE key_store SET salt=?, wrapped_kek=?, master_nonce=? WHERE id=1",
                         (b64(salt), b64(wrapped_kek), b64(nonce)))
            db().commit()
            audit(session["username"], "KEY_ROTATION", f"Rotated Admin Master KEK and re-wrapped {len(escrow_updates)} user escrow keys")
            flash(f"Key rotation completed. {len(escrow_updates)} user escrow key(s) re-wrapped.", "success")
        except ValueError:
            db().rollback()
            flash("Key rotation failed: Current administrator passphrase is incorrect.", "error")
        except Exception:
            db().rollback()
            flash("Key rotation failed due to an unexpected error.", "error")
        return redirect(url_for("key_rotation"))
    count = db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    return render_template("key_rotation.html", record_count=count)

@app.route("/evaluation", methods=["GET", "POST"])
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def evaluation():
    if request.method == "POST":
        try:
            runs = max(5, min(int(request.form.get("runs", "30")), 100))
        except ValueError:
            runs = 30
        payload = (b"SYNTHETIC-RESEARCH-DATA-" * 512)
        algorithms = [
            ("AES-256-GCM", lambda: AESGCM.generate_key(bit_length=256), AESGCM),
            ("AES-128-GCM", lambda: AESGCM.generate_key(bit_length=128), AESGCM),
            ("ChaCha20-Poly1305", lambda: ChaCha20Poly1305.generate_key(), ChaCha20Poly1305),
        ]
        created = []
        for label, key_factory, cipher_class in algorithms:
            key = key_factory()
            cipher = cipher_class(key)
            timings = []
            for _ in range(runs):
                nonce = secrets.token_bytes(12)
                start = time.perf_counter()
                encrypted = cipher.encrypt(nonce, payload, b"vault-benchmark-v1")
                cipher.decrypt(nonce, encrypted, b"vault-benchmark-v1")
                timings.append((time.perf_counter() - start) * 1000)
            ordered = sorted(timings)
            avg_ms = sum(timings) / len(timings)
            median_ms = ordered[len(ordered) // 2]
            elapsed_seconds = sum(timings) / 1000
            throughput = ((len(payload) * runs * 2) / (1024 * 1024)) / elapsed_seconds if elapsed_seconds else 0
            db().execute("""INSERT INTO benchmark_results(algorithm,runs,payload_bytes,avg_ms,median_ms,throughput_mbps,created_at)
                VALUES(?,?,?,?,?,?,?)""", (label, runs, len(payload), avg_ms, median_ms, throughput,
                datetime.now(timezone.utc).isoformat()))
            created.append(label)
        db().commit()
        audit(session["username"], "BENCHMARK_RUN", f"Ran {runs} synthetic encrypt/decrypt cycles for {', '.join(created)}")
        flash("Benchmark completed. These are measurements from this computer, not universal performance claims.", "success")
        return redirect(url_for("evaluation"))
    results = db().execute("SELECT * FROM benchmark_results ORDER BY id DESC LIMIT 9").fetchall()
    return render_template("evaluation.html", results=results)

# --- CSV Export Routes with Formula-Injection Neutralization ---
def sanitize_csv_cell(value):
    text = str(value) if value is not None else ""
    if text.lstrip("\t\r ").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text

@app.route("/export/benchmarks")
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def export_benchmarks():
    rows = db().execute("SELECT * FROM benchmark_results ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Algorithm", "Runs", "Payload_Bytes", "Avg_Latency_ms", "Median_Latency_ms", "Throughput_MBps", "Timestamp_UTC"])
    for r in rows:
        writer.writerow([r["id"], sanitize_csv_cell(r["algorithm"]), r["runs"], r["payload_bytes"],
                         round(r["avg_ms"], 4), round(r["median_ms"], 4), round(r["throughput_mbps"], 2), r["created_at"]])
    audit(session["username"], "EXPORT_BENCHMARKS", "Downloaded empirical benchmark CSV report")
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=nsuk_vault_benchmarks.csv"})

@app.route("/export/audit")
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def export_audit():
    rows = db().execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Actor", "Action", "Detail", "Previous_SHA256", "Entry_SHA256", "Timestamp_UTC"])
    for r in rows:
        writer.writerow([
            r["id"],
            sanitize_csv_cell(r["actor"]),
            sanitize_csv_cell(r["action"]),
            sanitize_csv_cell(r["detail"]),
            r["prev_hash"],
            r["entry_hash"],
            r["created_at"]
        ])
    audit(session["username"], "EXPORT_AUDIT", "Downloaded hash-chained NDPA/GAID audit report")
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=nsuk_vault_audit_chain.csv"})

@app.route("/security-checks", methods=["POST"])
@login_required
@role_required("Security Administrator", "Compliance Auditor")
def security_checks():
    checks = []
    key = AESGCM.generate_key(bit_length=256)
    cipher = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ciphertext = cipher.encrypt(nonce, b"synthetic test record", b"security-check")

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1
    try:
        cipher.decrypt(nonce, bytes(tampered), b"security-check")
        checks.append(("Ciphertext tampering detection", False))
    except Exception:
        checks.append(("Ciphertext tampering detection", True))

    wrong_key = AESGCM.generate_key(bit_length=256)
    try:
        AESGCM(wrong_key).decrypt(nonce, ciphertext, b"security-check")
        checks.append(("Wrong-key rejection", False))
    except Exception:
        checks.append(("Wrong-key rejection", True))

    try:
        cipher.decrypt(nonce, ciphertext, b"tampered-context-aad")
        checks.append(("Context/AAD binding verification", False))
    except Exception:
        checks.append(("Context/AAD binding verification", True))

    checks.append(("Audit log hash-chain integrity", verify_audit_chain()))

    passed = sum(1 for _, ok in checks if ok)
    audit(session["username"], "SECURITY_CHECKS", f"Synthetic security checks: {passed}/{len(checks)} passed")
    return render_template("security_results.html", checks=checks, passed=passed)

@app.route("/health")
def health():
    return {"status": "ok", "application": "Encrypted Personal Data Vault", "mode": "research prototype"}

@app.route("/static/<path:filename>")
def custom_static(filename):
    return send_from_directory(os.path.join(APP_DIR, "static"), filename)

# Ensure database tables and triggers exist regardless of how the server is launched
init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
