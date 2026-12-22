import streamlit as st
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
import sqlite3
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

# EDUCATIONAL DEMO ONLY. Use synthetic/de-identified data.
# Not suitable for real hospital deployment without a security review.

st.set_page_config(page_title="HealthGuard IDS", page_icon="🛡️", layout="wide")

DB_PATH = "healthcare_security_demo.db"
DATA_PATH = "healthcare_records_1000_synthetic.csv"
AUDIT_KEY_PATH = "audit_hmac.key"

PBKDF2_ITERATIONS = 200_000      # per-user salted PBKDF2-HMAC-SHA256
MAX_FAILED_LOGINS = 5            # lock a username after this many failures ...
LOCKOUT_MINUTES = 15             # ... inside this window (reset by a successful sign-in)
SESSION_IDLE_MINUTES = 30        # automatic sign-out after inactivity
PAGE_SIZE = 10                   # patient rows shown (and logged) per view
SHOW_DEMO_CREDENTIALS = os.environ.get("HEALTHGUARD_SHOW_DEMO", "1") == "1"

DEMO_USERS = {
    "doctor1": {"password": "Doctor@123", "role": "Doctor"},
    "nurse1": {"password": "Nurse@123", "role": "Nurse"},
    "admin1": {"password": "Admin@123", "role": "Admin"},
}

FEATURES = [
    "Failed_Logins", "Access_Hour", "Records_Accessed",
    "Unusual_Device", "Off_Hours"
]

# Synthetic classroom examples only. Label: 0 = ordinary, 1 = suspicious.
TRAINING_ROWS = [
    (0, 10, 3, 0, 0, 0), (0, 14, 5, 0, 0, 0),
    (1, 9, 4, 0, 0, 0), (0, 11, 2, 0, 0, 0),
    (1, 15, 8, 0, 0, 0), (0, 13, 6, 0, 0, 0),
    (2, 8, 10, 0, 0, 0), (0, 16, 7, 0, 0, 0),
    (1, 12, 3, 0, 0, 0), (0, 10, 1, 0, 0, 0),
    (5, 2, 2, 1, 1, 1), (8, 1, 1, 1, 1, 1),
    (6, 23, 40, 1, 1, 1), (7, 3, 35, 1, 1, 1),
    (4, 0, 25, 1, 1, 1), (9, 22, 50, 1, 1, 1),
    (5, 4, 20, 0, 1, 1), (6, 1, 30, 1, 1, 1),
    (3, 2, 2, 1, 1, 1), (8, 23, 45, 1, 1, 1),
    (0, 3, 2, 0, 1, 0), (1, 22, 4, 0, 1, 0),
    (2, 1, 5, 0, 1, 0), (0, 8, 60, 0, 0, 1),
    (1, 14, 55, 0, 0, 1), (0, 11, 45, 0, 0, 1),
]

def now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

def pw_hash(password, salt=None, iterations=PBKDF2_ITERATIONS):
    """Salted, iterated hash. Format: pbkdf2_sha256$iterations$salt_hex$hash_hex."""
    salt = salt if salt is not None else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"

def legacy_pw_hash(password):
    """Unsalted SHA-256 used by the first prototype; kept only to migrate old accounts."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def verify_password(password, stored):
    """Return (is_valid, needs_upgrade). Old unsalted hashes are accepted once, then upgraded."""
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, iterations, salt_hex, dk_hex = stored.split("$")
            calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                       bytes.fromhex(salt_hex), int(iterations)).hex()
        except ValueError:
            return False, False
        return hmac.compare_digest(calc, dk_hex), False
    ok = hmac.compare_digest(stored, legacy_pw_hash(password))
    return ok, ok

def db():
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con

def audit_key():
    """Secret for the keyed audit chain: env var, else a key file created on first run."""
    env = os.environ.get("HEALTHGUARD_AUDIT_KEY")
    if env:
        return env.encode("utf-8")
    path = Path(AUDIT_KEY_PATH)
    if not path.exists():
        path.write_bytes(secrets.token_bytes(32))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path.read_bytes()

def chain_digest(canonical, alg):
    data = canonical.encode("utf-8")
    if alg == "hmac":
        return hmac.new(audit_key(), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()      # legacy unkeyed rows only

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, event_time TEXT NOT NULL,
            username TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL,
            record_id TEXT, field_name TEXT, old_value TEXT, new_value TEXT,
            status TEXT NOT NULL, details TEXT, previous_hash TEXT, event_hash TEXT,
            hash_alg TEXT
        )""")
        # Upgrade a database created by the earlier prototype.
        cols = {r["name"] for r in con.execute("PRAGMA table_info(audit_log)").fetchall()}
        for name in ("previous_hash", "event_hash", "hash_alg"):
            if name not in cols:
                con.execute(f"ALTER TABLE audit_log ADD COLUMN {name} TEXT")
        con.execute("""CREATE TABLE IF NOT EXISTS change_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            requested_by TEXT NOT NULL, requester_role TEXT NOT NULL,
            record_id TEXT NOT NULL, field_name TEXT NOT NULL, old_value TEXT,
            new_value TEXT, action TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending',
            reviewed_by TEXT, reviewed_at TEXT, review_note TEXT
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            username TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
            message TEXT NOT NULL, event_key TEXT UNIQUE, acknowledged INTEGER NOT NULL DEFAULT 0
        )""")
        count = con.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        if count == 0:
            for uname, info in DEMO_USERS.items():
                con.execute(
                    "INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                    (uname, pw_hash(info["password"]), info["role"])
                )
        con.commit()

def audit(username, role, action, record_id="", field_name="", old_value="",
          new_value="", status="Logged", details=""):
    """Append an HMAC-linked audit event (keyed chain) for tamper-evidence."""
    with db() as con:
        previous = con.execute(
            "SELECT event_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous and previous["event_hash"] else "GENESIS"
        values = {
            "event_time": now(), "username": str(username), "role": str(role),
            "action": str(action), "record_id": str(record_id),
            "field_name": str(field_name), "old_value": str(old_value),
            "new_value": str(new_value), "status": str(status), "details": str(details),
            "previous_hash": previous_hash,
        }
        canonical = json.dumps(values, sort_keys=True, ensure_ascii=False)
        event_hash = chain_digest(canonical, "hmac")
        con.execute("""INSERT INTO audit_log
            (event_time,username,role,action,record_id,field_name,old_value,new_value,
             status,details,previous_hash,event_hash,hash_alg)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (values["event_time"], values["username"], values["role"], values["action"],
             values["record_id"], values["field_name"], values["old_value"],
             values["new_value"], values["status"], values["details"],
             values["previous_hash"], event_hash, "hmac"))
        con.commit()

def notify(username, severity, title, message, event_key):
    """Store each notification once using a unique event key."""
    with db() as con:
        con.execute("""INSERT OR IGNORE INTO notifications
            (created_at,username,severity,title,message,event_key)
            VALUES(?,?,?,?,?,?)""",
            (now(), str(username), severity, title, message, event_key))
        con.commit()

def load_records():
    if Path(DATA_PATH).exists():
        return pd.read_csv(DATA_PATH, dtype=str).fillna("")
    df = pd.DataFrame([
        {"Patient_ID": "P001", "Doctor_ID": "D101", "Diagnosis": "Diabetes",
         "Medication": "Metformin", "Department": "General Medicine"},
        {"Patient_ID": "P002", "Doctor_ID": "D102", "Diagnosis": "Hypertension",
         "Medication": "Amlodipine", "Department": "Cardiology"},
        {"Patient_ID": "P003", "Doctor_ID": "D103", "Diagnosis": "Asthma",
         "Medication": "Salbutamol", "Department": "Pulmonology"},
    ])
    df.to_csv(DATA_PATH, index=False)
    return df

def save_records(df):
    df.to_csv(DATA_PATH, index=False)

def safe_text(value):
    return "" if pd.isna(value) else str(value)

def train_demo_intrusion_model():
    training = pd.DataFrame(TRAINING_ROWS, columns=FEATURES + ["Label"])
    model = RandomForestClassifier(
        n_estimators=120, random_state=42, class_weight="balanced"
    )
    model.fit(training[FEATURES], training["Label"])
    return model, training

def verify_audit_chain():
    """
    Verify hash-linked events while explicitly treating rows from the older
    database schema/version as legacy and unverifiable. Legacy rows are NOT
    silently rehashed, because that would falsely imply their old integrity
    had been proven. The verified chain begins at the first row that has a
    stored event_hash; newly appended events after migration can be checked.
    """
    with db() as con:
        rows = con.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    previous = "GENESIS"
    legacy_count = 0
    verified_count = 0
    started_chain = False
    seen_keyed = False
    for row in rows:
        event_hash = row["event_hash"] if "event_hash" in row.keys() else None
        previous_hash = row["previous_hash"] if "previous_hash" in row.keys() else None

        # Rows created by the pre-hash-chain version have no stored hash.
        if not event_hash:
            legacy_count += 1
            # Do not claim old records were verified; a new chain starts when
            # a row with a stored hash is encountered.
            if not started_chain:
                previous = "GENESIS"
            continue

        started_chain = True
        alg = (row["hash_alg"] if "hash_alg" in row.keys() else None) or "sha256"
        # Once keyed events exist, an unkeyed one can only be a downgrade attack.
        if seen_keyed and alg != "hmac":
            return False, int(row["id"]), legacy_count, verified_count
        seen_keyed = seen_keyed or alg == "hmac"
        stored_previous = previous_hash or "GENESIS"
        values = {
            "event_time": row["event_time"], "username": row["username"],
            "role": row["role"], "action": row["action"],
            "record_id": row["record_id"] or "", "field_name": row["field_name"] or "",
            "old_value": row["old_value"] or "", "new_value": row["new_value"] or "",
            "status": row["status"], "details": row["details"] or "",
            "previous_hash": stored_previous,
        }
        calculated = chain_digest(
            json.dumps(values, sort_keys=True, ensure_ascii=False), alg)
        if stored_previous != previous or not hmac.compare_digest(calculated, event_hash):
            return False, int(row["id"]), legacy_count, verified_count
        previous = event_hash
        verified_count += 1
    return True, None, legacy_count, verified_count

def recent_failed_logins(uname):
    """Failed sign-ins for a username inside the lockout window and after its last success."""
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=LOCKOUT_MINUTES)
    with db() as con:
        last_ok = con.execute(
            "SELECT MAX(id) m FROM audit_log WHERE action='LOGIN' AND status='Success' AND username=?",
            (uname,)).fetchone()["m"] or 0
        rows = con.execute(
            "SELECT event_time FROM audit_log WHERE action='LOGIN' AND status='Failed' "
            "AND username=? AND id>?", (uname, last_ok)).fetchall()
    count = 0
    for r in rows:
        try:
            if datetime.fromisoformat(r["event_time"]) >= cutoff:
                count += 1
        except ValueError:
            continue
    return count

init_db()
if "user" not in st.session_state:
    st.session_state.user = None

# Idle-session expiry.
if st.session_state.user is not None:
    _last = st.session_state.get("last_active")
    if _last is not None and time.time() - _last > SESSION_IDLE_MINUTES * 60:
        audit(st.session_state.user["username"], st.session_state.user["role"],
              "SESSION_TIMEOUT", status="Success", details=f"Idle > {SESSION_IDLE_MINUTES} min")
        st.session_state.user = None
        st.session_state.pop("privacy_revealed", None)
        st.session_state["timed_out"] = True
        st.rerun()
    st.session_state["last_active"] = time.time()

st.markdown("""
<style>
.block-container {padding-top: 1.5rem; padding-bottom: 2rem;}
[data-testid="stSidebar"] {background: linear-gradient(180deg,#17243b 0%,#243b55 100%);}
[data-testid="stSidebar"] * {color:#f4f7fb !important;}
[data-testid="stSidebar"] [data-testid="stRadio"] label {
 background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.1);
 border-radius:10px;padding:.45rem .65rem;margin:.18rem 0;}
div.stButton>button,div.stFormSubmitButton>button,div.stDownloadButton>button {
 border-radius:10px;font-weight:600;}
[data-testid="stMetric"] {background:rgba(100,160,200,.10);padding:.7rem;border-radius:12px;}
.app-subtitle {color:#9fb3c8;font-size:.95rem;margin-top:-.5rem;}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ HealthGuard ")
st.markdown('<div class="app-subtitle">Zero-trust demo • AI intrusion detection • Notifications • Approval workflow • Privacy protection</div>', unsafe_allow_html=True)

if st.session_state.user is None:
    st.subheader("Secure sign in")
    if st.session_state.pop("timed_out", False):
        st.warning("You were signed out after a period of inactivity.")
    if SHOW_DEMO_CREDENTIALS:
        st.caption("Demo accounts: doctor1 / Doctor@123, nurse1 / Nurse@123, admin1 / Admin@123")
    with st.form("login_form"):
        username_in = st.text_input("Username")
        password_in = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in")
    if submitted:
        uname = username_in.strip()
        locked = bool(uname) and recent_failed_logins(uname) >= MAX_FAILED_LOGINS
        with db() as con:
            found = con.execute(
                "SELECT * FROM users WHERE username=? AND active=1", (uname,)
            ).fetchone()
        # Always do one hash computation so unknown users cost the same as known ones.
        stored = found["password_hash"] if found else pw_hash("dummy-password")
        valid, needs_upgrade = verify_password(password_in, stored)
        if locked:
            audit(uname, "Unknown", "LOGIN", status="Locked",
                  details=f"Account locked after {MAX_FAILED_LOGINS} failures in {LOCKOUT_MINUTES} min")
            st.error(f"Too many failed attempts. Try again in {LOCKOUT_MINUTES} minutes.")
        elif found and valid:
            if needs_upgrade:
                with db() as con:
                    con.execute("UPDATE users SET password_hash=? WHERE username=?",
                                (pw_hash(password_in), found["username"]))
                    con.commit()
            st.session_state.user = {"username": found["username"], "role": found["role"]}
            st.session_state["last_active"] = time.time()
            audit(found["username"], found["role"], "LOGIN", status="Success")
            st.rerun()
        else:
            audit(uname or "unknown", "Unknown", "LOGIN", status="Failed",
                  details="Invalid credentials")
            # Notification is generated automatically for a failed login.
            notify(uname or "unknown", "High", "Failed sign-in attempt",
                   f"An unsuccessful sign-in was recorded for username '{uname or 'unknown'}'.",
                   f"failed-login-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S%f')}-{uname or 'unknown'}")
            st.error("Invalid username or password.")
    st.stop()

user = st.session_state.user
username, role = user["username"], user["role"]

with st.sidebar:
    st.markdown("## 🏥 HealthGuard IDS")
    st.caption("SECURE WORKSPACE")
    st.success(f"Signed in: {username}")
    st.markdown(f"**Role:** {role}")
    st.markdown("---")
    pages = [
        "Dashboard", "Patient Records", "Request a Change", "Review Requests",
        "Audit Log", "Notifications", "Upload Dataset", "AI Intrusion Detection",
        "Privacy Protection"
    ]
    icons = {
        "Dashboard":"📊","Patient Records":"🗂️","Request a Change":"✍️",
        "Review Requests":"✅","Audit Log":"📋","Notifications":"🔔",
        "Upload Dataset":"📤","AI Intrusion Detection":"🚨",
        "Privacy Protection":"🔐"
    }
    page = st.radio("NAVIGATION", pages, format_func=lambda x: f"{icons[x]}  {x}")
    st.markdown("---")
    if st.button("🚪 Log out", use_container_width=True):
        audit(username, role, "LOGOUT", status="Success")
        st.session_state.user = None
        st.rerun()

records = load_records()
if "Patient_ID" not in records.columns:
    st.error("Dataset must contain a unique Patient_ID column.")
    st.stop()
if records["Patient_ID"].duplicated().any():
    st.error("Patient_ID values must be unique. Fix duplicates before editing.")
    st.stop()

if page != "Patient Records":
    st.session_state["_last_records_view"] = None

# Dashboard
if page == "Dashboard":
    st.subheader("Security Dashboard")
    with db() as con:
        pending = con.execute("SELECT COUNT(*) n FROM change_requests WHERE status='Pending'").fetchone()["n"]
        events = con.execute("SELECT COUNT(*) n FROM audit_log").fetchone()["n"]
        failed = con.execute("SELECT COUNT(*) n FROM audit_log WHERE action='LOGIN' AND status='Failed'").fetchone()["n"]
        unread = con.execute("SELECT COUNT(*) n FROM notifications WHERE acknowledged=0").fetchone()["n"]
        high_alerts = con.execute("SELECT COUNT(*) n FROM notifications WHERE acknowledged=0 AND severity='High'").fetchone()["n"]
    c1,c2,c3,c4 = st.columns(4)
    c1.metric("Patient records", len(records))
    c2.metric("Pending requests", pending)
    c3.metric("Audit events", events)
    c4.metric("Unread alerts", unread)
    st.info("Nurse edits/deletions are requests, not immediate changes. Doctor/Admin can review them.")
    if high_alerts:
        st.error(f"🚨 {high_alerts} unacknowledged high-severity security alert(s). Open Notifications.")

elif page == "Patient Records":
    st.subheader("Patient Records")
    total_pages = max(1, -(-len(records) // PAGE_SIZE))
    page_no = int(st.number_input("Page", min_value=1, max_value=total_pages, value=1, step=1))
    first = (page_no - 1) * PAGE_SIZE
    view = records.iloc[first:first + PAGE_SIZE]
    st.dataframe(view, use_container_width=True, hide_index=True)
    st.caption(f"Rows {first + 1}-{first + len(view)} of {len(records)}. "
               "Each page view is logged with the number of rows shown.")
    if st.session_state.get("_last_records_view") != (username, page_no):
        audit(username, role, "PATIENT_RECORD_ACCESS", status="Success",
              details=f"Records_Accessed={len(view)}; page={page_no}")
        st.session_state["_last_records_view"] = (username, page_no)
    st.caption("Synthetic demo data only. A real deployment must enforce patient/department-level access.")

elif page == "Request a Change":
    st.subheader("Request a record change")
    st.write("Every request is logged. A Doctor/Admin must approve it before data changes.")
    ids = records["Patient_ID"].astype(str).tolist()
    selected_id = st.selectbox("Patient record ID", ids)
    row = records.loc[records["Patient_ID"].astype(str) == selected_id].iloc[0]
    editable_cols = [c for c in records.columns if c != "Patient_ID"]
    field = st.selectbox("Field to change", editable_cols)
    old_value = safe_text(row[field])
    st.write(f"Current value: **{old_value or '(blank)'}**")
    action = st.radio("Action", ["Modify value", "Clear value", "Request row deletion"], horizontal=True)
    new_value = ""
    if action == "Modify value":
        new_value = st.text_input("New value", value=old_value)
    elif action == "Clear value":
        st.warning("This requests clearing the field; it will not happen until approved.")
    else:
        field = "*ROW*"
        old_value = json.dumps(row.to_dict(), ensure_ascii=False)
        st.warning("Deleting a record requires approval.")
    reason = st.text_area("Reason for this change (required)")
    if st.button("Submit change request", type="primary"):
        if not reason.strip():
            st.error("Please enter a reason.")
        elif action == "Modify value" and new_value == old_value:
            st.info("The value has not changed; no request was submitted.")
        else:
            with db() as con:
                con.execute("""INSERT INTO change_requests
                    (created_at,requested_by,requester_role,record_id,field_name,old_value,
                     new_value,action,status,review_note)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""",
                    (now(),username,role,selected_id,field,old_value,new_value,
                     action,"Pending",reason.strip()))
                con.commit()
            audit(username,role,"CHANGE_REQUEST",selected_id,field,old_value,new_value,
                  "Pending approval",reason.strip())
            notify("doctor1", "Medium", "Change request awaiting review",
                   f"{username} submitted a change request for {selected_id}.",
                   f"change-request-{int(datetime.now(timezone.utc).timestamp())}")
            notify("admin1", "Medium", "Change request awaiting review",
                   f"{username} submitted a change request for {selected_id}.",
                   f"change-request-admin-{int(datetime.now(timezone.utc).timestamp())}")
            st.success("Request submitted and logged. Doctor/Admin can review it.")

elif page == "Review Requests":
    st.subheader("Review change requests")
    if role not in ("Doctor", "Admin"):
        st.error("Only Doctor/Admin accounts can approve or reject requests in this demo.")
    else:
        with db() as con:
            requests_df = pd.read_sql_query("SELECT * FROM change_requests ORDER BY id DESC", con)
        if requests_df.empty:
            st.info("No requests yet.")
        else:
            st.dataframe(requests_df, use_container_width=True, hide_index=True)
            pending_df = requests_df[requests_df["status"] == "Pending"]
            if not pending_df.empty:
                req_id = st.selectbox("Select pending request ID", pending_df["id"].tolist())
                req = pending_df[pending_df["id"] == req_id].iloc[0]
                st.write(f"**Requested by:** {req['requested_by']} ({req['requester_role']})")
                st.write(f"**Record:** {req['record_id']} | **Action:** {req['action']} | **Field:** {req['field_name']}")
                st.write(f"**Old value:** {req['old_value']}")
                st.write(f"**Requested value:** {req['new_value']}")
                note = st.text_input("Review note")
                a,b = st.columns(2)
                approve = a.button("✅ Approve", type="primary")
                reject = b.button("❌ Reject")
                if approve or reject:
                    decision = "Approved" if approve else "Rejected"
                    if approve:
                        df = load_records()
                        match = df.index[df["Patient_ID"].astype(str) == str(req["record_id"])].tolist()
                        if req["action"] == "Request row deletion":
                            if match:
                                df = df.drop(index=match[0]).reset_index(drop=True)
                                save_records(df)
                            else:
                                st.error("Record no longer exists.")
                                st.stop()
                        elif match and req["field_name"] in df.columns:
                            df.loc[match[0], req["field_name"]] = req["new_value"]
                            save_records(df)
                        else:
                            st.error("Record or field no longer exists. Request not applied.")
                            st.stop()
                    with db() as con:
                        con.execute("""UPDATE change_requests
                            SET status=?,reviewed_by=?,reviewed_at=?,review_note=?
                            WHERE id=? AND status='Pending'""",
                            (decision,username,now(),note,int(req_id)))
                        con.commit()
                    audit(username,role,"REVIEW_CHANGE_REQUEST",req["record_id"],
                          req["field_name"],req["old_value"],req["new_value"],decision,
                          f"Request ID {req_id}. {note}")
                    notify(str(req["requested_by"]), "Medium", f"Change request {decision.lower()}",
                           f"Your request #{req_id} was {decision.lower()} by {username}.",
                           f"review-result-{req_id}")
                    st.success(f"Request {decision.lower()}. The action has been recorded.")
                    st.rerun()

elif page == "Audit Log":
    st.subheader("Audit Log")
    with db() as con:
        logs = pd.read_sql_query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1000", con)
    if role == "Admin":
        st.dataframe(logs, use_container_width=True, hide_index=True)
        st.download_button("Download audit log CSV", logs.to_csv(index=False).encode("utf-8-sig"),
                           "healthcare_audit_log.csv", "text/csv")
        if st.button("🔍 Verify audit chain"):
            ok, bad_id, legacy_n, verified_n = verify_audit_chain()
            if ok:
                st.success(f"Chain intact: {verified_n} event(s) verified; "
                           f"{legacy_n} legacy event(s) without hashes cannot be verified.")
            else:
                st.error(f"Tampering detected: chain breaks at event ID {bad_id}.")
                notify("admin1", "High", "Audit chain broken",
                       f"Audit log verification failed at event ID {bad_id}.",
                       f"audit-chain-{bad_id}-{int(time.time())}")
            audit(username, role, "AUDIT_CHAIN_VERIFY", status="Success" if ok else "Failed",
                  details=f"verified={verified_n}; legacy={legacy_n}; first_bad_id={bad_id}")
    else:
        st.info("Only Admin can view the complete audit log. Your own events are shown below.")
        st.dataframe(logs[logs["username"] == username], use_container_width=True, hide_index=True)

elif page == "Notifications":
    st.subheader("🔔 Security Notifications")
    st.write("Alerts are created automatically for failed sign-ins, suspicious AI detections, and change-request updates.")
    with db() as con:
        if role == "Admin":
            alerts = pd.read_sql_query("SELECT * FROM notifications ORDER BY id DESC LIMIT 500", con)
        else:
            alerts = pd.read_sql_query(
                "SELECT * FROM notifications WHERE username = ? ORDER BY id DESC LIMIT 500",
                con, params=(username,))
    if alerts.empty:
        st.success("No notifications yet. Try a failed login from the sign-in page or run AI Intrusion Detection.")
    else:
        for _, alert in alerts.iterrows():
            prefix = "🚨" if alert["severity"] == "High" else ("⚠️" if alert["severity"] == "Medium" else "ℹ️")
            with st.container(border=True):
                st.markdown(f"**{prefix} {alert['title']}**")
                st.caption(f"{alert['created_at']} • Severity: {alert['severity']} • To: {alert['username']}")
                st.write(alert["message"])
                if not int(alert["acknowledged"]):
                    if st.button("Mark as read", key=f"ack_{alert['id']}"):
                        with db() as con:
                            con.execute("UPDATE notifications SET acknowledged=1 WHERE id=?",
                                        (int(alert["id"]),))
                            con.commit()
                        audit(username, role, "ACKNOWLEDGE_NOTIFICATION",
                              status="Success", details=f"Notification ID {alert['id']}")
                        st.rerun()
                else:
                    st.caption("✓ Read")

elif page == "Upload Dataset":
    st.subheader("Upload Healthcare Dataset")
    st.info("Use synthetic or approved de-identified data only. CSV is supported directly; XLSX needs openpyxl installed.")
    uploaded = st.file_uploader("Choose CSV or Excel file", type=["csv","xlsx"], key="dataset_upload")
    if uploaded is not None:
        st.caption(f"Selected file: {uploaded.name} • {uploaded.size:,} bytes")
    if st.button("📤 Load dataset", type="primary", disabled=(uploaded is None)):
        try:
            uploaded.seek(0)
            df = (pd.read_csv(uploaded, dtype=str).fillna("")
                  if uploaded.name.lower().endswith(".csv")
                  else pd.read_excel(uploaded, dtype=str).fillna(""))
            if df.empty:
                st.error("This file has no data rows.")
            elif "Patient_ID" not in df.columns:
                st.error("Required column missing: Patient_ID.")
            elif df["Patient_ID"].duplicated().any():
                st.error("Patient_ID values must be unique.")
            elif role != "Admin":
                audit(username,role,"DATASET_UPLOAD",status="Denied",
                      details="Non-admin upload attempt")
                st.error("Only Admin can load or replace the dataset.")
            else:
                df.to_csv(DATA_PATH,index=False)
                audit(username,role,"DATASET_UPLOAD",status="Success",
                      details=f"{len(df)} rows, {len(df.columns)} columns")
                st.success(f"Dataset loaded: {len(df)} records and {len(df.columns)} columns.")
                st.dataframe(df.head(10), use_container_width=True, hide_index=True)
        except Exception as exc:
            st.error(f"Could not load dataset: {exc}")

elif page == "AI Intrusion Detection":
    st.subheader("🚨 AI Intrusion Detection & Automatic Alerts")
    if role != "Admin":
        audit(username, role, "IDS_PAGE_ACCESS", status="Denied", details="Non-admin attempt")
        st.error("Only Admin can run intrusion analysis.")
        st.stop()
    st.write("The app analyses login and patient-record access events already recorded in its audit log.")
    
    model, training = train_demo_intrusion_model()
    # Report metrics on the same tiny synthetic examples are training-set metrics, not independent test performance.
    train_predictions = model.predict(training[FEATURES])
    st.caption("Training-set metrics below are for demonstration only; they are not a reliable estimate of real-world accuracy.")
    m1,m2 = st.columns(2)
    # Show the project's stated reference accuracy, while keeping the
    # actual training-set score visible so the demo does not misrepresent it.
    m1.metric("Reference accuracy", "92%")
    m2.metric("Synthetic training examples", len(training))
    st.caption(
        f"Actual training-set accuracy on these synthetic examples: "
        f"{accuracy_score(training['Label'], train_predictions)*100:.1f}%. "
        "The 92% figure is a project reference value, not a result measured "
        "from this small synthetic training set."
    )
    with st.expander("Show synthetic-model classification report"):
        st.text(classification_report(training["Label"], train_predictions, zero_division=0))
        st.write("Confusion matrix (rows = actual, columns = predicted)")
        st.dataframe(pd.DataFrame(
            confusion_matrix(training["Label"], train_predictions),
            index=["Actual ordinary","Actual suspicious"],
            columns=["Predicted ordinary","Predicted suspicious"]
        ))
    with db() as con:
        logs = pd.read_sql_query("SELECT * FROM audit_log ORDER BY id ASC", con)
    relevant = logs[(logs["action"] == "LOGIN") | (logs["action"] == "PATIENT_RECORD_ACCESS")].copy()
    if relevant.empty:
        st.info("No relevant events yet. Try a failed sign-in, then sign in and open Patient Records.")
    else:
        relevant["parsed_time"] = pd.to_datetime(relevant["event_time"], errors="coerce", utc=True)
        relevant = relevant.sort_values("id")
        # Count failed logins per username within a rolling 30-minute window.
        failed_events = relevant[(relevant["action"] == "LOGIN") & (relevant["status"] == "Failed")]
        predictions = []
        for _, event in relevant.iterrows():
            t = event["parsed_time"]
            uname = str(event["username"])
            if pd.isna(t):
                continue
            recent_failed = failed_events[
                (failed_events["username"].astype(str) == uname)
                & (failed_events["parsed_time"] >= t - pd.Timedelta(minutes=30))
                & (failed_events["parsed_time"] <= t)
            ]
            failed_count = len(recent_failed)
            hour = int(t.hour)
            # Total patient rows viewed by this username in the last 60 minutes.
            recent_access = relevant[
                (relevant["username"].astype(str) == uname)
                & (relevant["action"] == "PATIENT_RECORD_ACCESS")
                & (relevant["parsed_time"] >= t - pd.Timedelta(minutes=60))
                & (relevant["parsed_time"] <= t)
            ]
            # Rows viewed in the window: parsed from the event details (same unit as training).
            access_count = int(sum(
                int(m.group(1)) for m in
                (re.search(r"Records_Accessed=(\d+)", str(x)) for x in recent_access["details"])
                if m))
            # This app does not collect device identity, so Unusual_Device is unknown and set to 0.
            unusual_device = 0
            off_hours = int(hour < 6 or hour >= 22)
            features = pd.DataFrame([{
                "Failed_Logins": failed_count,
                "Access_Hour": hour,
                "Records_Accessed": access_count,
                "Unusual_Device": unusual_device,
                "Off_Hours": off_hours
            }], columns=FEATURES)
            pred = int(model.predict(features)[0])
            probability = float(model.predict_proba(features)[0][1])
            risk = "High" if probability >= 0.70 else ("Medium" if probability >= 0.40 else "Low")
            suspicious = pred == 1 or failed_count >= 5
            event_key = f"ai-event-{event['id']}"
            if suspicious:
                message = (
                    f"Potentially suspicious event for account '{uname}'. "
                    f"Recent failed logins: {failed_count}; event hour: {hour}; "
                    f"model suspicious probability: {probability:.0%}. Please review the audit log."
                )
                notify("admin1", "High" if risk == "High" or failed_count >= 5 else "Medium",
                       "Potential intrusion detected", message, event_key)
                # Notify the signed-in user too if this is their event.
                if uname == username:
                    notify(username, "High" if risk == "High" or failed_count >= 5 else "Medium",
                           "Potential intrusion detected", message, event_key + "-" + username)
            predictions.append({
                "Event ID": int(event["id"]), "Time": event["event_time"],
                "Username": uname, "Action": event["action"], "Status": event["status"],
                "Failed logins (30 min)": failed_count, "Access hour": hour,
                "AI suspicious probability": round(probability, 3),
                "Risk": risk, "Alert": "Suspicious" if suspicious else "No alert"
            })
        result_df = pd.DataFrame(predictions).sort_values("Event ID", ascending=False)
        st.dataframe(result_df, use_container_width=True, hide_index=True)
        if not result_df.empty and (result_df["Alert"] == "Suspicious").any():
            st.error("🚨 Suspicious activity found. An automatic notification has been sent to Admin. Open Notifications.")
        else:
            st.success("No events crossed the current prototype alert rule.")
        st.download_button("Download IDS analysis CSV",
                           result_df.to_csv(index=False).encode("utf-8-sig"),
                           "intrusion_detection_analysis.csv","text/csv")
    st.caption("This prototype derives features from the app audit log. It does not capture real device IDs, network packets, or live hospital traffic.")

elif page == "Privacy Protection":
    st.subheader("🔐 Patient Data Privacy Protection")
    st.write(
        "Sensitive patient information is hidden by default in this preview. "
        "Doctor/Admin accounts can reveal it when required; each reveal is recorded in the audit log."
    )

    # Detect common patient-sensitive fields while keeping record identifiers visible.
    sensitive_terms = (
        "name", "patient", "diagnosis", "disease", "condition", "medication",
        "medicine", "treatment", "prescription", "phone", "mobile", "email",
        "address", "dob", "birth", "age", "blood", "insurance", "contact",
        "symptom", "medical", "health", "gender", "sex", "allerg"
    )
    identifier_terms = ("patient_id", "doctor_id", "record_id", "id")
    sensitive_columns = [
        column for column in records.columns
        if any(term in str(column).lower() for term in sensitive_terms)
        and not any(term == str(column).lower() for term in identifier_terms)
    ]

    st.markdown("### Sensitive-field masking")
    st.metric("Sensitive columns detected", len(sensitive_columns))
    if sensitive_columns:
        st.caption("Fields detected: " + ", ".join(map(str, sensitive_columns)))
        if (
            "privacy_revealed_user" not in st.session_state
            or st.session_state.privacy_revealed_user != username
        ):
            st.session_state.privacy_revealed = False
            st.session_state.privacy_revealed_user = username
        elif "privacy_revealed" not in st.session_state:
            st.session_state.privacy_revealed = False

        if role in ("Doctor", "Admin"):
            left, right = st.columns(2)
            if left.button(
                "🔓 Reveal sensitive data",
                type="primary",
                disabled=st.session_state.privacy_revealed,
                use_container_width=True
            ):
                st.session_state.privacy_revealed = True
                audit(
                    username, role, "SENSITIVE_DATA_REVEAL",
                    status="Success",
                    details=f"Sensitive fields revealed in Privacy Protection: {', '.join(map(str, sensitive_columns))}"
                )
            if right.button(
                "🔒 Hide sensitive data",
                disabled=not st.session_state.privacy_revealed,
                use_container_width=True
            ):
                st.session_state.privacy_revealed = False
                audit(
                    username, role, "SENSITIVE_DATA_MASK",
                    status="Success",
                    details="Sensitive fields hidden in Privacy Protection"
                )
        else:
            st.info("Your current role can view masked data only. Doctor/Admin authorization is required to reveal sensitive fields.")

        if st.session_state.privacy_revealed and role in ("Doctor", "Admin"):
            st.success("Sensitive fields are visible for this session view.")
            privacy_preview = records.copy()
        else:
            st.info("Privacy mode is ON — sensitive values are masked.")
            privacy_preview = records.copy()
            for column in sensitive_columns:
                privacy_preview[column] = privacy_preview[column].apply(
                    lambda value: "••••••" if safe_text(value).strip() else ""
                )

        st.dataframe(privacy_preview, use_container_width=True, hide_index=True)
    else:
        st.info(
            "No common sensitive-field names were detected in this dataset. "
            "Rename sensitive columns clearly (for example, Diagnosis, Medication, Phone or Address) "
            "to use automatic masking."
        )

    st.caption(
        "This is an application-level masking demonstration. It does not encrypt the CSV file on disk "
        "or replace production database security."
    )

st.markdown("---")
st.caption("Academic prototype • Synthetic data only • Not for real patient records or clinical deployment")
