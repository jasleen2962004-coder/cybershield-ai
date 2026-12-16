"""
New tables for the six modules. Additive only: every statement is
CREATE TABLE IF NOT EXISTS - existing tables and rows are never altered.
Connections come from db.get_connection() at call time so tests that point
CYBERSHIELD_DB_PATH at a temp file keep working.
"""
import json
import uuid

from database import db

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS incident_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        incident_type TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
        answers_json TEXT NOT NULL, risk_score REAL NOT NULL, risk_level TEXT NOT NULL,
        risks_json TEXT NOT NULL, ai_status TEXT, ai_note TEXT, ai_summary TEXT, final_summary TEXT,
        closed_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS incident_steps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL, step_key TEXT NOT NULL, position INTEGER NOT NULL,
        phase TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, ai_note TEXT,
        completed INTEGER NOT NULL DEFAULT 0, completed_at TEXT,
        UNIQUE (incident_id, step_key))""",
    """CREATE TABLE IF NOT EXISTS network_audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
        risk_score REAL NOT NULL, risk_level TEXT NOT NULL, result_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS site_audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, domain TEXT NOT NULL,
        risk_score REAL NOT NULL, risk_level TEXT NOT NULL, result_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS login_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, event_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
        account TEXT, ts TEXT, status TEXT, ip TEXT, country TEXT, device TEXT, browser TEXT, source TEXT)""",
    """CREATE TABLE IF NOT EXISTS login_audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, source_name TEXT,
        event_count INTEGER NOT NULL, risk_score REAL NOT NULL, risk_level TEXT NOT NULL, result_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS chat_sessions (
        id TEXT PRIMARY KEY, title TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS chat_messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, role TEXT NOT NULL,
        content TEXT NOT NULL, report_id INTEGER, created_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_chat_msg_session ON chat_messages (session_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_incident_steps_inc ON incident_steps (incident_id)",
)


def init_modules_db() -> None:
    conn = db.get_connection()
    for stmt in SCHEMA:
        conn.execute(stmt)
    conn.commit()
    conn.close()


def _rows(sql, args=()):
    conn = db.get_connection()
    rows = [dict(r) for r in conn.execute(sql, args).fetchall()]
    conn.close()
    return rows


def _one(sql, args=()):
    rows = _rows(sql, args)
    return rows[0] if rows else None


def _exec(sql, args=()):
    conn = db.get_connection()
    cur = conn.execute(sql, args)
    conn.commit()
    last = cur.lastrowid
    conn.close()
    return last


# ------------------------------------------------------------------ incidents
def create_incident(incident_type, answers, risk_score, risk_level, risks, ai_status, ai_note, ai_summary, steps):
    now = db.now_iso()
    conn = db.get_connection()
    cur = conn.execute(
        "INSERT INTO incident_reports (created_at, updated_at, incident_type, status, answers_json, risk_score, risk_level, risks_json, ai_status, ai_note, ai_summary) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (now, now, incident_type, "open", json.dumps(answers), risk_score, risk_level, json.dumps(risks), ai_status, ai_note, ai_summary))
    iid = cur.lastrowid
    for pos, s in enumerate(steps):
        conn.execute("INSERT INTO incident_steps (incident_id, step_key, position, phase, title, detail, ai_note) VALUES (?,?,?,?,?,?,?)",
                     (iid, s["key"], pos, s["phase"], s["title"], s["detail"], s.get("ai_note")))
    conn.commit()
    conn.close()
    return iid


def get_incident(iid):
    row = _one("SELECT * FROM incident_reports WHERE id=?", (iid,))
    if not row:
        return None
    row["answers"] = json.loads(row.pop("answers_json"))
    row["risks"] = json.loads(row.pop("risks_json"))
    steps = _rows("SELECT step_key, position, phase, title, detail, ai_note, completed, completed_at FROM incident_steps WHERE incident_id=? ORDER BY position", (iid,))
    for s in steps:
        s["completed"] = bool(s["completed"])
    row["steps"] = steps
    row["progress"] = progress(steps)
    return row


def progress(steps):
    total = len(steps)
    done = sum(1 for s in steps if s["completed"])
    return {"done": done, "total": total, "pct": round(100 * done / total) if total else 0}


def list_incidents(limit=50):
    rows = _rows("SELECT id, created_at, updated_at, incident_type, status, risk_score, risk_level, closed_at FROM incident_reports ORDER BY id DESC LIMIT ?", (limit,))
    for r in rows:
        steps = _rows("SELECT completed FROM incident_steps WHERE incident_id=?", (r["id"],))
        r["progress"] = progress([{"completed": bool(s["completed"])} for s in steps])
    return rows


def set_step(iid, step_key, completed):
    now = db.now_iso()
    conn = db.get_connection()
    cur = conn.execute("UPDATE incident_steps SET completed=?, completed_at=? WHERE incident_id=? AND step_key=?",
                       (1 if completed else 0, now if completed else None, iid, step_key))
    changed = cur.rowcount
    if changed:
        conn.execute("UPDATE incident_reports SET updated_at=? WHERE id=?", (now, iid))
    conn.commit()
    conn.close()
    return changed > 0


def save_incident_summary(iid, summary, status):
    now = db.now_iso()
    _exec("UPDATE incident_reports SET final_summary=?, status=?, updated_at=?, closed_at=? WHERE id=?",
          (summary, status, now, now if status == "closed" else None, iid))


def delete_incident(iid):
    conn = db.get_connection()
    conn.execute("DELETE FROM incident_steps WHERE incident_id=?", (iid,))
    cur = conn.execute("DELETE FROM incident_reports WHERE id=?", (iid,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


# ------------------------------------------------------------------ audits
def save_audit(table, risk_score, risk_level, result, **extra):
    cols = ["created_at", "risk_score", "risk_level", "result_json"] + list(extra)
    vals = [db.now_iso(), risk_score, risk_level, json.dumps(result)] + list(extra.values())
    return _exec(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)


def list_audits(table, limit=30, extra_cols=""):
    return _rows(f"SELECT id, created_at, risk_score, risk_level{extra_cols} FROM {table} ORDER BY id DESC LIMIT ?", (limit,))


def get_audit(table, aid):
    row = _one(f"SELECT * FROM {table} WHERE id=?", (aid,))
    if row:
        row["result"] = json.loads(row.pop("result_json"))
    return row


# ------------------------------------------------------------------ login events
def store_login_events(events, source):
    """INSERT OR IGNORE on the content hash -> re-uploading the same log adds nothing. Returns (new, duplicate)."""
    conn = db.get_connection()
    new = 0
    for e in events:
        cur = conn.execute(
            "INSERT OR IGNORE INTO login_events (event_hash, created_at, account, ts, status, ip, country, device, browser, source) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (e["hash"], db.now_iso(), e.get("account"), e.get("ts"), e.get("status"), e.get("ip"), e.get("country"), e.get("device"), e.get("browser"), source))
        new += cur.rowcount
    conn.commit()
    conn.close()
    return new, len(events) - new


def load_login_events(limit=20000):
    return _rows("SELECT event_hash AS hash, account, ts, status, ip, country, device, browser FROM login_events ORDER BY ts LIMIT ?", (limit,))


def clear_login_events():
    return _exec("DELETE FROM login_events")


# ------------------------------------------------------------------ chat
def create_session(title="New conversation"):
    sid = uuid.uuid4().hex
    now = db.now_iso()
    _exec("INSERT INTO chat_sessions (id, title, created_at, updated_at) VALUES (?,?,?,?)", (sid, title, now, now))
    return sid


def list_sessions(limit=50):
    return _rows("SELECT id, title, created_at, updated_at FROM chat_sessions ORDER BY updated_at DESC LIMIT ?", (limit,))


def get_session(sid):
    return _one("SELECT id, title, created_at, updated_at FROM chat_sessions WHERE id=?", (sid,))


def add_message(sid, role, content, report_id=None):
    now = db.now_iso()
    mid = _exec("INSERT INTO chat_messages (session_id, role, content, report_id, created_at) VALUES (?,?,?,?,?)", (sid, role, content, report_id, now))
    _exec("UPDATE chat_sessions SET updated_at=? WHERE id=?", (now, sid))
    return mid


def get_messages(sid, limit=500):
    return _rows("SELECT id, role, content, report_id, created_at FROM chat_messages WHERE session_id=? ORDER BY id LIMIT ?", (sid, limit))


def recent_messages(sid, n):
    rows = _rows("SELECT role, content FROM chat_messages WHERE session_id=? ORDER BY id DESC LIMIT ?", (sid, n))
    return list(reversed(rows))


def rename_session(sid, title):
    _exec("UPDATE chat_sessions SET title=? WHERE id=?", (title[:80], sid))


def clear_session(sid):
    _exec("DELETE FROM chat_messages WHERE session_id=?", (sid,))
    _exec("UPDATE chat_sessions SET title='New conversation' WHERE id=?", (sid,))


def delete_session(sid):
    _exec("DELETE FROM chat_messages WHERE session_id=?", (sid,))
    return _exec("DELETE FROM chat_sessions WHERE id=?", (sid,)) is not None
