"""
CyberShield AI - SQLite Database Layer
-----------------------------------------
Deliberately simple (raw sqlite3, no ORM) so the schema is easy to
read and explain. Stores analysis history and derives the personal
risk dashboard stats from it.
"""
import sqlite3
import os
import json
import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("CYBERSHIELD_DB_PATH") or os.path.join(BASE_DIR, "cybershield.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            input_type TEXT NOT NULL,
            input_summary TEXT,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            is_scam INTEGER NOT NULL,
            scam_type TEXT NOT NULL,
            result_json TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS training_progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            questions_answered INTEGER DEFAULT 0,
            correct_answers INTEGER DEFAULT 0
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS reports_submitted (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id INTEGER,
            created_at TEXT NOT NULL
        )
        """
    )
    # ---- v2 tables (all additive; existing tables/data are untouched) ----
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS security_reports (
            report_id TEXT PRIMARY KEY,
            analysis_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            report_type TEXT NOT NULL,
            pdf_path TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS api_cache (
            cache_key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            expires_at REAL NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS threat_feed_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            url TEXT NOT NULL,
            host TEXT,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            threat_type TEXT,
            tags TEXT,
            techniques TEXT,
            brand TEXT,
            status TEXT,
            first_seen TEXT NOT NULL,
            first_seen_basis TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            ip TEXT,
            country_code TEXT,
            country TEXT,
            UNIQUE (source, url)
        )
        """
    )
    cur.execute("CREATE INDEX IF NOT EXISTS idx_feed_first_seen ON threat_feed_items (first_seen)")
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS feed_status (
            source TEXT PRIMARY KEY,
            last_attempt TEXT,
            last_success TEXT,
            last_error TEXT,
            last_count INTEGER DEFAULT 0
        )
        """
    )
    conn.commit()
    conn.close()


def save_analysis(input_type: str, input_summary: str, result: dict) -> int:
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO analysis_history
            (created_at, input_type, input_summary, risk_score, risk_level, is_scam, scam_type, result_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.datetime.utcnow().isoformat(),
            input_type,
            input_summary[:300],
            result["risk_score"],
            result["risk_level"],
            1 if result["is_scam"] else 0,
            result["scam_type"],
            json.dumps(result),
        ),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return new_id


def get_history(limit: int = 50):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, created_at, input_type, input_summary, risk_score, risk_level, is_scam, scam_type "
        "FROM analysis_history ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_analysis_by_id(analysis_id: int):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM analysis_history WHERE id = ?", (analysis_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    data = dict(row)
    data["result"] = json.loads(data["result_json"])
    return data


def get_dashboard_stats():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as total FROM analysis_history")
    total = cur.fetchone()["total"]

    cur.execute("SELECT COUNT(*) as c FROM analysis_history WHERE scam_type LIKE '%Phishing%' OR scam_type LIKE '%Banking%'")
    phishing = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) as c FROM analysis_history WHERE scam_type LIKE '%Investment%' OR scam_type LIKE '%Lottery%'")
    financial = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) as c FROM analysis_history WHERE scam_type LIKE '%Job%'")
    job = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) as c FROM analysis_history WHERE input_type = 'url'")
    links = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) as c FROM reports_submitted")
    reports = cur.fetchone()["c"]

    conn.close()

    def exposure_level(count):
        if count == 0:
            return "Low"
        if count <= 3:
            return "Medium"
        return "High"

    return {
        "total_analyses": total,
        "phishing_exposure": exposure_level(phishing),
        "financial_exposure": exposure_level(financial),
        "job_scam_exposure": exposure_level(job),
        "suspicious_links": links,
        "reports_submitted": reports,
    }


def submit_report(analysis_id: int):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO reports_submitted (analysis_id, created_at) VALUES (?, ?)",
        (analysis_id, datetime.datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()


# ----------------------------------------------------------------------------
# v2 helpers
# ----------------------------------------------------------------------------
import time


def now_iso() -> str:
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def cache_get(key: str):
    conn = get_connection()
    row = conn.execute("SELECT value, expires_at FROM api_cache WHERE cache_key = ?", (key,)).fetchone()
    conn.close()
    if not row or row["expires_at"] < time.time():
        return None
    try:
        return json.loads(row["value"])
    except ValueError:
        return None


def cache_set(key: str, value, ttl_seconds: int) -> None:
    conn = get_connection()
    conn.execute(
        "INSERT OR REPLACE INTO api_cache (cache_key, value, expires_at) VALUES (?, ?, ?)",
        (key, json.dumps(value), time.time() + ttl_seconds),
    )
    conn.commit()
    conn.close()


def save_report_record(report_id: str, analysis_id: int, report_type: str, pdf_path):
    conn = get_connection()
    conn.execute(
        "INSERT OR REPLACE INTO security_reports (report_id, analysis_id, created_at, report_type, pdf_path) VALUES (?,?,?,?,?)",
        (report_id, analysis_id, now_iso(), report_type, pdf_path),
    )
    conn.commit()
    conn.close()


def get_report_record(analysis_id: int):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM security_reports WHERE analysis_id = ? ORDER BY created_at DESC LIMIT 1", (analysis_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def count_prior_mentions(value: str, exclude_id=None) -> int:
    """How many previously stored analyses contain this exact identifier (local data only)."""
    if not value or len(value) < 4:
        return 0
    conn = get_connection()
    like = "%" + value.replace("%", "").replace("_", "") + "%"
    if exclude_id is None:
        row = conn.execute("SELECT COUNT(*) c FROM analysis_history WHERE result_json LIKE ? COLLATE NOCASE", (like,)).fetchone()
    else:
        row = conn.execute(
            "SELECT COUNT(*) c FROM analysis_history WHERE id != ? AND result_json LIKE ? COLLATE NOCASE", (exclude_id, like)
        ).fetchone()
    conn.close()
    return row["c"]


def get_risk_series(period: str = "7D"):
    """Real per-day (or per-week for 3M) average risk of THIS installation's analyses."""
    days = {"7D": 7, "30D": 30, "3M": 90}.get(period, 7)
    start = (datetime.datetime.utcnow() - datetime.timedelta(days=days - 1)).date()
    conn = get_connection()
    rows = conn.execute(
        "SELECT substr(created_at,1,10) d, AVG(risk_score) a, COUNT(*) n FROM analysis_history "
        "WHERE substr(created_at,1,10) >= ? GROUP BY d ORDER BY d",
        (start.isoformat(),),
    ).fetchall()
    conn.close()
    by_day = {r["d"]: (r["a"], r["n"]) for r in rows}
    out = []
    step = 7 if period == "3M" else 1
    day = start
    end = datetime.datetime.utcnow().date()
    while day <= end:
        vals = [by_day[(day + datetime.timedelta(days=i)).isoformat()] for i in range(step)
                if (day + datetime.timedelta(days=i)).isoformat() in by_day]
        n = sum(v[1] for v in vals)
        avg = round(sum(v[0] * v[1] for v in vals) / n, 1) if n else None
        out.append({"label": day.strftime("%d %b"), "risk": avg, "analyses": n})
        day += datetime.timedelta(days=step)
    return out


def get_local_activity(days: int = 30) -> dict:
    start = (datetime.datetime.utcnow() - datetime.timedelta(days=days)).date().isoformat()
    conn = get_connection()
    by_type = conn.execute(
        "SELECT input_type k, COUNT(*) n FROM analysis_history WHERE substr(created_at,1,10) >= ? GROUP BY k", (start,)
    ).fetchall()
    by_level = conn.execute(
        "SELECT risk_level k, COUNT(*) n FROM analysis_history WHERE substr(created_at,1,10) >= ? GROUP BY k", (start,)
    ).fetchall()
    total = conn.execute(
        "SELECT COUNT(*) n FROM analysis_history WHERE substr(created_at,1,10) >= ?", (start,)
    ).fetchone()["n"]
    conn.close()
    return {
        "days": days,
        "total": total,
        "by_input_type": {r["k"]: r["n"] for r in by_type},
        "by_risk_level": {r["k"]: r["n"] for r in by_level},
    }


def get_training_progress_pct() -> int:
    """Real value from the training_progress table (0 until quizzes are recorded)."""
    conn = get_connection()
    row = conn.execute("SELECT SUM(questions_answered) a, SUM(correct_answers) c FROM training_progress").fetchone()
    conn.close()
    if not row or not row["a"]:
        return 0
    return int(round(100 * row["c"] / row["a"]))


def update_result(analysis_id: int, result: dict) -> None:
    conn = get_connection()
    conn.execute("UPDATE analysis_history SET result_json = ? WHERE id = ?", (json.dumps(result), analysis_id))
    conn.commit()
    conn.close()
