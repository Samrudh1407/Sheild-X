"""
PhishGuard AI 2.0 — Persistent Database Layer (SQLite)
Provides thread-safe storage for:
  - Scans (URL, Email, QR)
  - Indicators & SHAP attribution summaries
  - Security analytics telemetry
  - User feedback & retraining review pipeline
"""

import os
import sqlite3
import json
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

DB_PATH_DEFAULT = os.environ.get("SHEILDX_DB_PATH") or os.environ.get("PHISHGUARD_DB_PATH") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "phishguard.db"
)


def get_db_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    path = db_path or DB_PATH_DEFAULT
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """Initialize schema if tables do not exist."""
    conn = get_db_connection(db_path)
    with conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_uuid TEXT UNIQUE NOT NULL,
                scan_type TEXT NOT NULL,          -- 'url', 'email', 'qr'
                target TEXT NOT NULL,
                verdict TEXT NOT NULL,
                is_safe INTEGER NOT NULL,          -- 1 = Safe, 0 = Phishing/Suspicious
                risk_score REAL NOT NULL,
                confidence REAL NOT NULL,
                ai_available INTEGER DEFAULT 0,
                ai_source TEXT DEFAULT '',
                ai_model TEXT DEFAULT '',
                ai_explanation TEXT DEFAULT '',
                shap_summary TEXT DEFAULT '',      -- JSON object of top contributors
                risk_flags_json TEXT DEFAULT '[]', -- JSON array of strings
                safe_flags_json TEXT DEFAULT '[]', -- JSON array of strings
                metadata_json TEXT DEFAULT '{}',   -- Extra details (DNS, RDAP, etc.)
                created_at TEXT NOT NULL
            );
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_type ON scans (scan_type);
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_is_safe ON scans (is_safe);
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER,
                scan_target TEXT NOT NULL,
                reported_verdict TEXT NOT NULL,   -- 'correct_phishing', 'false_positive', 'false_negative', 'unsure'
                user_notes TEXT DEFAULT '',
                model_version TEXT DEFAULT '1.0.0',
                status TEXT DEFAULT 'pending',     -- 'pending', 'verified', 'rejected'
                created_at TEXT NOT NULL,
                reviewed_at TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL
            );
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS model_retrain_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                samples_count INTEGER NOT NULL,
                previous_accuracy REAL,
                new_accuracy REAL,
                previous_f1 REAL,
                new_f1 REAL,
                metrics_json TEXT NOT NULL,
                status TEXT DEFAULT 'candidate'   -- 'candidate', 'approved', 'rejected'
            );
        """)
    conn.close()


def record_scan(
    scan_type: str,
    target: str,
    verdict: str,
    is_safe: bool,
    risk_score: float,
    confidence: float,
    risk_flags: List[str],
    safe_flags: List[str],
    ai_explanation: str = "",
    ai_available: bool = False,
    ai_source: str = "",
    ai_model: str = "",
    shap_summary: Optional[Dict[str, Any]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None
) -> Dict[str, Any]:
    """Store scan result and return saved record dictionary with ID and UUID."""
    scan_uuid = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    shap_json = json.dumps(shap_summary or {}, ensure_ascii=False)
    risk_json = json.dumps(risk_flags or [], ensure_ascii=False)
    safe_json = json.dumps(safe_flags or [], ensure_ascii=False)
    meta_json = json.dumps(metadata or {}, ensure_ascii=False)

    conn = get_db_connection(db_path)
    with conn:
        cursor = conn.execute("""
            INSERT INTO scans (
                scan_uuid, scan_type, target, verdict, is_safe,
                risk_score, confidence, ai_available, ai_source,
                ai_model, ai_explanation, shap_summary, risk_flags_json,
                safe_flags_json, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_uuid, scan_type, target, verdict, 1 if is_safe else 0,
            float(risk_score), float(confidence), 1 if ai_available else 0,
            ai_source or "", ai_model or "", ai_explanation or "",
            shap_json, risk_json, safe_json, meta_json, now_iso
        ))
        record_id = cursor.lastrowid
    conn.close()

    return {
        "id": record_id,
        "scan_uuid": scan_uuid,
        "created_at": now_iso
    }


def get_scan_by_id(scan_id: int, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_db_connection(db_path)
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return _row_to_scan_dict(row)


def get_scan_by_uuid(scan_uuid: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_db_connection(db_path)
    row = conn.execute("SELECT * FROM scans WHERE scan_uuid = ?", (scan_uuid,)).fetchone()
    conn.close()
    if not row:
        return None
    return _row_to_scan_dict(row)


def _row_to_scan_dict(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d["is_safe"] = bool(d["is_safe"])
    d["ai_available"] = bool(d["ai_available"])
    try:
        d["shap_summary"] = json.loads(d.get("shap_summary") or "{}")
    except Exception:
        d["shap_summary"] = {}
    try:
        d["risk_flags"] = json.loads(d.get("risk_flags_json") or "[]")
    except Exception:
        d["risk_flags"] = []
    try:
        d["safe_flags"] = json.loads(d.get("safe_flags_json") or "[]")
    except Exception:
        d["safe_flags"] = []
    try:
        d["metadata"] = json.loads(d.get("metadata_json") or "{}")
    except Exception:
        d["metadata"] = {}
    return d


def get_scan_history(
    limit: int = 50,
    offset: int = 0,
    scan_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    search_query: Optional[str] = None,
    db_path: Optional[str] = None
) -> Tuple[List[Dict[str, Any]], int]:
    """Retrieve filtered, paginated scan history and total matching count."""
    conn = get_db_connection(db_path)
    clauses = []
    params: List[Any] = []

    if scan_type and scan_type != "all":
        clauses.append("scan_type = ?")
        params.append(scan_type.lower())

    if risk_level:
        if risk_level == "safe":
            clauses.append("is_safe = 1 AND risk_score < 35")
        elif risk_level == "caution":
            clauses.append("risk_score >= 35 AND risk_score < 70")
        elif risk_level == "danger":
            clauses.append("is_safe = 0 AND risk_score >= 70")

    if search_query:
        clauses.append("(target LIKE ? OR verdict LIKE ?)")
        params.extend([f"%{search_query}%", f"%{search_query}%"])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    total = conn.execute(f"SELECT COUNT(*) FROM scans {where_sql}", params).fetchone()[0]

    sql = f"""
        SELECT * FROM scans
        {where_sql}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
    """
    rows = conn.execute(sql, params + [limit, offset]).fetchall()
    conn.close()

    items = [_row_to_scan_dict(r) for r in rows]
    return items, total


def delete_scan_history(older_than_days: Optional[int] = None, scan_id: Optional[int] = None, db_path: Optional[str] = None) -> int:
    """Clear scan records based on age or individual ID."""
    conn = get_db_connection(db_path)
    with conn:
        if scan_id:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        elif older_than_days is not None:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).isoformat()
            cursor = conn.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
        else:
            cursor = conn.execute("DELETE FROM scans")
        deleted = cursor.rowcount
    conn.close()
    return deleted


def get_analytics_summary(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Calculate aggregate scan statistics, risk levels, and top indicators."""
    conn = get_db_connection(db_path)

    total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    url_scans   = conn.execute("SELECT COUNT(*) FROM scans WHERE scan_type = 'url'").fetchone()[0]
    email_scans = conn.execute("SELECT COUNT(*) FROM scans WHERE scan_type = 'email'").fetchone()[0]
    qr_scans    = conn.execute("SELECT COUNT(*) FROM scans WHERE scan_type = 'qr'").fetchone()[0]

    safe_count    = conn.execute("SELECT COUNT(*) FROM scans WHERE is_safe = 1").fetchone()[0]
    danger_count  = conn.execute("SELECT COUNT(*) FROM scans WHERE is_safe = 0 AND risk_score >= 70").fetchone()[0]
    caution_count = conn.execute("SELECT COUNT(*) FROM scans WHERE risk_score >= 35 AND risk_score < 70").fetchone()[0]

    # Daily scan trend (last 7 days)
    seven_days_ago = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
    trend_rows = conn.execute("""
        SELECT substr(created_at, 1, 10) as day, COUNT(*) as cnt,
               SUM(CASE WHEN is_safe = 0 THEN 1 ELSE 0 END) as phish_cnt
        FROM scans
        WHERE created_at >= ?
        GROUP BY day
        ORDER BY day ASC
    """, (seven_days_ago,)).fetchall()

    daily_trends = [{"date": r["day"], "total": r["cnt"], "phishing": r["phish_cnt"]} for r in trend_rows]

    # Top indicator frequencies
    indicator_rows = conn.execute("SELECT risk_flags_json FROM scans WHERE risk_flags_json != '[]' ORDER BY id DESC LIMIT 500").fetchall()
    counts: Dict[str, int] = {}
    for r in indicator_rows:
        try:
            flags = json.loads(r["risk_flags_json"])
            for f in flags:
                short_f = f[:75]
                counts[short_f] = counts.get(short_f, 0) + 1
        except Exception:
            continue

    sorted_indicators = sorted(counts.items(), key=lambda x: x[1], reverse=True)[:8]
    top_indicators = [{"indicator": k, "count": v} for k, v in sorted_indicators]

    conn.close()

    return {
        "total_scans": total_scans,
        "url_scans": url_scans,
        "email_scans": email_scans,
        "qr_scans": qr_scans,
        "safe_count": safe_count,
        "caution_count": caution_count,
        "danger_count": danger_count,
        "daily_trends": daily_trends,
        "top_indicators": top_indicators
    }


def add_feedback(
    scan_id: Optional[int],
    scan_target: str,
    reported_verdict: str,
    user_notes: str = "",
    model_version: str = "1.0.0",
    db_path: Optional[str] = None
) -> int:
    conn = get_db_connection(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    with conn:
        cursor = conn.execute("""
            INSERT INTO feedback (
                scan_id, scan_target, reported_verdict, user_notes,
                model_version, status, created_at
            ) VALUES (?, ?, ?, ?, ?, 'pending', ?)
        """, (scan_id, scan_target, reported_verdict, user_notes, model_version, now_iso))
        fb_id = cursor.lastrowid
    conn.close()
    return fb_id


def get_feedback_list(status: Optional[str] = None, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = get_db_connection(db_path)
    if status:
        rows = conn.execute("SELECT * FROM feedback WHERE status = ? ORDER BY id DESC", (status,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM feedback ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_feedback_status(feedback_id: int, status: str, db_path: Optional[str] = None) -> bool:
    conn = get_db_connection(db_path)
    now_iso = datetime.now(timezone.utc).isoformat()
    with conn:
        cursor = conn.execute("""
            UPDATE feedback SET status = ?, reviewed_at = ? WHERE id = ?
        """, (status, now_iso, feedback_id))
        updated = cursor.rowcount > 0
    conn.close()
    return updated


# Initialize on import
init_db()
