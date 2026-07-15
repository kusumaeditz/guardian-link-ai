"""
database.py — Riwayat Scan (SQLite)
====================================
SQLite = "buku besar" lokal: satu file, tanpa server, cocok untuk MVP.
Satu tabel saja: history. Analogi akuntansi — setiap scan adalah satu
baris jurnal yang tidak diubah lagi (append-only), lengkap dengan
timestamp untuk audit trail.
"""

import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent / "guardian.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # akses kolom pakai nama, bukan index
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at  TEXT NOT NULL,          -- ISO 8601 UTC
                input_url   TEXT NOT NULL,
                final_host  TEXT,
                risk_score  INTEGER,
                status      TEXT,
                category    TEXT,
                confidence  INTEGER,
                report_json TEXT NOT NULL           -- laporan lengkap
            )
        """)
        # Index untuk pencarian cepat riwayat terbaru
        conn.execute("CREATE INDEX IF NOT EXISTS idx_history_time "
                     "ON history (scanned_at DESC)")


def save_scan(report: dict) -> int:
    v = report.get("verdict") or {}
    u = report.get("url") or {}
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO history
               (scanned_at, input_url, final_host, risk_score,
                status, category, confidence, report_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now(timezone.utc).isoformat(),
             report.get("input", ""),
             u.get("host", ""),
             v.get("risk_score"),
             v.get("status"),
             v.get("category"),
             v.get("confidence"),
             json.dumps(report, ensure_ascii=False)),
        )
        return cur.lastrowid


def list_history(limit: int = 50) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT id, scanned_at, input_url, final_host,
                      risk_score, status, category, confidence
               FROM history ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
    return [dict(r) for r in rows]


def stats() -> dict:
    """Agregat sederhana untuk kartu dashboard."""
    with get_conn() as conn:
        row = conn.execute("""
            SELECT COUNT(*)                                        AS total,
                   SUM(CASE WHEN status='SAFE'         THEN 1 ELSE 0 END) AS safe,
                   SUM(CASE WHEN status='SUSPICIOUS'   THEN 1 ELSE 0 END) AS suspicious,
                   SUM(CASE WHEN status='DANGEROUS'    THEN 1 ELSE 0 END) AS dangerous,
                   SUM(CASE WHEN status='UNDETERMINED' THEN 1 ELSE 0 END) AS undetermined
            FROM history""").fetchone()
    return {k: (row[k] or 0) for k in row.keys()}
