"""
dsd/core/database.py
====================
SQLite database manager for DSD.

Handles:
- Schema creation / migration
- Storing scan results
- Storing packet-capture analysis results
- Assessment history
- Application settings
"""

import sqlite3
import os
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


# Default path: ~/.dsd/dsd.db
DB_DIR = Path.home() / ".dsd"
DB_PATH = DB_DIR / "dsd.db"


class DatabaseManager:
    """Manages all SQLite operations for the DSD application."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._conn: Optional[sqlite3.Connection] = None

    # ------------------------------------------------------------------ #
    #  Connection helpers                                                   #
    # ------------------------------------------------------------------ #

    def _connect(self) -> sqlite3.Connection:
        """Return (or create) the SQLite connection."""
        if self._conn is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
        return self._conn

    def close(self) -> None:
        """Close the database connection."""
        if self._conn:
            self._conn.close()
            self._conn = None

    # ------------------------------------------------------------------ #
    #  Schema                                                               #
    # ------------------------------------------------------------------ #

    def initialize(self) -> None:
        """Create tables if they don't exist."""
        conn = self._connect()
        cursor = conn.cursor()

        cursor.executescript("""
            -- Settings key-value store
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT
            );

            -- Scan sessions
            CREATE TABLE IF NOT EXISTS scans (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                target        TEXT    NOT NULL,
                profile       TEXT    NOT NULL,
                status        TEXT    NOT NULL DEFAULT 'pending',
                raw_xml       TEXT,
                summary_json  TEXT,
                created_at    TEXT    NOT NULL,
                finished_at   TEXT
            );

            -- Hosts discovered in a scan
            CREATE TABLE IF NOT EXISTS scan_hosts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                ip_address  TEXT    NOT NULL,
                hostname    TEXT,
                state       TEXT,
                os_guess    TEXT,
                ports_json  TEXT,   -- JSON array of port dicts
                created_at  TEXT    NOT NULL
            );

            -- Packet capture sessions
            CREATE TABLE IF NOT EXISTS captures (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                filename        TEXT    NOT NULL,
                file_path       TEXT    NOT NULL,
                packet_count    INTEGER DEFAULT 0,
                summary_json    TEXT,
                created_at      TEXT    NOT NULL
            );

            -- Recommendations generated
            CREATE TABLE IF NOT EXISTS recommendations (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                source_type     TEXT    NOT NULL,  -- 'scan' or 'capture'
                source_id       INTEGER NOT NULL,
                severity        TEXT    NOT NULL,  -- 'info', 'warning', 'critical'
                title           TEXT    NOT NULL,
                description     TEXT    NOT NULL,
                created_at      TEXT    NOT NULL
            );
        """)
        conn.commit()
        logger.info("Database initialized at %s", self.db_path)

    # ------------------------------------------------------------------ #
    #  Settings                                                             #
    # ------------------------------------------------------------------ #

    def get_setting(self, key: str, default: Any = None) -> Any:
        """Retrieve a setting value by key."""
        row = self._connect().execute(
            "SELECT value FROM settings WHERE key=?", (key,)
        ).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except (json.JSONDecodeError, TypeError):
            return row["value"]

    def set_setting(self, key: str, value: Any) -> None:
        """Persist a setting value."""
        serialized = json.dumps(value)
        self._connect().execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)",
            (key, serialized),
        )
        self._connect().commit()

    # ------------------------------------------------------------------ #
    #  Scans                                                                #
    # ------------------------------------------------------------------ #

    def create_scan(self, target: str, profile: str) -> int:
        """Insert a new scan record and return its ID."""
        conn = self._connect()
        cur = conn.execute(
            "INSERT INTO scans (target, profile, status, created_at) VALUES (?,?,?,?)",
            (target, profile, "running", datetime.now().isoformat()),
        )
        conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def finish_scan(
        self,
        scan_id: int,
        status: str,
        raw_xml: str = "",
        summary_json: str = "{}",
    ) -> None:
        """Mark a scan as finished and store results."""
        self._connect().execute(
            """UPDATE scans
               SET status=?, raw_xml=?, summary_json=?, finished_at=?
               WHERE id=?""",
            (status, raw_xml, summary_json, datetime.now().isoformat(), scan_id),
        )
        self._connect().commit()

    def save_scan_host(
        self,
        scan_id: int,
        ip: str,
        hostname: str,
        state: str,
        os_guess: str,
        ports: list[dict],
    ) -> None:
        """Save a discovered host record."""
        self._connect().execute(
            """INSERT INTO scan_hosts
               (scan_id, ip_address, hostname, state, os_guess, ports_json, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (
                scan_id,
                ip,
                hostname,
                state,
                os_guess,
                json.dumps(ports),
                datetime.now().isoformat(),
            ),
        )
        self._connect().commit()

    def get_scans(self, limit: int = 50) -> list[sqlite3.Row]:
        """Return the most recent scan records."""
        return self._connect().execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()

    def get_scan_hosts(self, scan_id: int) -> list[sqlite3.Row]:
        """Return all hosts for a given scan."""
        return self._connect().execute(
            "SELECT * FROM scan_hosts WHERE scan_id=? ORDER BY ip_address",
            (scan_id,),
        ).fetchall()

    def delete_scan(self, scan_id: int) -> None:
        """Delete a scan and its hosts (cascade)."""
        self._connect().execute("DELETE FROM scans WHERE id=?", (scan_id,))
        self._connect().commit()

    # ------------------------------------------------------------------ #
    #  Captures                                                             #
    # ------------------------------------------------------------------ #

    def save_capture(
        self,
        filename: str,
        file_path: str,
        packet_count: int,
        summary_json: str,
    ) -> int:
        """Store a packet capture analysis record."""
        conn = self._connect()
        cur = conn.execute(
            """INSERT INTO captures
               (filename, file_path, packet_count, summary_json, created_at)
               VALUES (?,?,?,?,?)""",
            (filename, file_path, packet_count, summary_json, datetime.now().isoformat()),
        )
        conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_captures(self, limit: int = 50) -> list[sqlite3.Row]:
        """Return recent capture records."""
        return self._connect().execute(
            "SELECT * FROM captures ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()

    def delete_capture(self, capture_id: int) -> None:
        """Delete a capture record."""
        self._connect().execute("DELETE FROM captures WHERE id=?", (capture_id,))
        self._connect().commit()

    # ------------------------------------------------------------------ #
    #  Recommendations                                                      #
    # ------------------------------------------------------------------ #

    def save_recommendation(
        self,
        source_type: str,
        source_id: int,
        severity: str,
        title: str,
        description: str,
    ) -> None:
        """Save a security recommendation."""
        self._connect().execute(
            """INSERT INTO recommendations
               (source_type, source_id, severity, title, description, created_at)
               VALUES (?,?,?,?,?,?)""",
            (source_type, source_id, severity, title, description, datetime.now().isoformat()),
        )
        self._connect().commit()

    def get_recommendations(
        self, source_type: Optional[str] = None, source_id: Optional[int] = None
    ) -> list[sqlite3.Row]:
        """Fetch recommendations, optionally filtered by source."""
        query = "SELECT * FROM recommendations"
        params: list[Any] = []
        if source_type and source_id is not None:
            query += " WHERE source_type=? AND source_id=?"
            params = [source_type, source_id]
        query += " ORDER BY created_at DESC"
        return self._connect().execute(query, params).fetchall()

    # ------------------------------------------------------------------ #
    #  Stats for dashboard                                                  #
    # ------------------------------------------------------------------ #

    def get_dashboard_stats(self) -> dict[str, Any]:
        """Return counts used on the dashboard overview."""
        conn = self._connect()
        scan_count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        capture_count = conn.execute("SELECT COUNT(*) FROM captures").fetchone()[0]
        host_count = conn.execute(
            "SELECT COUNT(DISTINCT ip_address) FROM scan_hosts"
        ).fetchone()[0]
        rec_count = conn.execute("SELECT COUNT(*) FROM recommendations").fetchone()[0]
        return {
            "scans": scan_count,
            "captures": capture_count,
            "unique_hosts": host_count,
            "recommendations": rec_count,
        }

    # ------------------------------------------------------------------ #
    #  Maintenance                                                          #
    # ------------------------------------------------------------------ #

    def clear_all_data(self) -> None:
        """
        Permanently delete all scans, scan hosts, packet captures, and
        recommendations. Application settings (e.g. theme preference)
        are preserved. This cannot be undone.
        """
        conn = self._connect()
        conn.execute("DELETE FROM recommendations")
        conn.execute("DELETE FROM scan_hosts")
        conn.execute("DELETE FROM scans")
        conn.execute("DELETE FROM captures")
        conn.commit()
        logger.info("All scan/capture/recommendation data cleared from %s", self.db_path)
