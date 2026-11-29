import sqlite3
import uuid
from pathlib import Path
from datetime import datetime, timezone
import json

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_FILE = BASE_DIR / "database" / "incidents.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_FILE, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    """Create tables and safely migrate existing incident records."""
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                application_name TEXT NOT NULL,
                detected INTEGER NOT NULL,
                reasons TEXT NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                disk_percent REAL,
                health_status TEXT NOT NULL
            )
        """)

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        if "status" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN status TEXT NOT NULL DEFAULT 'resolved'
            """)

        if "severity" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN severity TEXT
            """)

        if "resolved_at" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN resolved_at TEXT
            """)

        if "last_seen_at" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN last_seen_at TEXT
            """)
        if "predicted_root_cause" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN predicted_root_cause TEXT
            """)

        if "confidence_percent" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN confidence_percent REAL
            """)

        if "root_cause_probabilities" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN root_cause_probabilities TEXT
            """)

        if "website_status_code" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN website_status_code INTEGER
            """)

        if "website_response_time_ms" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN website_response_time_ms REAL
            """)

        if "website_url" not in columns:
            connection.execute("""
                ALTER TABLE incidents
                ADD COLUMN website_url TEXT
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS log_cursors (
                application_name TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                file_inode INTEGER NOT NULL,
                file_offset INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS website_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                website_name TEXT NOT NULL,
                url TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                status_code INTEGER,
                response_time_ms REAL,
                available INTEGER NOT NULL,
                error_message TEXT
            )
        """)
        website_check_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(website_checks)"
            ).fetchall()
        }
        for column, definition in (
            ("error_type", "TEXT"),
            ("ssl_expires_at", "TEXT"),
            ("ssl_days_remaining", "REAL"),
        ):
            if column not in website_check_columns:
                connection.execute(
                    f"ALTER TABLE website_checks ADD COLUMN {column} {definition}"
                )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS application_health (
                application_name TEXT PRIMARY KEY,
                checked_at TEXT NOT NULL,
                process_running INTEGER NOT NULL,
                pid INTEGER,
                status_code INTEGER,
                healthy INTEGER NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                disk_percent REAL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_incidents_status
            ON incidents(status)
        """)



def save_incident(
    incident,
    metrics,
    health,
    application_name,
    prediction=None,
):
    """Create or update an incident with its ML root-cause prediction."""
    if not incident.get("incident_detected"):
        return None

    now = incident.get("timestamp") or datetime.now().isoformat()
    reasons = "; ".join(incident.get("reasons", []))
    health_status = "healthy" if health.get("healthy") else "unhealthy"

    prediction = prediction or {}
    predicted_root_cause = prediction.get("predicted_root_cause")
    confidence_percent = prediction.get("confidence_percent")
    probabilities = prediction.get("probabilities")

    probabilities_json = (
        json.dumps(probabilities) if probabilities is not None else None
    )

    with get_connection() as connection:
        existing = connection.execute("""
            SELECT id, incident_id
            FROM incidents
            WHERE application_name = ? AND status = 'open'
            ORDER BY id DESC
            LIMIT 1
        """, (application_name,)).fetchone()

        if existing:
            connection.execute("""
                UPDATE incidents
                SET last_seen_at = ?,
                    reasons = ?,
                    cpu_percent = ?,
                    memory_percent = ?,
                    disk_percent = ?,
                    health_status = ?,
                    severity = ?,
                    predicted_root_cause = ?,
                    confidence_percent = ?,
                    root_cause_probabilities = ?
                WHERE id = ?
            """, (
                now,
                reasons,
                metrics.get("cpu_percent"),
                metrics.get("memory_percent"),
                metrics.get("disk_percent"),
                health_status,
                incident.get("severity"),
                predicted_root_cause,
                confidence_percent,
                probabilities_json,
                existing["id"],
            ))
            return existing["incident_id"]

        incident_id = (
            f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-"
            f"{uuid.uuid4().hex[:8]}"
        )

        connection.execute("""
            INSERT INTO incidents (
                incident_id, timestamp, application_name, detected,
                reasons, cpu_percent, memory_percent, disk_percent,
                health_status, status, last_seen_at, severity,
                predicted_root_cause, confidence_percent,
                root_cause_probabilities
            )
            VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)
        """, (
            incident_id,
            now,
            application_name,
            reasons,
            metrics.get("cpu_percent"),
            metrics.get("memory_percent"),
            metrics.get("disk_percent"),
            health_status,
            now,
            incident.get("severity"),
            predicted_root_cause,
            confidence_percent,
            probabilities_json,
        ))

        return incident_id



def save_website_incident(
    website_name, url, status_code, response_time_ms, error_message=None
):
    """Create or update one open incident for an unavailable website."""
    now = datetime.now().isoformat()
    application_name = f"Website: {website_name}"
    reason = error_message or f"Website returned HTTP {status_code}"

    with get_connection() as connection:
        existing = connection.execute("""
            SELECT incident_id FROM incidents
            WHERE application_name = ? AND status = 'open'
            ORDER BY id DESC LIMIT 1
        """, (application_name,)).fetchone()

        if existing:
            connection.execute("""
                UPDATE incidents
                SET last_seen_at = ?, reasons = ?, health_status = 'unhealthy',
                    website_status_code = ?, website_response_time_ms = ?,
                    website_url = ?
                WHERE incident_id = ?
            """, (
                now, reason, status_code, response_time_ms,
                url, existing["incident_id"]
            ))
            return existing["incident_id"]

        incident_id = (
            f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-"
            f"{uuid.uuid4().hex[:8]}"
        )

        connection.execute("""
            INSERT INTO incidents (
                incident_id, timestamp, application_name, detected,
                reasons, cpu_percent, memory_percent, disk_percent,
                health_status, status, last_seen_at, severity,
                predicted_root_cause, confidence_percent,
                website_status_code, website_response_time_ms, website_url
            )
            VALUES (?, ?, ?, 1, ?, NULL, NULL, NULL,
                    'unhealthy', 'open', ?, 'High',
                    'website_unavailable', NULL, ?, ?, ?)
        """, (
            incident_id, now, application_name, reason, now,
            status_code, response_time_ms, url
        ))

        return incident_id

def resolve_application_incidents(application_name):
    """Resolve all open incidents for an application after recovery."""
    now = datetime.now().isoformat()

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE incidents
            SET status = 'resolved', resolved_at = ?
            WHERE application_name = ? AND status = 'open'
        """, (now, application_name))

        return cursor.rowcount



def resolve_website_incidents(website_name):
    """Resolve open website incidents after a successful availability check."""
    now = datetime.now().isoformat()
    application_name = f"Website: {website_name}"

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE incidents
            SET status = 'resolved', resolved_at = ?
            WHERE application_name = ? AND status = 'open'
        """, (now, application_name))

        return cursor.rowcount


def get_log_cursor(application_name):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT file_path, file_inode, file_offset
            FROM log_cursors
            WHERE application_name = ?
        """, (application_name,)).fetchone()

        return dict(row) if row else None


def update_log_cursor(application_name, file_path, file_inode, file_offset):
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO log_cursors (
                application_name, file_path, file_inode,
                file_offset, updated_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(application_name) DO UPDATE SET
                file_path = excluded.file_path,
                file_inode = excluded.file_inode,
                file_offset = excluded.file_offset,
                updated_at = excluded.updated_at
        """, (
            application_name,
            str(file_path),
            file_inode,
            file_offset,
            datetime.now().isoformat(),
        ))



def record_website_check(
    website_name, url, status_code, response_time_ms,
    available, error_message=None
):
    """Persist one external website availability check."""
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO website_checks (
                website_name, url, checked_at, status_code,
                response_time_ms, available, error_message
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            website_name,
            url,
            datetime.now().isoformat(),
            status_code,
            response_time_ms,
            1 if available else 0,
            error_message,
        ))


def get_recent_website_checks(limit=50):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM website_checks
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()
        return [dict(row) for row in rows]


def get_website_check_summary():
    with get_connection() as connection:
        row = connection.execute("""
            SELECT
                COUNT(*) AS total_checks,
                COALESCE(SUM(available), 0) AS successful_checks,
                COALESCE(AVG(response_time_ms), 0) AS average_response_time_ms
            FROM website_checks
        """).fetchone()

        total = row["total_checks"]
        successful = row["successful_checks"]

        return {
            "total_checks": total,
            "successful_checks": successful,
            "failed_checks": total - successful,
            "availability_percent": (
                round(successful * 100 / total, 2) if total else None
            ),
            "average_response_time_ms": round(
                row["average_response_time_ms"], 2
            ),
        }


def _decode_incident_evidence(incident):
    evidence = incident.get("evidence")
    if evidence:
        incident["evidence"] = json.loads(evidence)
    return incident


def get_recent_incidents(limit=20):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM incidents
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [_decode_incident_evidence(dict(row)) for row in rows]


def get_incident_summary():
    with get_connection() as connection:
        total = connection.execute("""
            SELECT COUNT(*) FROM incidents
        """).fetchone()[0]

        by_application = connection.execute("""
            SELECT application_name, COUNT(*) AS incident_count
            FROM incidents
            GROUP BY application_name
            ORDER BY incident_count DESC
        """).fetchall()

        by_health_status = connection.execute("""
            SELECT health_status, COUNT(*) AS incident_count
            FROM incidents
            GROUP BY health_status
        """).fetchall()

        by_status = connection.execute("""
            SELECT status, COUNT(*) AS incident_count
            FROM incidents
            GROUP BY status
        """).fetchall()

        by_severity = connection.execute("""
            SELECT severity, COUNT(*) AS incident_count
            FROM incidents
            WHERE severity IS NOT NULL
            GROUP BY severity
        """).fetchall()

        return {
            "total_incidents": total,
            "by_application": [dict(row) for row in by_application],
            "by_health_status": [dict(row) for row in by_health_status],
            "by_status": [dict(row) for row in by_status],
            "by_severity": [dict(row) for row in by_severity],
        }


def get_incident_by_id(incident_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT *
            FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        if row is None:
            return None

        incident = _decode_incident_evidence(dict(row))

        if incident.get("root_cause_probabilities"):
            import json
            try:
                incident["root_cause_probabilities"] = json.loads(
                    incident["root_cause_probabilities"]
                )
            except (json.JSONDecodeError, TypeError):
                incident["root_cause_probabilities"] = {}

        return incident


def save_application_health(application_name, checked_at, process, health, metrics):
    """Store the latest application monitoring snapshot."""
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO application_health (
                application_name, checked_at, process_running, pid,
                status_code, healthy, cpu_percent, memory_percent, disk_percent
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(application_name) DO UPDATE SET
                checked_at = excluded.checked_at,
                process_running = excluded.process_running,
                pid = excluded.pid,
                status_code = excluded.status_code,
                healthy = excluded.healthy,
                cpu_percent = excluded.cpu_percent,
                memory_percent = excluded.memory_percent,
                disk_percent = excluded.disk_percent
        """, (
            application_name,
            checked_at,
            int(process.get("running", False)),
            process.get("pid"),
            health.get("status_code"),
            int(health.get("healthy", False)),
            metrics.get("cpu_percent"),
            metrics.get("memory_percent"),
            metrics.get("disk_percent"),
        ))


def get_latest_application_health():
    """Return the latest health snapshot for each monitored application."""
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM application_health
            ORDER BY application_name
        """).fetchall()
        return [dict(row) for row in rows]


# User-scoped queries for the multi-user platform.
def get_user_recent_incidents(user_id, limit=20):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM incidents
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
        """, (user_id, limit)).fetchall()

        return [_decode_incident_evidence(dict(row)) for row in rows]


def get_user_incident_by_id(user_id, incident_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT *
            FROM incidents
            WHERE user_id = ? AND incident_id = ?
        """, (user_id, incident_id)).fetchone()

        if row is None:
            return None

        incident = _decode_incident_evidence(dict(row))

        if incident.get("root_cause_probabilities"):
            try:
                incident["root_cause_probabilities"] = json.loads(
                    incident["root_cause_probabilities"]
                )
            except (json.JSONDecodeError, TypeError):
                incident["root_cause_probabilities"] = {}

        return incident


def get_user_incident_summary(user_id):
    with get_connection() as connection:
        total = connection.execute("""
            SELECT COUNT(*) FROM incidents WHERE user_id = ?
        """, (user_id,)).fetchone()[0]

        queries = {
            "by_application": """
                SELECT application_name, COUNT(*) AS incident_count
                FROM incidents WHERE user_id = ?
                GROUP BY application_name ORDER BY incident_count DESC
            """,
            "by_health_status": """
                SELECT health_status, COUNT(*) AS incident_count
                FROM incidents WHERE user_id = ?
                GROUP BY health_status
            """,
            "by_status": """
                SELECT status, COUNT(*) AS incident_count
                FROM incidents WHERE user_id = ?
                GROUP BY status
            """,
            "by_severity": """
                SELECT severity, COUNT(*) AS incident_count
                FROM incidents
                WHERE user_id = ? AND severity IS NOT NULL
                GROUP BY severity
            """,
        }

        result = {"total_incidents": total}

        for key, query in queries.items():
            rows = connection.execute(query, (user_id,)).fetchall()
            result[key] = [dict(row) for row in rows]

        return result


def get_user_recent_website_checks(user_id, limit=50):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM website_checks
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
        """, (user_id, limit)).fetchall()

        return [dict(row) for row in rows]


def get_user_website_check_summary(user_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT
                COUNT(*) AS total_checks,
                COALESCE(SUM(available), 0) AS successful_checks,
                COALESCE(AVG(response_time_ms), 0) AS average_response_time_ms
            FROM website_checks
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        total = row["total_checks"]
        successful = row["successful_checks"]

        return {
            "total_checks": total,
            "successful_checks": successful,
            "failed_checks": total - successful,
            "availability_percent": (
                round(successful * 100 / total, 2) if total else None
            ),
            "average_response_time_ms": round(
                row["average_response_time_ms"], 2
            ),
        }


# Multi-tenant website monitoring storage.
def record_user_website_check(
    user_id, website_id, website_name, url,
    status_code, response_time_ms, available, error_message=None
):
    """Store a website check for its verified owner."""
    with get_connection() as connection:
        website = connection.execute("""
            SELECT id FROM monitored_websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id)).fetchone()

        if website is None:
            raise ValueError("Website does not belong to this user.")

        connection.execute("""
            INSERT INTO website_checks (
                website_name, url, checked_at, status_code,
                response_time_ms, available, error_message,
                user_id, website_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            website_name, url, datetime.now().isoformat(),
            status_code, response_time_ms,
            1 if available else 0, error_message,
            user_id, website_id
        ))


def record_user_website_observation(
    user_id,
    website_id,
    website_name,
    url,
    status_code,
    response_time_ms,
    available,
    error_type=None,
    error_message=None,
    ssl_expires_at=None,
    ssl_days_remaining=None,
    ssl_warning_days=14,
):
    """Persist one owned website observation and update its outage lifecycle."""
    now = datetime.now(timezone.utc).isoformat()
    incident_id = None

    with get_connection() as connection:
        website = connection.execute("""
            SELECT id FROM monitored_websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id)).fetchone()
        if website is None:
            raise ValueError("Website does not belong to this user.")

        state = connection.execute("""
            SELECT * FROM website_monitor_state
            WHERE website_id = ? AND user_id = ?
        """, (website_id, user_id)).fetchone()

        last_success_at = state["last_success_at"] if state else None
        downtime_started_at = state["downtime_started_at"] if state else None
        consecutive_failures = state["consecutive_failures"] if state else 0

        if available:
            last_success_at = now
            consecutive_failures = 0
            downtime_started_at = None
        else:
            consecutive_failures += 1
            downtime_started_at = downtime_started_at or now

        connection.execute("""
            INSERT INTO website_checks (
                website_name, url, checked_at, status_code,
                response_time_ms, available, error_message,
                user_id, website_id, error_type, ssl_expires_at,
                ssl_days_remaining
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            website_name, url, now, status_code, response_time_ms,
            int(available), error_message, user_id, website_id,
            error_type, ssl_expires_at, ssl_days_remaining,
        ))

        connection.execute("""
            INSERT INTO website_monitor_state (
                website_id, user_id, last_check_at, last_success_at,
                consecutive_failures, downtime_started_at, recovered_at,
                failure_type, ssl_expires_at, ssl_days_remaining
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(website_id) DO UPDATE SET
                user_id = excluded.user_id,
                last_check_at = excluded.last_check_at,
                last_success_at = excluded.last_success_at,
                consecutive_failures = excluded.consecutive_failures,
                downtime_started_at = excluded.downtime_started_at,
                recovered_at = excluded.recovered_at,
                failure_type = excluded.failure_type,
                ssl_expires_at = excluded.ssl_expires_at,
                ssl_days_remaining = excluded.ssl_days_remaining
        """, (
            website_id, user_id, now, last_success_at,
            consecutive_failures, downtime_started_at,
            now if available and state and state["downtime_started_at"] else None,
            error_type, ssl_expires_at, ssl_days_remaining,
        ))

        if available:
            connection.execute("""
                UPDATE monitored_websites
                SET monitoring_status = 'active'
                WHERE id = ? AND user_id = ?
            """, (website_id, user_id))

            open_incidents = connection.execute("""
                SELECT incident_id, evidence FROM incidents
                WHERE user_id = ? AND website_id = ? AND status = 'open'
                  AND source_key IS NULL
            """, (user_id, website_id)).fetchall()
            for incident in open_incidents:
                evidence = _decode_json_object(incident["evidence"])
                evidence["recovered_at"] = now
                evidence["downtime_seconds"] = max(
                    0,
                    int(
                        (
                            datetime.fromisoformat(now)
                            - datetime.fromisoformat(
                                evidence.get("first_detected_at", now)
                            )
                        ).total_seconds()
                    ),
                )
                connection.execute("""
                    UPDATE incidents
                    SET status = 'resolved', resolved_at = ?,
                        last_seen_at = ?, evidence = ?
                    WHERE incident_id = ? AND user_id = ? AND website_id = ?
                """, (
                    now, now, json.dumps(evidence, sort_keys=True),
                    incident["incident_id"], user_id, website_id,
                ))
        else:
            current = connection.execute("""
                SELECT incident_id, evidence FROM incidents
                WHERE user_id = ? AND website_id = ? AND status = 'open'
                  AND source_key IS NULL
                ORDER BY id DESC LIMIT 1
            """, (user_id, website_id)).fetchone()

            previous_evidence = (
                _decode_json_object(current["evidence"]) if current else {}
            )
            observations = previous_evidence.get("observations", [])
            if not isinstance(observations, list):
                observations = []
            observations.append({
                "observed_at": now,
                "failure_type": error_type or "website_failure",
                "http_status": status_code,
                "response_time_ms": response_time_ms,
                "message": error_message,
            })
            evidence = {
                **previous_evidence,
                "failure_type": error_type or "website_failure",
                "first_detected_at": (
                    previous_evidence.get("first_detected_at") or now
                ),
                "last_success_at": last_success_at,
                "downtime_started_at": downtime_started_at,
                "consecutive_failures": consecutive_failures,
                "ssl_expires_at": ssl_expires_at,
                "ssl_days_remaining": ssl_days_remaining,
                "observations": observations[-100:],
            }
            reason = error_message or f"Website returned HTTP {status_code}"

            if current:
                incident_id = current["incident_id"]
                connection.execute("""
                    UPDATE incidents
                    SET last_seen_at = ?, reasons = ?,
                        health_status = 'unhealthy',
                        website_status_code = ?,
                        website_response_time_ms = ?,
                        website_url = ?, evidence = ?
                    WHERE incident_id = ? AND user_id = ? AND website_id = ?
                """, (
                    now, reason, status_code, response_time_ms, url,
                    json.dumps(evidence, sort_keys=True),
                    incident_id, user_id, website_id,
                ))
            else:
                incident_id = (
                    f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-"
                    f"{uuid.uuid4().hex[:8]}"
                )
                connection.execute("""
                    INSERT INTO incidents (
                        incident_id, timestamp, application_name, detected,
                        reasons, cpu_percent, memory_percent, disk_percent,
                        health_status, status, last_seen_at, severity,
                        predicted_root_cause, confidence_percent,
                        website_status_code, website_response_time_ms,
                        website_url, user_id, website_id, evidence
                    )
                    VALUES (?, ?, ?, 1, ?, NULL, NULL, NULL,
                            'unhealthy', 'open', ?, 'High',
                            NULL, NULL, ?, ?, ?, ?, ?, ?)
                """, (
                    incident_id, now, f"Website: {website_name}", reason,
                    now, status_code, response_time_ms, url, user_id,
                    website_id, json.dumps(evidence, sort_keys=True),
                ))

        certificate_source = f"website:{website_id}:ssl_expiring"
        if (
            ssl_days_remaining is not None
            and ssl_days_remaining <= ssl_warning_days
        ):
            existing_certificate = connection.execute("""
                SELECT timestamp, evidence FROM incidents
                WHERE user_id = ? AND website_id = ? AND source_key = ?
                  AND status = 'open'
            """, (user_id, website_id, certificate_source)).fetchone()
            previous_certificate_evidence = (
                _decode_json_object(existing_certificate["evidence"])
                if existing_certificate else {}
            )
            certificate_observations = previous_certificate_evidence.get(
                "observations", []
            )
            if not isinstance(certificate_observations, list):
                certificate_observations = []
            certificate_observations.append({
                "observed_at": now,
                "ssl_expires_at": ssl_expires_at,
                "ssl_days_remaining": ssl_days_remaining,
            })
            certificate_evidence = json.dumps({
                **previous_certificate_evidence,
                "failure_type": "ssl_certificate_expiring",
                "first_detected_at": (
                    previous_certificate_evidence.get("first_detected_at")
                    or (existing_certificate["timestamp"] if existing_certificate else now)
                ),
                "observed_at": now,
                "ssl_expires_at": ssl_expires_at,
                "ssl_days_remaining": ssl_days_remaining,
                "observations": certificate_observations[-100:],
            }, sort_keys=True)
            certificate_incident_id = (
                f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-"
                f"{uuid.uuid4().hex[:8]}"
            )
            severity = "Critical" if ssl_days_remaining <= 0 else "Medium"
            connection.execute("""
                INSERT INTO incidents (
                    incident_id, timestamp, application_name, detected,
                    reasons, health_status, status, last_seen_at, severity,
                    predicted_root_cause, user_id, website_id, website_url,
                    source_key, evidence
                )
                VALUES (?, ?, ?, 1, ?, 'unhealthy', 'open', ?, ?,
                        NULL, ?, ?, ?, ?, ?)
                ON CONFLICT(source_key)
                    WHERE source_key IS NOT NULL AND status = 'open'
                DO UPDATE SET
                    last_seen_at = excluded.last_seen_at,
                    reasons = excluded.reasons,
                    severity = excluded.severity,
                    evidence = excluded.evidence
            """, (
                certificate_incident_id, now, f"Website: {website_name}",
                f"TLS certificate expires in {ssl_days_remaining} days",
                now, severity, user_id, website_id, url, certificate_source,
                certificate_evidence,
            ))
        elif ssl_days_remaining is not None:
            certificate_incident = connection.execute("""
                SELECT incident_id, timestamp, evidence FROM incidents
                WHERE user_id = ? AND website_id = ? AND source_key = ?
                  AND status = 'open'
            """, (user_id, website_id, certificate_source)).fetchone()
            if certificate_incident:
                certificate_evidence = _decode_json_object(
                    certificate_incident["evidence"]
                )
                certificate_evidence["recovered_at"] = now
                try:
                    certificate_evidence["downtime_seconds"] = max(
                        0,
                        int(
                            (
                                datetime.fromisoformat(now)
                                - datetime.fromisoformat(
                                    certificate_evidence.get(
                                        "first_detected_at",
                                        certificate_incident["timestamp"],
                                    )
                                )
                            ).total_seconds()
                        ),
                    )
                except (TypeError, ValueError):
                    certificate_evidence["downtime_seconds"] = None
                connection.execute("""
                    UPDATE incidents
                    SET status = 'resolved', resolved_at = ?, last_seen_at = ?,
                        evidence = ?
                    WHERE incident_id = ? AND user_id = ? AND website_id = ?
                """, (
                    now, now, json.dumps(certificate_evidence, sort_keys=True),
                    certificate_incident["incident_id"], user_id, website_id,
                ))

    return incident_id


def _decode_json_object(value):
    if not value:
        return {}
    try:
        decoded = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


def save_user_website_incident(
    user_id, website_id, website_name, url,
    status_code, response_time_ms, error_message=None
):
    """Create or update an open incident for one user's website."""
    now = datetime.now().isoformat()
    application_name = f"Website: {website_name}"
    reason = error_message or f"Website returned HTTP {status_code}"

    with get_connection() as connection:
        website = connection.execute("""
            SELECT id FROM monitored_websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id)).fetchone()

        if website is None:
            raise ValueError("Website does not belong to this user.")

        existing = connection.execute("""
            SELECT incident_id FROM incidents
            WHERE user_id = ? AND website_id = ?
              AND status = 'open'
            ORDER BY id DESC LIMIT 1
        """, (user_id, website_id)).fetchone()

        if existing:
            connection.execute("""
                UPDATE incidents
                SET last_seen_at = ?, reasons = ?,
                    health_status = 'unhealthy',
                    website_status_code = ?,
                    website_response_time_ms = ?,
                    website_url = ?
                WHERE incident_id = ?
                  AND user_id = ? AND website_id = ?
            """, (
                now, reason, status_code, response_time_ms,
                url, existing["incident_id"], user_id, website_id
            ))
            return existing["incident_id"]

        incident_id = (
            f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-"
            f"{uuid.uuid4().hex[:8]}"
        )

        connection.execute("""
            INSERT INTO incidents (
                incident_id, timestamp, application_name, detected,
                reasons, cpu_percent, memory_percent, disk_percent,
                health_status, status, last_seen_at, severity,
                predicted_root_cause, confidence_percent,
                website_status_code, website_response_time_ms,
                website_url, user_id, website_id
            )
            VALUES (?, ?, ?, 1, ?, NULL, NULL, NULL,
                    'unhealthy', 'open', ?, 'High',
                    'website_unavailable', NULL, ?, ?, ?, ?, ?)
        """, (
            incident_id, now, application_name, reason, now,
            status_code, response_time_ms, url, user_id, website_id
        ))

        return incident_id


def resolve_user_website_incidents(user_id, website_id):
    """Resolve open incidents for one user's website only."""
    now = datetime.now().isoformat()

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE incidents
            SET status = 'resolved', resolved_at = ?
            WHERE user_id = ? AND website_id = ?
              AND status = 'open'
        """, (now, user_id, website_id))

        return cursor.rowcount


def get_active_user_websites():
    """Retrieve enabled websites approved for active monitoring."""
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT
                w.id AS website_id,
                w.user_id,
                w.name,
                w.url,
                w.monitoring_status,
                w.expected_status_code,
                w.request_timeout_seconds AS timeout_seconds,
                w.check_interval_seconds,
                w.ssl_warning_days
            FROM monitored_websites AS w
            LEFT JOIN website_monitor_state AS state
                ON state.website_id = w.id AND state.user_id = w.user_id
            WHERE enabled = 1
              AND w.monitoring_status IN ('pending', 'active')
              AND (
                  state.last_check_at IS NULL
                  OR julianday('now') - julianday(state.last_check_at)
                     >= w.check_interval_seconds / 86400.0
              )
            ORDER BY w.id
        """).fetchall()

        return [dict(row) for row in rows]


def get_user_asset_overview(user_id, incident_limit=5):
    """Return user-scoped assets and recent incidents for the overview page."""
    with get_connection() as connection:
        website_rows = connection.execute("""
            SELECT
                w.id,
                w.name,
                'Website' AS asset_type,
                CASE
                    WHEN check_row.available = 1 THEN 'healthy'
                    WHEN check_row.available = 0 THEN 'unhealthy'
                    ELSE 'pending'
                END AS health_status,
                check_row.checked_at AS last_seen_at
            FROM monitored_websites w
            LEFT JOIN website_checks check_row
                ON check_row.id = (
                    SELECT MAX(latest.id)
                    FROM website_checks latest
                    WHERE latest.website_id = w.id AND latest.user_id = w.user_id
                )
            WHERE w.user_id = ? AND w.enabled = 1
        """, (user_id,)).fetchall()
        server_rows = connection.execute("""
            SELECT id, name, 'Server' AS asset_type,
                   CASE status
                       WHEN 'online' THEN 'healthy'
                       WHEN 'offline' THEN 'unhealthy'
                       ELSE 'pending'
                   END AS health_status,
                   last_heartbeat_at AS last_seen_at
            FROM remote_servers
            WHERE user_id = ?
        """, (user_id,)).fetchall()

        assets = [dict(row) for row in website_rows + server_rows]
        active_incident_row = connection.execute("""
            SELECT COUNT(*) AS count
            FROM incidents
            WHERE user_id = ? AND status = 'open'
        """, (user_id,)).fetchone()
        incident_rows = connection.execute("""
            SELECT incident_id, application_name, reasons, severity,
                   status, timestamp, last_seen_at
            FROM incidents
            WHERE user_id = ?
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
        """, (user_id, incident_limit)).fetchall()

    monitored = len(assets)
    observed = [
        asset for asset in assets
        if asset["health_status"] in ("healthy", "unhealthy")
    ]
    healthy = sum(asset["health_status"] == "healthy" for asset in assets)
    return {
        "assets": assets,
        "total_monitored_assets": monitored,
        "healthy_assets": healthy,
        "active_incidents": active_incident_row["count"],
        "availability_percent": (
            round(healthy * 100 / len(observed), 2) if observed else None
        ),
        "recent_incidents": [dict(row) for row in incident_rows],
    }


def update_user_website_status(user_id, website_id, status):
    """Update monitoring status for a website owned by the specified user."""
    if status not in ("pending", "active", "disabled"):
        raise ValueError("Invalid website monitoring status.")

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE monitored_websites
            SET monitoring_status = ?
            WHERE id = ? AND user_id = ?
        """, (status, website_id, user_id))

        return cursor.rowcount
