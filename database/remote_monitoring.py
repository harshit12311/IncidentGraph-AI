import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone

from database.storage import get_connection

RESOURCE_PRESSURE_THRESHOLDS = {
    "cpu_percent": 90,
    "memory_percent": 90,
    "disk_percent": 95,
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def initialize_remote_monitoring_schema():
    """Create remote monitoring tables and add server incident metadata."""
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS remote_servers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id),
                name TEXT NOT NULL,
                agent_token_hash TEXT NOT NULL UNIQUE,
                heartbeat_timeout_seconds INTEGER NOT NULL DEFAULT 90,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'online', 'offline')),
                created_at TEXT NOT NULL,
                last_heartbeat_at TEXT
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_remote_servers_user_id
            ON remote_servers(user_id)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS server_heartbeats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER NOT NULL REFERENCES remote_servers(id),
                received_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_server_heartbeats_server_received
            ON server_heartbeats(server_id, received_at)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS server_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER NOT NULL REFERENCES remote_servers(id),
                received_at TEXT NOT NULL,
                cpu_percent REAL NOT NULL,
                memory_percent REAL NOT NULL,
                disk_percent REAL NOT NULL,
                services_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            )
        """)
        metric_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(server_metrics)"
            ).fetchall()
        }
        if "metadata_json" not in metric_columns:
            connection.execute("""
                ALTER TABLE server_metrics
                ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'
            """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_server_metrics_server_received
            ON server_metrics(server_id, received_at)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS server_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER NOT NULL REFERENCES remote_servers(id),
                received_at TEXT NOT NULL,
                source_timestamp TEXT,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                event_id TEXT
            )
        """)
        log_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(server_logs)").fetchall()
        }
        if "event_id" not in log_columns:
            connection.execute("ALTER TABLE server_logs ADD COLUMN event_id TEXT")
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_server_logs_event_id
            ON server_logs(server_id, event_id)
            WHERE event_id IS NOT NULL
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_server_logs_server_received
            ON server_logs(server_id, received_at)
        """)

        incident_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }
        incident_migrations = (
            ("server_id", "INTEGER REFERENCES remote_servers(id)"),
            ("source_key", "TEXT"),
            ("evidence", "TEXT"),
        )
        for column, definition in incident_migrations:
            if column not in incident_columns:
                connection.execute(
                    f"ALTER TABLE incidents ADD COLUMN {column} {definition}"
                )

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_open_server_incident_source
            ON incidents(source_key)
            WHERE source_key IS NOT NULL AND status = 'open'
        """)


def hash_agent_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_remote_server(user_id, name, token_hash, heartbeat_timeout_seconds):
    now = utc_now()
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO remote_servers (
                user_id, name, agent_token_hash,
                heartbeat_timeout_seconds, created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, name, token_hash, heartbeat_timeout_seconds, now))
        server_id = cursor.lastrowid

    return get_owned_server(user_id, server_id)


def get_owned_server(user_id, server_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, user_id, name, heartbeat_timeout_seconds,
                   status, created_at, last_heartbeat_at
            FROM remote_servers
            WHERE id = ? AND user_id = ?
        """, (server_id, user_id)).fetchone()
        return dict(row) if row else None


def list_owned_servers(user_id):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, name, heartbeat_timeout_seconds, status,
                   created_at, last_heartbeat_at,
                   (
                       SELECT cpu_percent FROM server_metrics m
                       WHERE m.server_id = remote_servers.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS cpu_percent,
                   (
                       SELECT memory_percent FROM server_metrics m
                       WHERE m.server_id = remote_servers.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS memory_percent,
                   (
                       SELECT disk_percent FROM server_metrics m
                       WHERE m.server_id = remote_servers.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS disk_percent
            FROM remote_servers
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()
        return [dict(row) for row in rows]


def rotate_owned_server_token(user_id, server_id, token_hash):
    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE remote_servers
            SET agent_token_hash = ?
            WHERE id = ? AND user_id = ?
        """, (token_hash, server_id, user_id))
        return cursor.rowcount == 1


def authenticate_server_agent(server_id, token):
    token_hash = hash_agent_token(token)
    with get_connection() as connection:
        row = connection.execute("""
            SELECT remote_servers.id, remote_servers.user_id, remote_servers.name,
                   remote_servers.heartbeat_timeout_seconds, remote_servers.status,
                   remote_servers.created_at, remote_servers.last_heartbeat_at,
                   remote_servers.agent_token_hash
            FROM remote_servers
            JOIN users ON users.id = remote_servers.user_id
            WHERE remote_servers.id = ?
              AND users.is_active = 1
        """, (server_id,)).fetchone()

    if row is None or not hmac.compare_digest(row["agent_token_hash"], token_hash):
        return None

    return dict(row)


def record_server_heartbeat(server_id, received_at=None):
    received_at = received_at or utc_now()
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO server_heartbeats (server_id, received_at)
            VALUES (?, ?)
        """, (server_id, received_at))
        connection.execute("""
            UPDATE remote_servers
            SET last_heartbeat_at = ?, status = 'online'
            WHERE id = ?
        """, (received_at, server_id))


def record_server_metrics(server_id, metrics, received_at=None):
    received_at = received_at or utc_now()
    services = [service.model_dump() for service in metrics.services]
    metadata = {
        "network_rx_bytes": metrics.network_rx_bytes,
        "network_tx_bytes": metrics.network_tx_bytes,
        "uptime_seconds": metrics.uptime_seconds,
        "os_name": metrics.os_name,
        "os_version": metrics.os_version,
        "hostname": metrics.hostname,
        "applications": [
            application.model_dump()
            for application in metrics.applications
        ],
    }
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO server_metrics (
                server_id, received_at, cpu_percent, memory_percent,
                disk_percent, services_json, metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            server_id,
            received_at,
            metrics.cpu_percent,
            metrics.memory_percent,
            metrics.disk_percent,
            json.dumps(services),
            json.dumps(metadata),
        ))
        connection.execute("""
            INSERT INTO server_heartbeats (server_id, received_at)
            VALUES (?, ?)
        """, (server_id, received_at))
        connection.execute("""
            UPDATE remote_servers
            SET last_heartbeat_at = ?, status = 'online'
            WHERE id = ?
        """, (received_at, server_id))


def record_server_logs(server_id, entries, received_at=None):
    received_at = received_at or utc_now()
    with get_connection() as connection:
        cursor = connection.executemany("""
            INSERT OR IGNORE INTO server_logs (
                server_id, received_at, source_timestamp, level, message, event_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, [
            (
                server_id,
                received_at,
                entry.timestamp.isoformat() if entry.timestamp else None,
                entry.level,
                entry.message,
                entry.event_id,
            )
            for entry in entries
        ])
    return cursor.rowcount


def _upsert_server_incident(
    server, source_key, application_name, reason, severity, evidence, now
):
    with get_connection() as connection:
        existing = connection.execute("""
            SELECT incident_id, timestamp, evidence FROM incidents
            WHERE source_key = ? AND status = 'open'
        """, (source_key,)).fetchone()

    previous_evidence = {}
    if existing and existing["evidence"]:
        try:
            previous_evidence = json.loads(existing["evidence"])
        except (json.JSONDecodeError, TypeError):
            previous_evidence = {}
    if not isinstance(previous_evidence, dict):
        previous_evidence = {}
    observations = previous_evidence.get("observations", [])
    if not isinstance(observations, list):
        observations = []
    observations.append(evidence)
    evidence = {
        **previous_evidence,
        **evidence,
        "first_detected_at": (
            previous_evidence.get("first_detected_at")
            or (existing["timestamp"] if existing else now)
        ),
        "observations": observations[-100:],
    }
    evidence_json = json.dumps(evidence, sort_keys=True)
    incident_id = (
        f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-"
        f"{uuid.uuid4().hex[:8]}"
    )
    with get_connection() as connection:
        connection.execute("""
            INSERT INTO incidents (
                incident_id, timestamp, application_name, detected,
                reasons, health_status, status, last_seen_at, severity,
                predicted_root_cause, user_id, server_id, source_key, evidence
            )
            VALUES (?, ?, ?, 1, ?, 'unhealthy', 'open', ?, ?, NULL, ?, ?, ?, ?)
            ON CONFLICT(source_key)
                WHERE source_key IS NOT NULL AND status = 'open'
            DO UPDATE SET
                last_seen_at = excluded.last_seen_at,
                reasons = excluded.reasons,
                severity = excluded.severity,
                evidence = excluded.evidence
        """, (
            incident_id,
            now,
            application_name,
            reason,
            now,
            severity,
            server["user_id"],
            server["id"],
            source_key,
            evidence_json,
        ))
        row = connection.execute("""
            SELECT incident_id FROM incidents
            WHERE source_key = ? AND status = 'open'
        """, (source_key,)).fetchone()
        return row["incident_id"]


def _resolve_server_incident(server_id, source_key, now):
    with get_connection() as connection:
        incident = connection.execute("""
            SELECT incident_id, timestamp, evidence FROM incidents
            WHERE server_id = ? AND source_key = ? AND status = 'open'
        """, (server_id, source_key)).fetchone()
        if incident is None:
            return 0
        try:
            evidence = json.loads(incident["evidence"] or "{}")
        except (json.JSONDecodeError, TypeError):
            evidence = {}
        if not isinstance(evidence, dict):
            evidence = {}
        first_detected = evidence.get("first_detected_at") or incident["timestamp"]
        try:
            downtime_seconds = max(
                0,
                int(
                    (
                        datetime.fromisoformat(now)
                        - datetime.fromisoformat(first_detected)
                    ).total_seconds()
                ),
            )
        except (TypeError, ValueError):
            downtime_seconds = None
        evidence.update({
            "recovered_at": now,
            "downtime_seconds": downtime_seconds,
        })
        cursor = connection.execute("""
            UPDATE incidents
            SET status = 'resolved', resolved_at = ?, last_seen_at = ?,
                evidence = ?
            WHERE server_id = ? AND source_key = ? AND status = 'open'
        """, (
            now, now, json.dumps(evidence, sort_keys=True),
            server_id, source_key,
        ))
        return cursor.rowcount


def _recent_server_logs(server_id, limit=10):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT source_timestamp, received_at, level, message
            FROM server_logs
            WHERE server_id = ? AND level IN ('WARNING', 'ERROR', 'CRITICAL')
            ORDER BY id DESC
            LIMIT ?
        """, (server_id, limit)).fetchall()
    return [dict(row) for row in rows]


def detect_server_failures(now=None):
    """Record stale-heartbeat and currently stopped-service incidents."""
    now = now or utc_now()
    current_time = datetime.fromisoformat(now)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    with get_connection() as connection:
        servers = connection.execute("""
            SELECT s.*,
                   (
                       SELECT services_json FROM server_metrics m
                       WHERE m.server_id = s.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS latest_services_json,
                   (
                       SELECT received_at FROM server_metrics m
                       WHERE m.server_id = s.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS latest_metrics_received_at,
                   (
                       SELECT metadata_json FROM server_metrics m
                       WHERE m.server_id = s.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS latest_metadata_json,
                   (
                       SELECT cpu_percent FROM server_metrics m
                       WHERE m.server_id = s.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS latest_cpu_percent,
                   (
                       SELECT memory_percent FROM server_metrics m
                       WHERE m.server_id = s.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS latest_memory_percent,
                   (
                       SELECT disk_percent FROM server_metrics m
                       WHERE m.server_id = s.id
                       ORDER BY m.id DESC LIMIT 1
                   ) AS latest_disk_percent
            FROM remote_servers s
            JOIN users u ON u.id = s.user_id
            WHERE u.is_active = 1
        """).fetchall()

    for row in servers:
        server = dict(row)
        metadata = {}
        if server["latest_metadata_json"]:
            try:
                metadata = json.loads(server["latest_metadata_json"])
            except (json.JSONDecodeError, TypeError):
                metadata = {}
        recent_logs = _recent_server_logs(server["id"])
        metric_evidence = {
            "cpu_percent": server["latest_cpu_percent"],
            "memory_percent": server["latest_memory_percent"],
            "disk_percent": server["latest_disk_percent"],
            "network_rx_bytes": metadata.get("network_rx_bytes"),
            "network_tx_bytes": metadata.get("network_tx_bytes"),
            "uptime_seconds": metadata.get("uptime_seconds"),
            "os_name": metadata.get("os_name"),
            "os_version": metadata.get("os_version"),
            "hostname": metadata.get("hostname"),
        }
        last_seen = server["last_heartbeat_at"] or server["created_at"]
        last_seen_time = datetime.fromisoformat(last_seen)
        if last_seen_time.tzinfo is None:
            last_seen_time = last_seen_time.replace(tzinfo=timezone.utc)
        elapsed = (current_time - last_seen_time).total_seconds()
        heartbeat_key = f"server:{server['id']}:heartbeat_missing"

        if elapsed > server["heartbeat_timeout_seconds"]:
            evidence = {
                "detected_at": now,
                "failure_type": "host_unreachable",
                "last_heartbeat_at": server["last_heartbeat_at"],
                "heartbeat_timeout_seconds": server["heartbeat_timeout_seconds"],
                "last_metrics_received_at": server["latest_metrics_received_at"],
                "metrics": metric_evidence,
                "recent_log_evidence": recent_logs,
            }
            _upsert_server_incident(
                server=server,
                source_key=heartbeat_key,
                application_name=f"Server: {server['name']}",
                reason=(
                    f"No heartbeat received for {int(elapsed)} seconds "
                    f"(timeout {server['heartbeat_timeout_seconds']} seconds)"
                ),
                severity="Critical",
                evidence=evidence,
                now=now,
            )
            with get_connection() as connection:
                connection.execute(
                    "UPDATE remote_servers SET status = 'offline' WHERE id = ?",
                    (server["id"],),
                )
        else:
            _resolve_server_incident(server["id"], heartbeat_key, now)
            with get_connection() as connection:
                connection.execute("""
                    UPDATE remote_servers
                    SET status = CASE
                        WHEN last_heartbeat_at IS NULL THEN 'pending'
                        ELSE 'online'
                    END
                    WHERE id = ?
                """, (server["id"],))

        latest_services = server["latest_services_json"]
        reported_services = (
            json.loads(latest_services) if latest_services else []
        )
        for service in reported_services:
            service_name = service["name"]
            service_key = (
                f"server:{server['id']}:service:{service_name.casefold()}"
            )
            if service["running"]:
                _resolve_server_incident(server["id"], service_key, now)
                continue

            evidence = {
                "detected_at": now,
                "failure_type": "service_stopped",
                "service_name": service_name,
                "running": False,
                "metrics_received_at": server["latest_metrics_received_at"],
                "metrics": metric_evidence,
                "recent_log_evidence": recent_logs,
            }
            _upsert_server_incident(
                server=server,
                source_key=service_key,
                application_name=f"Server service: {server['name']}/{service_name}",
                reason=f"Service '{service_name}' is stopped",
                severity="High",
                evidence=evidence,
                now=now,
            )

        for application in metadata.get("applications", []):
            application_name = application["name"]
            application_key = (
                f"server:{server['id']}:application:"
                f"{application_name.casefold()}"
            )
            if application["healthy"]:
                _resolve_server_incident(server["id"], application_key, now)
                continue

            evidence = {
                "detected_at": now,
                "failure_type": (
                    application.get("error_type") or "application_error"
                ),
                "application_name": application_name,
                "healthy": False,
                "status_code": application.get("status_code"),
                "response_time_ms": application.get("response_time_ms"),
                "message": application.get("message"),
                "metrics_received_at": server["latest_metrics_received_at"],
                "metrics": metric_evidence,
                "recent_log_evidence": recent_logs,
            }
            _upsert_server_incident(
                server=server,
                source_key=application_key,
                application_name=(
                    f"Server application: {server['name']}/{application_name}"
                ),
                reason=(
                    application.get("message")
                    or f"Application check '{application_name}' failed"
                ),
                severity="High",
                evidence=evidence,
                now=now,
            )

        pressured_resources = [
            {
                "metric": field.removesuffix("_percent"),
                "value": server[f"latest_{field}"],
                "threshold": threshold,
            }
            for field, threshold in RESOURCE_PRESSURE_THRESHOLDS.items()
            if (
                server[f"latest_{field}"] is not None
                and server[f"latest_{field}"] >= threshold
            )
        ]
        resource_key = f"server:{server['id']}:resource_pressure"
        if pressured_resources:
            evidence = {
                "detected_at": now,
                "failure_type": "resource_pressure",
                "pressured_resources": pressured_resources,
                "metrics": metric_evidence,
                "recent_log_evidence": recent_logs,
            }
            reason = "Resource pressure: " + ", ".join(
                f"{item['metric']} {item['value']}%"
                for item in pressured_resources
            )
            _upsert_server_incident(
                server=server,
                source_key=resource_key,
                application_name=f"Server resource pressure: {server['name']}",
                reason=reason,
                severity="High",
                evidence=evidence,
                now=now,
            )
        else:
            _resolve_server_incident(server["id"], resource_key, now)

        # A service omitted from the latest sample is not interpreted as recovered.
