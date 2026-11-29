import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.auth import create_session_token, hash_session_token
from backend.main import app
from database import storage
from database.auth_storage import create_session, create_user
from database.auth_schema import (
    initialize_auth_schema,
    initialize_ownership_schema,
)
from database.remote_monitoring import (
    detect_server_failures,
    initialize_remote_monitoring_schema,
)
from database.storage import get_connection


class RemoteMonitoringTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temporary_directory.name) / "incidents.db"
        self.database_file_patch = patch.object(
            storage, "DATABASE_FILE", database_path
        )
        self.database_file_patch.start()
        storage.initialize_database()
        initialize_auth_schema()
        initialize_ownership_schema()
        initialize_remote_monitoring_schema()

        self.client = TestClient(app)
        self.client.__enter__()
        self.user_id = self._create_authenticated_user(
            self.client, "owner@example.test"
        )

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.database_file_patch.stop()
        self.temporary_directory.cleanup()

    def _create_authenticated_user(self, client, email):
        user_id = create_user(email, "test-password-hash")
        token = create_session_token()
        create_session(user_id, hash_session_token(token))
        client.cookies.set("incidentgraph_session", token)
        return user_id

    def _register_server(self, client=None, name="Test server", timeout=90):
        client = client or self.client
        response = client.post(
            "/servers",
            json={
                "name": name,
                "heartbeat_timeout_seconds": timeout,
            },
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def _register_website(self, user_id=None, name="Example site", interval=300):
        user_id = user_id or self.user_id
        with get_connection() as connection:
            cursor = connection.execute("""
                INSERT INTO monitored_websites (
                    user_id, name, url, ownership_confirmed,
                    monitoring_status, enabled, check_interval_seconds,
                    created_at
                )
                VALUES (?, ?, 'https://8.8.8.8', 1, 'pending', 1, ?, ?)
            """, (
                user_id, name, interval, datetime.now(timezone.utc).isoformat(),
            ))
            return cursor.lastrowid

    def test_registration_requires_user_authentication_and_stores_only_token_hash(self):
        unauthenticated = TestClient(app)
        try:
            response = unauthenticated.post(
                "/servers", json={"name": "Server"}
            )
            self.assertEqual(response.status_code, 401)
        finally:
            unauthenticated.close()

        registration = self.client.post(
            "/servers", json={"name": "Token cache test"}
        )
        self.assertEqual(registration.status_code, 201)
        self.assertEqual(registration.headers["cache-control"], "no-store")
        registered = registration.json()
        agent_token = registered["agent_token"]

        with get_connection() as connection:
            row = connection.execute(
                "SELECT agent_token_hash FROM remote_servers WHERE id = ?",
                (registered["server"]["id"],),
            ).fetchone()

        self.assertEqual(
            row["agent_token_hash"],
            hashlib.sha256(agent_token.encode("utf-8")).hexdigest(),
        )
        self.assertNotEqual(row["agent_token_hash"], agent_token)
        listed = self.client.get("/servers").json()["servers"][0]
        self.assertNotIn("agent_token", listed)
        self.assertNotIn("agent_token_hash", listed)

    def test_server_ownership_is_enforced(self):
        registered = self._register_server()
        server_id = registered["server"]["id"]
        now = datetime.now(timezone.utc)
        with get_connection() as connection:
            connection.execute(
                "UPDATE remote_servers SET last_heartbeat_at = ? WHERE id = ?",
                ((now - timedelta(minutes=5)).isoformat(), server_id),
            )
        detect_server_failures(now=now.isoformat())
        owner_incident = self.client.get("/incidents").json()["incidents"][0]

        other_client = TestClient(app)
        self._create_authenticated_user(other_client, "other@example.test")

        try:
            response = other_client.get("/servers")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["servers"], [])

            incident_response = other_client.get("/incidents")
            self.assertEqual(incident_response.status_code, 200)
            self.assertEqual(incident_response.json()["incidents"], [])
            hidden_incident = other_client.get(
                f"/incidents/{owner_incident['incident_id']}"
            )
            self.assertEqual(hidden_incident.status_code, 404)

            visible_incident = self.client.get(
                f"/incidents/{owner_incident['incident_id']}"
            )
            self.assertEqual(visible_incident.status_code, 200)
            self.assertIsInstance(visible_incident.json()["evidence"], dict)
        finally:
            other_client.close()

    def test_owner_can_rotate_token_but_other_users_cannot(self):
        registered = self._register_server()
        server_id = registered["server"]["id"]
        unauthenticated = TestClient(app)
        try:
            no_session = unauthenticated.post(
                f"/servers/{server_id}/rotate-token"
            )
            self.assertEqual(no_session.status_code, 401)
        finally:
            unauthenticated.close()

        other_client = TestClient(app)
        self._create_authenticated_user(other_client, "other@example.test")
        try:
            denied = other_client.post(f"/servers/{server_id}/rotate-token")
            self.assertEqual(denied.status_code, 404)

            rotated = self.client.post(f"/servers/{server_id}/rotate-token")
            self.assertEqual(rotated.status_code, 200, rotated.text)
            self.assertEqual(rotated.headers["cache-control"], "no-store")
            new_token = rotated.json()["agent_token"]

            with get_connection() as connection:
                token_hash = connection.execute(
                    "SELECT agent_token_hash FROM remote_servers WHERE id = ?",
                    (server_id,),
                ).fetchone()["agent_token_hash"]
            self.assertEqual(
                token_hash,
                hashlib.sha256(new_token.encode("utf-8")).hexdigest(),
            )
            self.assertNotEqual(token_hash, new_token)
            self.assertNotEqual(new_token, registered["agent_token"])
            listed_server = self.client.get("/servers").json()["servers"][0]
            self.assertNotIn("agent_token", listed_server)
            self.assertNotIn("agent_token_hash", listed_server)

            old_token_response = self.client.post(
                f"/servers/agent/{server_id}/heartbeat",
                headers={"Authorization": f"Bearer {registered['agent_token']}"},
            )
            new_token_response = self.client.post(
                f"/servers/agent/{server_id}/heartbeat",
                headers={"Authorization": f"Bearer {new_token}"},
            )
            self.assertEqual(old_token_response.status_code, 401)
            self.assertEqual(new_token_response.status_code, 200)
        finally:
            other_client.close()

    def test_heartbeat_requires_agent_token_and_updates_last_seen(self):
        registered = self._register_server()
        server_id = registered["server"]["id"]
        url = f"/servers/agent/{server_id}/heartbeat"

        self.assertEqual(self.client.post(url).status_code, 401)
        invalid = self.client.post(
            url, headers={"Authorization": "Bearer incorrect-token"}
        )
        self.assertEqual(invalid.status_code, 401)

        response = self.client.post(
            url,
            headers={"Authorization": f"Bearer {registered['agent_token']}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["accepted"])

        with get_connection() as connection:
            row = connection.execute(
                "SELECT last_heartbeat_at, status FROM remote_servers WHERE id = ?",
                (server_id,),
            ).fetchone()
            count = connection.execute(
                "SELECT COUNT(*) FROM server_heartbeats WHERE server_id = ?",
                (server_id,),
            ).fetchone()[0]
        self.assertIsNotNone(row["last_heartbeat_at"])
        self.assertEqual(row["status"], "online")
        self.assertEqual(count, 1)

    def test_heartbeat_recovery_resolves_missing_heartbeat_incident(self):
        registered = self._register_server(timeout=10)
        server_id = registered["server"]["id"]
        now = datetime.now(timezone.utc)
        with get_connection() as connection:
            connection.execute(
                "UPDATE remote_servers SET last_heartbeat_at = ? WHERE id = ?",
                ((now - timedelta(seconds=30)).isoformat(), server_id),
            )
        detect_server_failures(now=now.isoformat())

        recovered = self.client.post(
            f"/servers/agent/{server_id}/heartbeat",
            headers={"Authorization": f"Bearer {registered['agent_token']}"},
        )
        self.assertEqual(recovered.status_code, 200, recovered.text)

        with get_connection() as connection:
            incident = connection.execute(
                "SELECT status, resolved_at FROM incidents WHERE server_id = ?",
                (server_id,),
            ).fetchone()
            status = connection.execute(
                "SELECT status FROM remote_servers WHERE id = ?",
                (server_id,),
            ).fetchone()["status"]
        self.assertEqual(incident["status"], "resolved")
        self.assertIsNotNone(incident["resolved_at"])
        self.assertEqual(status, "online")

    def test_inactive_owner_token_cannot_continue_ingesting(self):
        registered = self._register_server()
        now = datetime.now(timezone.utc)
        with get_connection() as connection:
            connection.execute(
                "UPDATE users SET is_active = 0 WHERE id = ?",
                (self.user_id,),
            )
            connection.execute(
                "UPDATE remote_servers SET last_heartbeat_at = ? WHERE id = ?",
                ((now - timedelta(minutes=5)).isoformat(), registered["server"]["id"]),
            )

        response = self.client.post(
            f"/servers/agent/{registered['server']['id']}/heartbeat",
            headers={"Authorization": f"Bearer {registered['agent_token']}"},
        )
        self.assertEqual(response.status_code, 401)
        detect_server_failures(now=now.isoformat())
        with get_connection() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM incidents WHERE server_id = ?",
                (registered["server"]["id"],),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_public_website_registration_remains_available(self):
        response = self.client.post(
            "/websites",
            json={
                "name": "Existing website",
                "url": "https://8.8.8.8",
                "responsible_use_confirmed": True,
            },
        )
        self.assertEqual(response.status_code, 201, response.text)

        websites = self.client.get("/websites")
        self.assertEqual(websites.status_code, 200)
        self.assertEqual(websites.json()["count"], 1)

    def test_website_failures_are_typed_deduplicated_and_recover_with_downtime(self):
        website_id = self._register_website()
        common = {
            "user_id": self.user_id,
            "website_id": website_id,
            "website_name": "Example site",
            "url": "https://8.8.8.8",
            "status_code": None,
            "response_time_ms": 8.5,
            "available": False,
            "error_type": "dns_failure",
            "error_message": "Website DNS lookup failed.",
        }
        incident_id = storage.record_user_website_observation(**common)
        storage.record_user_website_observation(**common)

        with get_connection() as connection:
            state = connection.execute(
                "SELECT * FROM website_monitor_state WHERE website_id = ?",
                (website_id,),
            ).fetchone()
            incidents = connection.execute(
                "SELECT * FROM incidents WHERE website_id = ?",
                (website_id,),
            ).fetchall()
        self.assertEqual(state["consecutive_failures"], 2)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["incident_id"], incident_id)
        self.assertEqual(
            json.loads(incidents[0]["evidence"])["failure_type"],
            "dns_failure",
        )
        self.assertEqual(
            len(json.loads(incidents[0]["evidence"])["observations"]), 2
        )

        storage.record_user_website_observation(
            **{
                **common,
                "status_code": 200,
                "response_time_ms": 45,
                "available": True,
                "error_type": None,
                "error_message": None,
            }
        )
        with get_connection() as connection:
            recovered = connection.execute(
                "SELECT status, resolved_at, evidence FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            state = connection.execute(
                "SELECT consecutive_failures, last_success_at, recovered_at "
                "FROM website_monitor_state WHERE website_id = ?",
                (website_id,),
            ).fetchone()
        self.assertEqual(recovered["status"], "resolved")
        self.assertIsNotNone(recovered["resolved_at"])
        self.assertIsNotNone(json.loads(recovered["evidence"])["downtime_seconds"])
        self.assertEqual(state["consecutive_failures"], 0)
        self.assertIsNotNone(state["last_success_at"])
        self.assertIsNotNone(state["recovered_at"])

    def test_website_check_interval_and_ssl_expiry_alert(self):
        website_id = self._register_website(interval=600)
        self.assertIn(
            website_id,
            [website["website_id"] for website in storage.get_active_user_websites()],
        )
        storage.record_user_website_observation(
            user_id=self.user_id,
            website_id=website_id,
            website_name="Example site",
            url="https://8.8.8.8",
            status_code=200,
            response_time_ms=12,
            available=True,
            ssl_expires_at="2030-01-01T00:00:00+00:00",
            ssl_days_remaining=3,
            ssl_warning_days=14,
        )
        self.assertNotIn(
            website_id,
            [website["website_id"] for website in storage.get_active_user_websites()],
        )
        with get_connection() as connection:
            incident = connection.execute(
                "SELECT source_key, evidence FROM incidents WHERE website_id = ?",
                (website_id,),
            ).fetchone()
        self.assertEqual(
            incident["source_key"], f"website:{website_id}:ssl_expiring"
        )
        self.assertEqual(
            json.loads(incident["evidence"])["failure_type"],
            "ssl_certificate_expiring",
        )
        storage.record_user_website_observation(
            user_id=self.user_id,
            website_id=website_id,
            website_name="Example site",
            url="https://8.8.8.8",
            status_code=200,
            response_time_ms=12,
            available=True,
            ssl_expires_at="2030-02-01T00:00:00+00:00",
            ssl_days_remaining=30,
            ssl_warning_days=14,
        )
        with get_connection() as connection:
            recovered = connection.execute(
                "SELECT status, evidence FROM incidents WHERE source_key = ?",
                (f"website:{website_id}:ssl_expiring",),
            ).fetchone()
        self.assertEqual(recovered["status"], "resolved")
        self.assertIsNotNone(json.loads(recovered["evidence"])["recovered_at"])

    def test_overview_returns_only_owned_assets_and_current_availability(self):
        website_id = self._register_website(name="Owner site")
        storage.record_user_website_observation(
            user_id=self.user_id,
            website_id=website_id,
            website_name="Owner site",
            url="https://8.8.8.8",
            status_code=200,
            response_time_ms=10,
            available=True,
        )
        self._register_server(name="Owner server")
        other_user_id = create_user("other-assets@example.test", "existing-hash")
        self._register_website(user_id=other_user_id, name="Private other site")

        response = self.client.get("/overview")
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual(result["total_monitored_assets"], 2)
        self.assertEqual(result["healthy_assets"], 1)
        self.assertEqual(result["availability_percent"], 100)
        self.assertEqual(
            {asset["name"] for asset in result["assets"]},
            {"Owner site", "Owner server"},
        )

    def test_application_health_failure_creates_evidence_with_host_metrics(self):
        registered = self._register_server()
        response = self.client.post(
            f"/servers/agent/{registered['server']['id']}/metrics",
            headers={"Authorization": f"Bearer {registered['agent_token']}"},
            json={
                "cpu_percent": 55,
                "memory_percent": 61,
                "disk_percent": 72,
                "uptime_seconds": 5000,
                "os_name": "Linux",
                "hostname": "test-host",
                "network_rx_bytes": 1000,
                "applications": [{
                    "name": "Payments API",
                    "healthy": False,
                    "status_code": 503,
                    "response_time_ms": 300,
                    "message": "Unexpected HTTP status 503",
                    "error_type": "http_failure",
                }],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        with get_connection() as connection:
            incident = connection.execute(
                "SELECT reasons, evidence FROM incidents WHERE server_id = ?",
                (registered["server"]["id"],),
            ).fetchone()
        evidence = json.loads(incident["evidence"])
        self.assertIn("503", incident["reasons"])
        self.assertEqual(evidence["failure_type"], "http_failure")
        self.assertEqual(evidence["metrics"]["cpu_percent"], 55)
        self.assertEqual(evidence["metrics"]["os_name"], "Linux")

    def test_resource_pressure_incident_is_deduplicated_and_recovers(self):
        registered = self._register_server()
        url = f"/servers/agent/{registered['server']['id']}/metrics"
        headers = {"Authorization": f"Bearer {registered['agent_token']}"}
        high = {
            "cpu_percent": 94,
            "memory_percent": 45,
            "disk_percent": 80,
        }
        self.assertEqual(
            self.client.post(url, headers=headers, json=high).status_code, 200
        )
        self.assertEqual(
            self.client.post(url, headers=headers, json=high).status_code, 200
        )
        with get_connection() as connection:
            incident = connection.execute(
                "SELECT incident_id, evidence FROM incidents "
                "WHERE server_id = ? AND source_key LIKE '%resource_pressure'",
                (registered["server"]["id"],),
            ).fetchone()
            count = connection.execute(
                "SELECT COUNT(*) FROM incidents WHERE server_id = ? "
                "AND source_key LIKE '%resource_pressure'",
                (registered["server"]["id"],),
            ).fetchone()[0]
        self.assertEqual(count, 1)
        evidence = json.loads(incident["evidence"])
        self.assertEqual(evidence["failure_type"], "resource_pressure")
        self.assertEqual(evidence["pressured_resources"][0]["metric"], "cpu")

        recovered = self.client.post(
            url,
            headers=headers,
            json={
                "cpu_percent": 20,
                "memory_percent": 45,
                "disk_percent": 80,
            },
        )
        self.assertEqual(recovered.status_code, 200, recovered.text)
        with get_connection() as connection:
            resolved = connection.execute(
                "SELECT status, evidence FROM incidents WHERE incident_id = ?",
                (incident["incident_id"],),
            ).fetchone()
        self.assertEqual(resolved["status"], "resolved")
        self.assertIsNotNone(json.loads(resolved["evidence"])["recovered_at"])

    def test_agent_api_is_documented_with_bearer_auth_and_bounded_logs(self):
        response = self.client.get("/openapi.json")
        self.assertEqual(response.status_code, 200)
        schema = response.json()

        heartbeat = schema["paths"]["/servers/agent/{server_id}/heartbeat"]["post"]
        log_ingestion = schema["paths"]["/servers/agent/{server_id}/logs"]["post"]
        self.assertTrue(heartbeat["security"])
        self.assertEqual(
            log_ingestion["requestBody"]["content"]["application/json"]["schema"]
            ["properties"]["entries"]["maxItems"],
            100,
        )

    def test_schema_migration_preserves_existing_incidents_and_websites(self):
        legacy_path = Path(self.temporary_directory.name) / "legacy.db"
        with patch.object(storage, "DATABASE_FILE", legacy_path):
            storage.initialize_database()
            initialize_auth_schema()
            initialize_ownership_schema()
            user_id = create_user("legacy@example.test", "existing-hash")

            with get_connection() as connection:
                connection.execute("""
                    INSERT INTO incidents (
                        incident_id, timestamp, application_name, detected,
                        reasons, health_status, user_id
                    )
                    VALUES (
                        'INC-LEGACY', '2025-01-01T00:00:00+00:00',
                        'Legacy app', 1, 'Existing issue', 'unhealthy', ?
                    )
                """, (user_id,))
                connection.execute("""
                    INSERT INTO monitored_websites (
                        user_id, name, url, created_at
                    )
                    VALUES (?, 'Legacy site', 'https://8.8.8.8', '2025-01-01')
                """, (user_id,))

            initialize_remote_monitoring_schema()
            initialize_remote_monitoring_schema()
            with get_connection() as connection:
                incident = connection.execute(
                    "SELECT incident_id, reasons FROM incidents"
                ).fetchone()
                website_count = connection.execute(
                    "SELECT COUNT(*) FROM monitored_websites"
                ).fetchone()[0]
                columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(incidents)"
                    ).fetchall()
                }

        self.assertEqual(incident["incident_id"], "INC-LEGACY")
        self.assertEqual(incident["reasons"], "Existing issue")
        self.assertEqual(website_count, 1)
        self.assertTrue({"server_id", "source_key", "evidence"} <= columns)

    def test_missing_heartbeat_creates_one_owned_incident_with_evidence(self):
        registered = self._register_server(timeout=10)
        server_id = registered["server"]["id"]
        now = datetime.now(timezone.utc)
        last_seen = (now - timedelta(seconds=30)).isoformat()
        with get_connection() as connection:
            connection.execute(
                "UPDATE remote_servers SET last_heartbeat_at = ? WHERE id = ?",
                (last_seen, server_id),
            )

        detect_server_failures(now=now.isoformat())
        detect_server_failures(now=now.isoformat())

        with get_connection() as connection:
            incidents = connection.execute("""
                SELECT incident_id, timestamp, evidence, status
                FROM incidents WHERE server_id = ?
            """, (server_id,)).fetchall()
            status = connection.execute(
                "SELECT status FROM remote_servers WHERE id = ?",
                (server_id,),
            ).fetchone()["status"]

        self.assertEqual(len(incidents), 1)
        self.assertEqual(status, "offline")
        evidence = json.loads(incidents[0]["evidence"])
        self.assertEqual(evidence["last_heartbeat_at"], last_seen)
        self.assertEqual(evidence["heartbeat_timeout_seconds"], 10)
        self.assertIsNotNone(incidents[0]["timestamp"])
        self.assertEqual(incidents[0]["status"], "open")

    def test_stopped_service_creates_and_recovery_resolves_incident(self):
        registered = self._register_server()
        server_id = registered["server"]["id"]
        headers = {"Authorization": f"Bearer {registered['agent_token']}"}
        url = f"/servers/agent/{server_id}/metrics"

        response = self.client.post(
            url,
            headers=headers,
            json={
                "cpu_percent": 20,
                "memory_percent": 40,
                "disk_percent": 50,
                "services": [{"name": "xampp", "running": False}],
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        duplicate = self.client.post(
            url,
            headers=headers,
            json={
                "cpu_percent": 20,
                "memory_percent": 40,
                "disk_percent": 50,
                "services": [{"name": "xampp", "running": False}],
            },
        )
        self.assertEqual(duplicate.status_code, 200, duplicate.text)

        with get_connection() as connection:
            incidents = connection.execute(
                "SELECT * FROM incidents WHERE server_id = ?",
                (server_id,),
            ).fetchall()
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertIn("stopped", incident["reasons"])
        self.assertEqual(json.loads(incident["evidence"])["service_name"], "xampp")

        recovered = self.client.post(
            url,
            headers=headers,
            json={
                "cpu_percent": 20,
                "memory_percent": 40,
                "disk_percent": 50,
                "services": [{"name": "xampp", "running": True}],
            },
        )
        self.assertEqual(recovered.status_code, 200, recovered.text)
        with get_connection() as connection:
            status = connection.execute(
                "SELECT status FROM incidents WHERE incident_id = ?",
                (incident["incident_id"],),
            ).fetchone()["status"]
        self.assertEqual(status, "resolved")

    def test_simulated_agent_sends_heartbeat_metrics_and_logs(self):
        registered = self._register_server(name="Simulated XAMPP")
        server_id = registered["server"]["id"]
        headers = {"Authorization": f"Bearer {registered['agent_token']}"}

        heartbeat = self.client.post(
            f"/servers/agent/{server_id}/heartbeat",
            headers=headers,
        )
        metrics = self.client.post(
            f"/servers/agent/{server_id}/metrics",
            headers=headers,
            json={
                "cpu_percent": 12.5,
                "memory_percent": 38.0,
                "disk_percent": 61.0,
                "services": [{"name": "Apache", "running": True}],
            },
        )
        logs = self.client.post(
            f"/servers/agent/{server_id}/logs",
            headers=headers,
            json={
                "entries": [
                    {
                        "level": "INFO",
                        "message": "Simulated monitoring agent connected",
                    },
                    {
                        "level": "WARNING",
                        "message": "Disk utilization is increasing",
                    },
                ]
            },
        )

        self.assertEqual(heartbeat.status_code, 200, heartbeat.text)
        self.assertEqual(metrics.status_code, 200, metrics.text)
        self.assertEqual(logs.status_code, 200, logs.text)
        self.assertEqual(logs.json()["count"], 2)

        with get_connection() as connection:
            metric_count = connection.execute(
                "SELECT COUNT(*) FROM server_metrics WHERE server_id = ?",
                (server_id,),
            ).fetchone()[0]
            log_count = connection.execute(
                "SELECT COUNT(*) FROM server_logs WHERE server_id = ?",
                (server_id,),
            ).fetchone()[0]
        self.assertEqual(metric_count, 1)
        self.assertEqual(log_count, 2)

    def test_log_payload_limits_and_validation(self):
        registered = self._register_server()
        server_id = registered["server"]["id"]
        headers = {"Authorization": f"Bearer {registered['agent_token']}"}
        url = f"/servers/agent/{server_id}/logs"

        oversized = self.client.post(
            url,
            headers=headers,
            json={"entries": [{"level": "INFO", "message": "x" * (256 * 1024)}]},
        )
        self.assertEqual(oversized.status_code, 413)

        invalid = self.client.post(
            url,
            headers=headers,
            json={"entries": [{"level": "TRACE", "message": "not allowed"}]},
        )
        self.assertEqual(invalid.status_code, 422)

    def test_agent_log_retries_are_idempotent_when_event_ids_are_reused(self):
        registered = self._register_server()
        server_id = registered["server"]["id"]
        headers = {"Authorization": f"Bearer {registered['agent_token']}"}
        event_id = "123e4567-e89b-42d3-a456-426614174000"
        payload = {
            "entries": [{
                "event_id": event_id,
                "level": "ERROR",
                "message": "database connection failed",
            }]
        }
        first = self.client.post(
            f"/servers/agent/{server_id}/logs", headers=headers, json=payload
        )
        retry = self.client.post(
            f"/servers/agent/{server_id}/logs", headers=headers, json=payload
        )
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(retry.status_code, 200, retry.text)
        self.assertEqual(first.json()["count"], 1)
        self.assertEqual(retry.json()["count"], 0)


if __name__ == "__main__":
    unittest.main()
