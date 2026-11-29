import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

PORTABLE_AGENT = (
    Path(__file__).resolve().parents[1] / "monitoring-agent" / "portable"
)
sys.path.insert(0, str(PORTABLE_AGENT))

from incidentgraph_agent.collectors import (
    collect_application_checks,
    collect_services,
    load_cursors,
    read_incremental_logs,
    redact_log_message,
    save_cursors,
)
from incidentgraph_agent.config import AgentConfigurationError, load_config
from incidentgraph_agent.spool import DurableSpool, SpoolFullError


class PortableAgentTests(unittest.TestCase):
    def test_log_cursor_uploads_only_complete_incremental_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "service.log"
            cursor_path = Path(directory) / "cursors.json"
            log_path.write_text("INFO first line\nWARNING partial", encoding="utf-8")

            first_entries, cursors = read_incremental_logs(
                [{"path": str(log_path)}], {}
            )
            self.assertEqual([entry["message"].split("] ", 1)[1] for entry in first_entries], ["INFO first line"])
            save_cursors(cursor_path, cursors)
            saved = load_cursors(cursor_path)

            with log_path.open("a", encoding="utf-8") as logfile:
                logfile.write(" completed\n")
            second_entries, next_cursors = read_incremental_logs(
                [{"path": str(log_path)}], saved
            )
            self.assertEqual(
                [entry["message"].split("] ", 1)[1] for entry in second_entries],
                ["WARNING partial completed"],
            )
            self.assertGreater(next_cursors[str(log_path)].offset, saved[str(log_path)].offset)

    def test_log_cursor_resets_after_rotation_and_redacts_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "service.log"
            backup_path = Path(directory) / "service.log.1"
            log_path.write_text("INFO initial\n", encoding="utf-8")
            _, cursors = read_incremental_logs([{"path": str(log_path)}], {})
            log_path.rename(backup_path)
            log_path.write_text(
                "ERROR password=hunter2 Authorization: Bearer token-value\n",
                encoding="utf-8",
            )

            entries, _ = read_incremental_logs([{"path": str(log_path)}], cursors)
            self.assertEqual(len(entries), 1)
            self.assertIn("password=[REDACTED]", entries[0]["message"])
            self.assertIn("Authorization: [REDACTED]", entries[0]["message"])
            self.assertNotIn("hunter2", entries[0]["message"])
            self.assertNotIn("token-value", entries[0]["message"])

    def test_durable_spool_persists_in_order_and_enforces_capacity(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = DurableSpool(directory, max_bytes=80)
            first = spool.enqueue({"kind": "heartbeat"})
            self.assertEqual(spool.read(spool.pending()[0])["kind"], "heartbeat")
            with self.assertRaises(SpoolFullError):
                spool.enqueue({"kind": "metrics", "payload": "x" * 100})
            spool.acknowledge(Path(directory) / first)
            self.assertEqual(spool.pending(), [])

    def test_config_requires_https_and_reads_token_from_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({
                "backend_url": "https://monitor.example",
                "server_id": 7,
                "interval_seconds": 30,
            }), encoding="utf-8")
            with patch.dict(os.environ, {"INCIDENTGRAPH_AGENT_TOKEN": "ig_test_token"}):
                config = load_config(config_path)
            self.assertEqual(config["server_id"], 7)
            self.assertEqual(config["agent_token"], "ig_test_token")

            config_path.write_text(json.dumps({
                "backend_url": "http://monitor.example",
                "server_id": 7,
            }), encoding="utf-8")
            with patch.dict(os.environ, {"INCIDENTGRAPH_AGENT_TOKEN": "ig_test_token"}):
                with self.assertRaises(AgentConfigurationError):
                    load_config(config_path)

    def test_application_health_and_windows_service_collectors_are_configured(self):
        response = type("Response", (), {
            "status_code": 204,
            "elapsed": type("Elapsed", (), {"total_seconds": lambda self: 0.02})(),
        })()
        with patch(
            "incidentgraph_agent.collectors.requests.get",
            return_value=response,
        ) as request:
            results = collect_application_checks([{
                "name": "Local service",
                "url": "http://127.0.0.1/health",
                "expected_status_code": 204,
            }])
        request.assert_called_once()
        self.assertTrue(results[0]["healthy"])

        slow_response = type("Response", (), {
            "status_code": 200,
            "elapsed": type("Elapsed", (), {"total_seconds": lambda self: 3})(),
        })()
        with patch(
            "incidentgraph_agent.collectors.requests.get",
            return_value=slow_response,
        ):
            slow = collect_application_checks([{
                "name": "Slow API",
                "url": "https://example.test/health",
            }])[0]
        self.assertFalse(slow["healthy"])
        self.assertEqual(slow["error_type"], "slow_response")

        with patch(
            "incidentgraph_agent.collectors.requests.get",
            side_effect=requests.Timeout("timed out"),
        ):
            timed_out = collect_application_checks([{
                "name": "Timed out API",
                "url": "https://example.test/health",
            }])[0]
        self.assertEqual(timed_out["error_type"], "timeout")

        service = type("Service", (), {
            "as_dict": lambda self: {"status": "running"},
        })()
        with (
            patch("incidentgraph_agent.collectors.platform.system", return_value="Windows"),
            patch(
                "incidentgraph_agent.collectors.psutil.win_service_get",
                return_value=service,
                create=True,
            ),
        ):
            states = collect_services([{
                "name": "Web server",
                "service_name": "nginx",
            }])
        self.assertEqual(states, [{"name": "Web server", "running": True}])

        process = type("Process", (), {"info": {"name": "nginx"}})()
        with (
            patch("incidentgraph_agent.collectors.platform.system", return_value="Linux"),
            patch("incidentgraph_agent.collectors.psutil.process_iter", return_value=[process]),
        ):
            states = collect_services([{"name": "Nginx"}])
        self.assertEqual(states, [{"name": "Nginx", "running": True}])


if __name__ == "__main__":
    unittest.main()
