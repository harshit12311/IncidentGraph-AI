import asyncio
import subprocess
import sys
import threading
import unittest
from contextlib import AsyncExitStack
from pathlib import Path
from unittest.mock import patch

from backend import main
from backend import website_monitoring
import agent
import user_website_monitoring

monitor_user_website = user_website_monitoring.monitor_user_website


class UserWebsiteMonitorTests(unittest.TestCase):
    def setUp(self):
        self.website = {
            "website_id": 12,
            "user_id": 34,
            "name": "Public site",
            "url": "https://example.test/health",
            "expected_status_code": 204,
            "timeout_seconds": 7,
            "ssl_warning_days": 10,
        }

    def test_success_uses_timeout_and_persists_ssl_evidence(self):
        observation = {
            "status_code": 204,
            "response_time_ms": 52.3,
            "error_type": None,
            "error_message": None,
            "ssl_expires_at": "2030-01-01T00:00:00+00:00",
            "ssl_days_remaining": 12,
        }
        with (
            patch.object(
                user_website_monitoring,
                "safe_check",
                return_value=observation,
            ) as safe_check,
            patch.object(
                user_website_monitoring,
                "record_user_website_observation",
            ) as record,
        ):
            monitor_user_website(self.website)

        safe_check.assert_called_once_with(self.website["url"], timeout=7)
        saved = record.call_args.kwargs
        self.assertTrue(saved["available"])
        self.assertEqual(saved["user_id"], 34)
        self.assertEqual(saved["website_id"], 12)
        self.assertEqual(saved["ssl_expires_at"], observation["ssl_expires_at"])
        self.assertEqual(saved["ssl_days_remaining"], 12)
        self.assertEqual(saved["ssl_warning_days"], 10)

    def test_http_failure_and_slow_response_are_persisted(self):
        cases = (
            (
                {
                    "status_code": 503,
                    "response_time_ms": 20,
                    "error_type": None,
                    "error_message": None,
                    "ssl_expires_at": None,
                    "ssl_days_remaining": None,
                },
                "http_failure",
            ),
            (
                {
                    "status_code": 204,
                    "response_time_ms": 2000,
                    "error_type": None,
                    "error_message": None,
                    "ssl_expires_at": None,
                    "ssl_days_remaining": None,
                },
                "slow_response",
            ),
        )
        for observation, expected_error in cases:
            with self.subTest(error_type=expected_error):
                with (
                    patch.object(
                        user_website_monitoring,
                        "safe_check",
                        return_value=observation,
                    ),
                    patch.object(
                        user_website_monitoring,
                        "record_user_website_observation",
                    ) as record,
                ):
                    monitor_user_website(self.website)
                saved = record.call_args.kwargs
                self.assertFalse(saved["available"])
                self.assertEqual(saved["error_type"], expected_error)

    def test_dns_and_timeout_failures_are_recorded_as_incident_evidence(self):
        for error_type in ("dns_failure", "timeout"):
            observation = {
                "status_code": None,
                "response_time_ms": 1000,
                "error_type": error_type,
                "error_message": f"Check failed: {error_type}",
                "ssl_expires_at": None,
                "ssl_days_remaining": None,
            }
            with self.subTest(error_type=error_type):
                with (
                    patch.object(
                        user_website_monitoring,
                        "safe_check",
                        return_value=observation,
                    ),
                    patch.object(
                        user_website_monitoring,
                        "record_user_website_observation",
                    ) as record,
                ):
                    monitor_user_website(self.website)
                saved = record.call_args.kwargs
                self.assertFalse(saved["available"])
                self.assertEqual(saved["error_type"], error_type)
                self.assertEqual(saved["error_message"], observation["error_message"])


class WebsiteMonitoringWorkerTests(unittest.IsolatedAsyncioTestCase):
    def test_backend_worker_does_not_import_standalone_agent_or_predictor(self):
        repository_root = Path(__file__).resolve().parents[1]
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; import backend.website_monitoring; "
                "assert 'agent' not in sys.modules; "
                "assert 'predictor' not in sys.modules",
            ],
            cwd=repository_root,
            check=True,
        )

    def test_backend_and_agent_use_the_shared_monitor(self):
        self.assertIs(monitor_user_website, user_website_monitoring.monitor_user_website)
        self.assertIs(
            website_monitoring.monitor_user_website,
            user_website_monitoring.monitor_user_website,
        )
        self.assertFalse(hasattr(agent, "get_active_user_websites"))

    def test_agent_cycle_preserves_application_and_dependency_monitoring(self):
        application = {
            "name": "app",
            "dependencies": [{"name": "database"}],
        }
        external_website = {"name": "external"}
        with (
            patch.object(agent, "collect_system_metrics", return_value={"timestamp": "now"}),
            patch.object(agent, "monitor_application") as monitor_application,
            patch.object(agent, "monitor_external_website") as monitor_external,
        ):
            agent.run_cycle([application], [external_website])

        monitor_application.assert_called_once_with(application, {"timestamp": "now"})
        self.assertEqual(
            [call.args[0]["name"] for call in monitor_external.call_args_list],
            ["database", "external"],
        )

    async def test_worker_checks_returned_due_websites_and_isolates_failures(self):
        websites = [
            {"website_id": 1, "check_interval_seconds": 60},
            {"website_id": 2, "check_interval_seconds": 300},
        ]
        sleep_started = asyncio.Event()

        async def stop_after_one_cycle(_interval):
            sleep_started.set()
            raise asyncio.CancelledError

        def check_website(website):
            if website["website_id"] == 1:
                raise RuntimeError("expected individual failure")

        with (
            patch.object(
                website_monitoring,
                "get_active_user_websites",
                return_value=websites,
            ) as get_due,
            patch.object(
                website_monitoring,
                "monitor_user_website",
                side_effect=check_website,
            ) as check,
            patch.object(
                website_monitoring.asyncio,
                "sleep",
                side_effect=stop_after_one_cycle,
            ),
            patch.object(website_monitoring.logger, "error") as log_error,
        ):
            with self.assertRaises(asyncio.CancelledError):
                await website_monitoring.website_monitoring_loop(
                    poll_interval_seconds=30
                )

        get_due.assert_called_once_with()
        self.assertEqual(
            [call.args[0]["website_id"] for call in check.call_args_list],
            [1, 2],
        )
        log_error.assert_called_once()
        self.assertTrue(sleep_started.is_set())

    async def test_shutdown_waits_for_in_flight_thread_operation(self):
        loop = asyncio.get_running_loop()
        thread_started = asyncio.Event()
        release_sync_thread = threading.Event()
        website = {"website_id": 1}

        def blocking_monitor(_website):
            loop.call_soon_threadsafe(thread_started.set)
            release_sync_thread.wait()

        with (
            patch.object(
                website_monitoring,
                "get_active_user_websites",
                return_value=[website],
            ),
            patch.object(
                website_monitoring,
                "monitor_user_website",
                side_effect=blocking_monitor,
            ),
        ):
            worker = asyncio.create_task(
                website_monitoring.website_monitoring_loop(
                    poll_interval_seconds=30
                )
            )
            await asyncio.wait_for(thread_started.wait(), timeout=1)
            worker.cancel()
            await asyncio.sleep(0)
            self.assertFalse(worker.done())
            release_sync_thread.set()
            with self.assertRaises(asyncio.CancelledError):
                await worker

    async def test_poll_interval_is_configurable_and_validated(self):
        with patch.dict(
            "os.environ",
            {"INCIDENTGRAPH_WEBSITE_MONITOR_POLL_INTERVAL_SECONDS": "45"},
        ):
            self.assertEqual(website_monitoring.get_poll_interval_seconds(), 45)

        with patch.dict(
            "os.environ",
            {"INCIDENTGRAPH_WEBSITE_MONITOR_POLL_INTERVAL_SECONDS": "1"},
        ):
            with self.assertRaises(ValueError):
                website_monitoring.get_poll_interval_seconds()

    async def test_lifespan_starts_one_of_each_worker_and_awaits_shutdown(self):
        started = {"server": 0, "websites": 0}
        stopped = {"server": 0, "websites": 0}

        async def worker(name):
            started[name] += 1
            try:
                await asyncio.Event().wait()
            finally:
                stopped[name] += 1

        async def server_worker():
            await worker("server")

        async def website_worker():
            await worker("websites")

        with (
            patch.object(main, "server_failure_detection_loop", server_worker),
            patch.object(main, "website_monitoring_loop", website_worker),
        ):
            async with AsyncExitStack() as stack:
                await stack.enter_async_context(main.lifespan(main.app))
                await asyncio.sleep(0)
                await stack.enter_async_context(main.lifespan(main.app))
                await asyncio.sleep(0)
                self.assertEqual(started, {"server": 1, "websites": 1})
                self.assertEqual(stopped, {"server": 0, "websites": 0})

        self.assertEqual(stopped, {"server": 1, "websites": 1})
        self.assertEqual(main._background_tasks, {})


if __name__ == "__main__":
    unittest.main()
