import asyncio
import logging
import os
import sys
from pathlib import Path


MONITORING_AGENT_DIR = (
    Path(__file__).resolve().parent.parent / "monitoring-agent"
)
if str(MONITORING_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(MONITORING_AGENT_DIR))

from user_website_monitoring import monitor_user_website
from database.storage import get_active_user_websites


logger = logging.getLogger(__name__)
DEFAULT_POLL_INTERVAL_SECONDS = 30
MIN_POLL_INTERVAL_SECONDS = 5
MAX_POLL_INTERVAL_SECONDS = 3600


async def _run_in_thread_and_wait_on_cancel(function, *args):
    """Drain a synchronous operation because cancelling its task cannot stop its thread."""
    operation = asyncio.create_task(asyncio.to_thread(function, *args))
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        try:
            await asyncio.shield(operation)
        except Exception as error:
            logger.error(
                "In-flight website monitoring operation failed during shutdown "
                "(error_type=%s).",
                type(error).__name__,
            )
        raise


def get_poll_interval_seconds():
    """Read the API worker polling cadence from its environment setting."""
    setting = os.getenv(
        "INCIDENTGRAPH_WEBSITE_MONITOR_POLL_INTERVAL_SECONDS",
        str(DEFAULT_POLL_INTERVAL_SECONDS),
    )
    try:
        interval = float(setting)
    except ValueError as error:
        raise ValueError(
            "INCIDENTGRAPH_WEBSITE_MONITOR_POLL_INTERVAL_SECONDS "
            "must be a number."
        ) from error

    if not MIN_POLL_INTERVAL_SECONDS <= interval <= MAX_POLL_INTERVAL_SECONDS:
        raise ValueError(
            "INCIDENTGRAPH_WEBSITE_MONITOR_POLL_INTERVAL_SECONDS must be "
            f"between {MIN_POLL_INTERVAL_SECONDS} and "
            f"{MAX_POLL_INTERVAL_SECONDS} seconds."
        )
    return interval


async def website_monitoring_loop(poll_interval_seconds=None):
    """Check due websites; shutdown waits for any in-flight thread operation.

    The HTTP socket timeout is bounded, but Python cannot interrupt a running
    thread (for example, while its system DNS resolver is blocked), so shutdown
    can be delayed until the synchronous operation returns.
    """
    interval = (
        get_poll_interval_seconds()
        if poll_interval_seconds is None
        else poll_interval_seconds
    )

    while True:
        try:
            websites = await _run_in_thread_and_wait_on_cancel(
                get_active_user_websites
            )
        except asyncio.CancelledError:
            raise
        except Exception as error:
            logger.error(
                "Could not retrieve due user websites (error_type=%s).",
                type(error).__name__,
            )
        else:
            for website in websites:
                try:
                    await _run_in_thread_and_wait_on_cancel(
                        monitor_user_website, website
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    website_id = (
                        website.get("website_id", "unknown")
                        if isinstance(website, dict)
                        else "unknown"
                    )
                    logger.error(
                        "Website monitoring failed for website_id=%s "
                        "(error_type=%s).",
                        website_id,
                        type(error).__name__,
                    )

        await asyncio.sleep(interval)
