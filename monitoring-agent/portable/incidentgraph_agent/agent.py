import argparse
import logging
import signal
import threading
import time
from pathlib import Path

import requests
import psutil

from incidentgraph_agent.collectors import (
    collect_metrics,
    load_cursors,
    read_incremental_logs,
    save_cursors,
)
from incidentgraph_agent.client import MonitoringClient
from incidentgraph_agent.config import AgentConfigurationError, load_config
from incidentgraph_agent.spool import DurableSpool, SpoolFullError


logger = logging.getLogger("incidentgraph_agent")
stop_event = threading.Event()


def _request_stop(_signal_number, _frame):
    stop_event.set()


def flush_spool(spool, client):
    for path in spool.pending():
        try:
            client.send(spool.read(path))
        except (ValueError, KeyError) as error:
            logger.error("Discarding invalid local spool item: %s", type(error).__name__)
            spool.acknowledge(path)
        except requests.RequestException as error:
            logger.warning("Upload deferred after %s.", type(error).__name__)
            return False
        else:
            spool.acknowledge(path)
    return True


def enqueue_cycle(config, spool, cursor_path):
    spool.enqueue({"kind": "heartbeat"})
    spool.enqueue({"kind": "metrics", "payload": collect_metrics(config)})
    cursors = load_cursors(cursor_path)
    entries, new_cursors = read_incremental_logs(config.get("log_paths", []), cursors)
    if entries:
        spool.enqueue({"kind": "logs", "entries": entries})
        cursors.update(new_cursors)
        save_cursors(cursor_path, cursors)


def run(config):
    cursor_path = config["spool_directory"].parent / "log-cursors.json"
    spool = DurableSpool(config["spool_directory"])
    client = MonitoringClient(
        config["backend_url"], config["server_id"], config["agent_token"]
    )
    retry_delay = 2
    retry_at = 0.0
    interval = config["interval_seconds"]
    logger.info("Starting IncidentGraph AI agent for server id %s.", config["server_id"])

    while not stop_event.is_set():
        cycle_started = time.monotonic()
        try:
            enqueue_cycle(config, spool, cursor_path)
        except SpoolFullError:
            logger.error("Local spool is full; collected data was not queued.")
        except (OSError, ValueError, RuntimeError, TypeError, psutil.Error) as error:
            logger.warning("Collection cycle failed: %s.", type(error).__name__)

        if time.monotonic() >= retry_at:
            if flush_spool(spool, client):
                retry_delay = 2
                retry_at = 0
            else:
                retry_at = time.monotonic() + retry_delay
                retry_delay = min(retry_delay * 2, 60)

        remaining = max(0, interval - (time.monotonic() - cycle_started))
        if remaining:
            stop_event.wait(remaining)


def main():
    parser = argparse.ArgumentParser(description="IncidentGraph AI server monitoring agent")
    parser.add_argument(
        "--config",
        default=str(Path.home() / ".incidentgraph-agent" / "config.json"),
    )
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        config = load_config(args.config)
    except AgentConfigurationError as error:
        logger.error("%s", error)
        raise SystemExit(2) from error

    signal.signal(signal.SIGINT, _request_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _request_stop)
    run(config)


if __name__ == "__main__":
    main()
