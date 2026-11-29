import json
import math
import os
from pathlib import Path
from urllib.parse import urlsplit


class AgentConfigurationError(ValueError):
    pass


def load_config(path):
    try:
        config = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise AgentConfigurationError("Unable to read agent configuration.") from error

    if not isinstance(config, dict):
        raise AgentConfigurationError("Agent configuration must be a JSON object.")

    backend_url = config.get("backend_url", "")
    if not isinstance(backend_url, str):
        raise AgentConfigurationError("backend_url must be an HTTPS URL.")
    backend_url = backend_url.rstrip("/")
    try:
        parsed = urlsplit(backend_url)
    except ValueError as error:
        raise AgentConfigurationError("backend_url must be a valid HTTPS URL.") from error
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise AgentConfigurationError(
            "backend_url must be an HTTPS URL without embedded credentials."
        )
    try:
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise AgentConfigurationError("backend_url port is invalid.")
    except ValueError as error:
        raise AgentConfigurationError("backend_url port is invalid.") from error

    try:
        server_id = int(config["server_id"])
    except (KeyError, TypeError, ValueError) as error:
        raise AgentConfigurationError("server_id must be a positive integer.") from error
    if server_id < 1:
        raise AgentConfigurationError("server_id must be a positive integer.")

    token_variable = config.get(
        "token_environment_variable", "INCIDENTGRAPH_AGENT_TOKEN"
    )
    if (
        not isinstance(token_variable, str)
        or not token_variable
        or not token_variable.replace("_", "A").isalnum()
    ):
        raise AgentConfigurationError("token_environment_variable is invalid.")
    token = os.environ.get(token_variable)
    if not token or len(token) > 512:
        raise AgentConfigurationError(
            "Set the registered agent token in the configured environment variable."
        )

    interval = config.get("interval_seconds", 30)
    if not isinstance(interval, int) or isinstance(interval, bool) or not 10 <= interval <= 3600:
        raise AgentConfigurationError("interval_seconds must be between 10 and 3600.")

    for key in ("services", "applications", "log_paths"):
        values = config.get(key, [])
        if not isinstance(values, list) or len(values) > 100:
            raise AgentConfigurationError(f"{key} must be a list.")
        if any(not isinstance(value, dict) for value in values):
            raise AgentConfigurationError(f"Every {key} entry must be an object.")

    for application in config.get("applications", []):
        app_url = application.get("url")
        name = application.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 100:
            raise AgentConfigurationError("Application checks require a short name.")
        if not isinstance(app_url, str):
            raise AgentConfigurationError("Application checks require a URL.")
        try:
            parsed_app_url = urlsplit(app_url)
        except ValueError as error:
            raise AgentConfigurationError("An application check URL is invalid.") from error
        if (
            parsed_app_url.scheme not in ("http", "https")
            or not parsed_app_url.hostname
            or parsed_app_url.username
            or parsed_app_url.password
        ):
            raise AgentConfigurationError(
                "Application check URLs must be HTTP(S) without embedded credentials."
            )
        timeout = application.get("timeout_seconds", 5)
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or not 1 <= timeout <= 30
        ):
            raise AgentConfigurationError("Application timeout must be 1–30 seconds.")
        expected_status = application.get("expected_status_code", 200)
        if (
            not isinstance(expected_status, int)
            or isinstance(expected_status, bool)
            or not 100 <= expected_status <= 599
        ):
            raise AgentConfigurationError("Application expected status must be 100–599.")
        slow_threshold = application.get("slow_response_threshold_ms", 2000)
        if (
            not isinstance(slow_threshold, (int, float))
            or isinstance(slow_threshold, bool)
            or not math.isfinite(slow_threshold)
            or not 1 <= slow_threshold <= 600000
        ):
            raise AgentConfigurationError(
                "Application slow-response threshold must be 1–600000 ms."
            )

    for service in config.get("services", []):
        if (
            not isinstance(service.get("name"), str)
            or not service["name"].strip()
            or len(service["name"]) > 100
        ):
            raise AgentConfigurationError("Each service entry requires a short name.")

    for log_path in config.get("log_paths", []):
        if not isinstance(log_path.get("path"), str) or not log_path["path"]:
            raise AgentConfigurationError("Each log path entry requires a path.")

    spool_directory = Path(
        config.get("spool_directory", "~/.incidentgraph-agent/spool")
    ).expanduser()

    return {
        **config,
        "backend_url": backend_url,
        "server_id": server_id,
        "agent_token": token,
        "interval_seconds": interval,
        "spool_directory": spool_directory,
    }
