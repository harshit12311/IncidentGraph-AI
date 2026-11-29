import os
import platform
import re
import socket
import time
import uuid
from pathlib import Path

import psutil
import requests


KNOWN_SERVICE_PROCESSES = {
    "apache": {"apache2", "httpd"},
    "nginx": {"nginx"},
    "mysql": {"mysqld", "mariadbd"},
    "mariadb": {"mysqld", "mariadbd"},
    "postgresql": {"postgres"},
    "postgres": {"postgres"},
}
BEARER_SECRET_PATTERN = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"
)
AUTHORIZATION_PATTERN = re.compile(
    r"(?i)\b(Authorization\s*[:=]\s*)(?:Bearer\s+)?[^\s,;]+"
)
SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b"
    r"(\s*[:=]\s*|\s+)(['\"]?)[^\s,'\";]+"
)


def redact_log_message(message):
    message = AUTHORIZATION_PATTERN.sub(r"\1[REDACTED]", message)
    message = BEARER_SECRET_PATTERN.sub("Bearer [REDACTED]", message)
    return SECRET_PATTERN.sub(r"\1\2[REDACTED]", message)[:4096]


def collect_metrics(config):
    disk_path = (
        os.environ.get("SystemDrive", "C:") + "\\"
        if platform.system() == "Windows"
        else "/"
    )
    try:
        network = psutil.net_io_counters()
        network_rx = network.bytes_recv
        network_tx = network.bytes_sent
    except (psutil.Error, OSError, AttributeError):
        network_rx = network_tx = None

    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "memory_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage(disk_path).percent,
        "network_rx_bytes": network_rx,
        "network_tx_bytes": network_tx,
        "uptime_seconds": max(0, time.time() - psutil.boot_time()),
        "os_name": platform.system(),
        "os_version": platform.version()[:200],
        "hostname": platform.node()[:255],
        "services": collect_services(config.get("services", [])),
        "applications": collect_application_checks(
            config.get("applications", [])
        ),
    }


def _process_names():
    names = set()
    inaccessible = False
    for process in psutil.process_iter(["name"]):
        try:
            name = process.info.get("name")
            if name:
                names.add(name.casefold())
        except psutil.Error:
            inaccessible = True
    return names, inaccessible


def collect_services(service_configs):
    if platform.system() == "Windows":
        return _collect_windows_services(service_configs)
    return _collect_process_services(service_configs)


def _collect_windows_services(service_configs):
    states = []
    for item in service_configs:
        service_name = item.get("service_name") or item.get("name")
        if not isinstance(service_name, str) or not service_name.strip():
            continue
        try:
            service = psutil.win_service_get(service_name.strip())
            state = service.as_dict().get("status")
            if state is not None:
                states.append({
                    "name": item.get("name", service_name)[:100],
                    "running": str(state).casefold() == "running",
                })
        except psutil.NoSuchProcess:
            states.append({"name": item.get("name", service_name)[:100], "running": False})
        except (psutil.Error, OSError):
            continue
    return states


def _collect_process_services(service_configs):
    names, inaccessible = _process_names()
    states = []
    for item in service_configs:
        label = item.get("name")
        configured_names = item.get("process_names")
        if not isinstance(label, str) or not label.strip():
            continue
        if not isinstance(configured_names, list):
            configured_names = list(
                KNOWN_SERVICE_PROCESSES.get(label.casefold(), {label})
            )
        candidates = {
            name.casefold()
            for name in configured_names
            if isinstance(name, str) and name
        }
        running = bool(names.intersection(candidates))
        if not running and inaccessible:
            continue
        states.append({"name": label[:100], "running": running})
    return states


def collect_application_checks(application_configs):
    results = []
    for item in application_configs:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        url = item.get("url")
        if not isinstance(name, str) or not name.strip() or not isinstance(url, str):
            continue
        timeout = item.get("timeout_seconds", 5)
        expected = item.get("expected_status_code", 200)
        result = {
            "name": name[:100],
            "healthy": False,
            "status_code": None,
            "response_time_ms": None,
            "message": None,
            "error_type": None,
        }
        try:
            response = requests.get(
                url,
                timeout=max(1, min(float(timeout), 30)),
                allow_redirects=True,
                headers={"User-Agent": "IncidentGraph-AI-Agent/1.0"},
            )
            response_time_ms = round(response.elapsed.total_seconds() * 1000, 2)
            healthy = response.status_code == expected
            failure_type = None
            message = None
            if not healthy:
                failure_type = "http_failure"
                message = f"Unexpected HTTP status {response.status_code}"
            elif response_time_ms >= item.get("slow_response_threshold_ms", 2000):
                healthy = False
                failure_type = "slow_response"
                message = f"Slow response: {response_time_ms} ms"
            result.update({
                "status_code": response.status_code,
                "response_time_ms": response_time_ms,
                "healthy": healthy,
                "message": message,
                "error_type": failure_type,
            })
        except requests.RequestException as error:
            result["message"] = type(error).__name__
            result["error_type"] = _classify_request_error(error)
        results.append(result)
    return results


def _classify_request_error(error):
    if isinstance(error, requests.exceptions.Timeout):
        return "timeout"
    if isinstance(error, requests.exceptions.SSLError):
        return "tls_error"

    pending = [error]
    visited = set()
    while pending:
        current = pending.pop()
        if id(current) in visited:
            continue
        visited.add(id(current))
        if isinstance(current, socket.gaierror):
            return "dns_failure"
        if current.__cause__:
            pending.append(current.__cause__)
        if current.__context__:
            pending.append(current.__context__)
    message = str(error).casefold()
    if "name resolution" in message or "getaddrinfo" in message or "failed to resolve" in message:
        return "dns_failure"
    return "network_failure"


class LogCursor:
    def __init__(self, path, device=0, inode=0, offset=0):
        self.path = str(path)
        self.device = device
        self.inode = inode
        self.offset = offset


def read_incremental_logs(configured_paths, cursors, max_bytes=128 * 1024):
    entries = []
    updated_cursors = {}
    byte_budget = max_bytes

    for configured in configured_paths:
        if not isinstance(configured, dict) or byte_budget <= 0:
            continue
        path = configured.get("path")
        source = configured.get("source") or Path(str(path or "")).name
        if not isinstance(path, str) or not path:
            continue
        try:
            stat = os.stat(path)
            cursor = cursors.get(path, LogCursor(path))
            identity_changed = (
                cursor.device != stat.st_dev or cursor.inode != stat.st_ino
            )
            offset = 0 if identity_changed or stat.st_size < cursor.offset else cursor.offset
            with open(path, "rb") as logfile:
                logfile.seek(offset)
                data = logfile.read(byte_budget)
                next_offset = logfile.tell()
            lines = data.splitlines(keepends=True)
            complete = len(data) == 0 or data.endswith(b"\n")
            if not complete and lines:
                partial = lines.pop()
                if len(data) == byte_budget:
                    lines.append(partial[:4096] + b" [line chunk truncated]\n")
                else:
                    next_offset -= len(partial)

            for line in lines:
                message = redact_log_message(line.decode("utf-8", errors="replace").rstrip())
                if message:
                    entries.append({
                        "event_id": str(uuid.uuid4()),
                        "timestamp": None,
                        "level": _log_level(message),
                        "message": f"[{str(source)[:100]}] {message}"[:4096],
                    })
            updated_cursors[path] = LogCursor(
                path, stat.st_dev, stat.st_ino, max(0, next_offset)
            )
            byte_budget -= len(data)
        except (OSError, PermissionError):
            continue

    return entries[:100], updated_cursors


def _log_level(message):
    upper = message.upper()
    for level in ("CRITICAL", "ERROR", "WARNING", "DEBUG"):
        if level in upper:
            return level
    return "INFO"


def save_cursors(path, cursors):
    import json
    import tempfile

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        key: {
            "device": value.device,
            "inode": value.inode,
            "offset": value.offset,
        }
        for key, value in cursors.items()
    }
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".cursors-", dir=target.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(payload, file, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
        os.chmod(temporary_name, 0o600)
        os.replace(temporary_name, target)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def load_cursors(path):
    import json

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    cursors = {}
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, dict):
            continue
        try:
            device = int(value.get("device", 0))
            inode = int(value.get("inode", 0))
            offset = max(0, int(value.get("offset", 0)))
        except (TypeError, ValueError):
            continue
        cursors[key] = LogCursor(key, device, inode, offset)
    return cursors
