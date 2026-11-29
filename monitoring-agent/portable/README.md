# IncidentGraph AI portable server agent

One Python agent supports Linux and Windows and communicates outbound to the
IncidentGraph AI API over verified HTTPS. It does not open inbound ports, share
the monitored server's local database, or accept commands from the backend.

## Install

Use Python 3.10 or later. From the extracted `monitoring-agent/portable`
directory on the monitored host:

```text
python -m venv .venv
.venv/bin/python -m pip install .
```

On Windows, use `.venv\Scripts\python.exe` instead of `.venv/bin/python`.

Create a protected `config.json` based on this example and replace the backend
URL and server id with the values for your deployment:

```json
{
  "backend_url": "https://monitor.example.com",
  "server_id": 12,
  "token_environment_variable": "INCIDENTGRAPH_AGENT_TOKEN",
  "interval_seconds": 30,
  "spool_directory": "~/.incidentgraph-agent/spool",
  "services": [
    { "name": "Apache", "service_name": "Apache2.4", "process_names": ["httpd", "apache2"] },
    { "name": "Nginx", "service_name": "nginx", "process_names": ["nginx"] },
    { "name": "MariaDB", "service_name": "MariaDB", "process_names": ["mariadbd", "mysqld"] },
    { "name": "PostgreSQL", "service_name": "postgresql-x64-16", "process_names": ["postgres"] }
  ],
  "applications": [
    { "name": "Internal API", "url": "http://127.0.0.1:8080/health", "expected_status_code": 200, "timeout_seconds": 5 }
  ],
  "log_paths": [
    { "source": "web-service", "path": "/var/log/nginx/error.log" }
  ]
}
```

For Windows, use Windows service names and escaped paths, for example
`"path": "C:\\ProgramData\\IncidentGraph\\application.log"`. Log collection is
file-based on both platforms; event-log collection can be added as a separate
collector where required.

Put the one-time token displayed during server registration in the environment
variable named by `token_environment_variable`. Do not put it in the JSON file,
shell history, or source control. On Linux, restrict access to the config and
environment file to the service account. On Windows, use an account-scoped
environment variable and restrict the config directory's ACL.

Start the agent with:

```text
.venv/bin/python -m incidentgraph_agent.agent --config /path/to/config.json
```

Windows:

```text
.venv\Scripts\python.exe -m incidentgraph_agent.agent --config C:\path\config.json
```

The installed `incidentgraph-agent` command is equivalent and can be used by a
service manager.

Run it under a dedicated OS service manager (for example systemd or Windows
Task Scheduler/Service Wrapper) and configure restart-on-failure there.

## Collection and safety

The agent collects CPU, memory, disk, network counters, uptime, and OS details.
Configured services are checked using native Windows service discovery or
process inspection on Linux. Process names for Apache, Nginx, MySQL/MariaDB, and
PostgreSQL are included as optional defaults; only entries in `services` are
checked. Application health checks and log paths are likewise opt-in.

Log files are read incrementally. Cursors track file identity and byte offset,
so truncation and rotation start a new read. Unread partial lines are retained.
Data is buffered in a size-limited, permission-restricted local spool and
uploaded in order with bounded retry backoff. Common secret-shaped values in
log lines are redacted before upload. The agent never evaluates or executes
backend-provided content.

Use only health-check URLs and log paths authorized by the server owner. Give
the service account read access only to the required logs and service metadata.
Permission-denied collectors are skipped rather than reported as stopped.
