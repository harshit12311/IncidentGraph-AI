import requests


class MonitoringClient:
    def __init__(self, backend_url, server_id, token, timeout=15):
        self.base_url = backend_url.rstrip("/")
        self.server_id = server_id
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "User-Agent": "IncidentGraph-AI-Agent/1.0",
        })

    def send(self, item):
        kind = item.get("kind")
        if kind == "heartbeat":
            path = "heartbeat"
            body = None
        elif kind == "metrics":
            path = "metrics"
            body = item["payload"]
        elif kind == "logs":
            path = "logs"
            body = {"entries": item["entries"]}
        else:
            raise ValueError("Unsupported spool item.")

        response = self.session.post(
            f"{self.base_url}/servers/agent/{self.server_id}/{path}",
            json=body,
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response
