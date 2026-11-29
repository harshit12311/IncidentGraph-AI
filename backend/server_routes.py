import asyncio
import logging
import math
import secrets
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from backend.permissions import require_active_user
from database.remote_monitoring import (
    authenticate_server_agent,
    create_remote_server,
    detect_server_failures,
    hash_agent_token,
    list_owned_servers,
    record_server_heartbeat,
    record_server_logs,
    record_server_metrics,
    rotate_owned_server_token,
    utc_now,
)


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/servers", tags=["Remote Servers"])
agent_bearer = HTTPBearer(auto_error=False)
MAX_LOG_PAYLOAD_BYTES = 256 * 1024


def _validate_display_name(value):
    value = value.strip()
    if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Names must contain printable characters.")
    return value


class ServerRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=100)
    heartbeat_timeout_seconds: int = Field(default=90, ge=10, le=3600)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value):
        return _validate_display_name(value)


class ServiceState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    running: bool

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value):
        return _validate_display_name(value)


class ApplicationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    healthy: bool
    status_code: int | None = Field(default=None, ge=100, le=599)
    response_time_ms: float | None = Field(default=None, ge=0, le=600000)
    message: str | None = Field(default=None, max_length=500)
    error_type: Literal[
        "application_error",
        "dns_failure",
        "http_failure",
        "network_failure",
        "slow_response",
        "timeout",
        "tls_error",
    ] | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value):
        return _validate_display_name(value)

    @field_validator("response_time_ms")
    @classmethod
    def require_finite_response_time(cls, value):
        if value is not None and not math.isfinite(value):
            raise ValueError("Response time must be finite.")
        return value


class MetricsIngestion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    disk_percent: float = Field(ge=0, le=100)
    services: list[ServiceState] = Field(default_factory=list, max_length=100)
    applications: list[ApplicationCheck] = Field(default_factory=list, max_length=100)
    network_rx_bytes: int | None = Field(default=None, ge=0)
    network_tx_bytes: int | None = Field(default=None, ge=0)
    uptime_seconds: float | None = Field(default=None, ge=0)
    os_name: str | None = Field(default=None, max_length=100)
    os_version: str | None = Field(default=None, max_length=200)
    hostname: str | None = Field(default=None, max_length=255)

    @field_validator("cpu_percent", "memory_percent", "disk_percent")
    @classmethod
    def require_finite_values(cls, value):
        if not math.isfinite(value):
            raise ValueError("Metric values must be finite.")
        return value

    @field_validator("uptime_seconds")
    @classmethod
    def require_finite_uptime(cls, value):
        if value is not None and not math.isfinite(value):
            raise ValueError("Uptime must be finite.")
        return value

    @model_validator(mode="after")
    def require_unique_services(self):
        names = [service.name.casefold() for service in self.services]
        if len(names) != len(set(names)):
            raise ValueError("Service names must be unique.")
        app_names = [application.name.casefold() for application in self.applications]
        if len(app_names) != len(set(app_names)):
            raise ValueError("Application check names must be unique.")
        return self


class LogEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: datetime | None = None
    event_id: str | None = Field(
        default=None,
        pattern=r"^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$",
    )
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    message: str = Field(min_length=1, max_length=4096)

    @field_validator("message")
    @classmethod
    def validate_message(cls, value):
        value = value.strip()
        if not value or "\x00" in value:
            raise ValueError("Log messages must contain non-null text.")
        return value


class LogBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entries: list[LogEntry] = Field(max_length=100)


def current_server_agent(
    server_id: int = Path(ge=1),
    credentials: HTTPAuthorizationCredentials | None = Depends(agent_bearer),
):
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Agent token required.")

    server = authenticate_server_agent(server_id, credentials.credentials)
    if server is None:
        raise HTTPException(status_code=401, detail="Invalid agent token.")
    return server


def _public_server(server):
    return {
        key: server[key]
        for key in (
            "id",
            "name",
            "heartbeat_timeout_seconds",
            "status",
            "created_at",
            "last_heartbeat_at",
        )
    }


@router.post("", status_code=201)
def register_server(
    data: ServerRegistration,
    response: Response,
    user=Depends(require_active_user),
):
    token = f"ig_{secrets.token_urlsafe(32)}"
    server = create_remote_server(
        user_id=user["id"],
        name=data.name,
        token_hash=hash_agent_token(token),
        heartbeat_timeout_seconds=data.heartbeat_timeout_seconds,
    )
    response.headers["Cache-Control"] = "no-store"
    return {
        "message": "Server registered. Copy the agent token now; it cannot be retrieved later.",
        "server": _public_server(server),
        "agent_token": token,
    }


@router.get("")
def list_servers(user=Depends(require_active_user)):
    servers = list_owned_servers(user["id"])
    return {"count": len(servers), "servers": servers}


@router.post("/{server_id}/rotate-token")
def rotate_server_token(
    response: Response,
    server_id: int = Path(ge=1),
    user=Depends(require_active_user),
):
    token = f"ig_{secrets.token_urlsafe(32)}"
    if not rotate_owned_server_token(
        user["id"], server_id, hash_agent_token(token)
    ):
        raise HTTPException(status_code=404, detail="Server not found.")
    response.headers["Cache-Control"] = "no-store"
    return {
        "message": "Agent token rotated. Copy the new token now; it cannot be retrieved later.",
        "server_id": server_id,
        "agent_token": token,
    }


@router.post("/agent/{server_id}/heartbeat")
def receive_heartbeat(
    server_id: int,
    server=Depends(current_server_agent),
):
    received_at = utc_now()
    record_server_heartbeat(server["id"], received_at)
    detect_server_failures(now=received_at)
    return {"accepted": True, "server_id": server["id"], "received_at": received_at}


@router.post("/agent/{server_id}/metrics")
def receive_metrics(
    server_id: int,
    metrics: MetricsIngestion,
    server=Depends(current_server_agent),
):
    received_at = utc_now()
    record_server_metrics(server["id"], metrics, received_at)
    detect_server_failures(now=received_at)
    return {"accepted": True, "server_id": server["id"], "received_at": received_at}


@router.post(
    "/agent/{server_id}/logs",
    openapi_extra={
        "requestBody": {
            "required": True,
            "description": "JSON log batch. Request bodies are limited to 256 KiB.",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "required": ["entries"],
                        "additionalProperties": False,
                        "properties": {
                            "entries": {
                                "type": "array",
                                "maxItems": 100,
                                "items": {
                                    "type": "object",
                                    "required": ["level", "message"],
                                    "additionalProperties": False,
                                    "properties": {
                                        "event_id": {
                                            "type": "string",
                                            "format": "uuid",
                                        },
                                        "timestamp": {
                                            "type": "string",
                                            "format": "date-time",
                                        },
                                        "level": {
                                            "type": "string",
                                            "enum": [
                                                "DEBUG",
                                                "INFO",
                                                "WARNING",
                                                "ERROR",
                                                "CRITICAL",
                                            ],
                                        },
                                        "message": {
                                            "type": "string",
                                            "minLength": 1,
                                            "maxLength": 4096,
                                        },
                                    },
                                },
                            }
                        },
                    },
                }
            },
        }
    },
)
async def receive_logs(
    server_id: int,
    request: Request,
    server=Depends(current_server_agent),
):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_LOG_PAYLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Log payload is too large.")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length.")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_LOG_PAYLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Log payload is too large.")
        body.extend(chunk)

    try:
        payload = LogBatch.model_validate_json(bytes(body))
    except ValidationError:
        raise HTTPException(status_code=422, detail="Invalid log payload.")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=422, detail="Invalid log payload.")

    received_at = utc_now()
    saved_count = record_server_logs(server["id"], payload.entries, received_at)
    return {
        "accepted": True,
        "server_id": server["id"],
        "count": saved_count,
        "received_at": received_at,
    }


async def server_failure_detection_loop():
    """Run the heartbeat watchdog in the API process."""
    while True:
        try:
            await asyncio.to_thread(detect_server_failures)
        except Exception:
            logger.exception("Remote server failure detection failed.")
        await asyncio.sleep(15)
