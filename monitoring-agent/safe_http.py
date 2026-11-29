import http.client
import ipaddress
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit


def validate_public_url(url):
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("Control characters are not allowed in URLs.")

    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid website URL.")

    hostname = parsed.hostname.encode("idna").decode("ascii")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if not 1 <= port <= 65535:
        raise ValueError("Invalid port.")

    try:
        addresses = [ipaddress.ip_address(hostname)]
    except ValueError:
        try:
            results = socket.getaddrinfo(
                hostname, port, type=socket.SOCK_STREAM
            )
        except socket.gaierror as error:
            raise ValueError("Website DNS lookup failed.") from error

        addresses = sorted(
            {
                ipaddress.ip_address(result[4][0])
                for result in results
            },
            key=lambda address: (address.version != 4, str(address)),
        )

    if not addresses or any(not address.is_global for address in addresses):
        raise ValueError("Website resolves to a non-public IP address.")

    return parsed, hostname, port, addresses


def safe_get(url, timeout=10, max_redirects=3):
    """Return an HTTP status code, preserving the legacy monitoring API."""
    observation = safe_check(url, timeout=timeout, max_redirects=max_redirects)
    if observation["error_type"]:
        message = observation["error_message"] or "Website check failed."
        if observation["error_type"] in ("dns_failure", "invalid_target", "redirect_limit"):
            raise ValueError(message)
        if observation["error_type"] == "tls_error":
            raise ssl.SSLError(message)
        if observation["error_type"] == "timeout":
            raise TimeoutError(message)
        raise ConnectionError(message)
    return observation["status_code"]


def safe_check(url, timeout=10, max_redirects=3):
    """Check a public URL and return bounded, structured transport evidence."""
    started = time.perf_counter()
    if not isinstance(timeout, (int, float)) or not 0 < timeout <= 300:
        raise ValueError("Check timeout must be greater than zero and at most 300 seconds.")
    deadline = started + timeout
    current_url = url
    certificate_expires_at = None
    status_code = None

    for redirect_count in range(max_redirects + 1):
        certificate_expires_at = None
        try:
            parsed, hostname, port, addresses = validate_public_url(current_url)
        except ValueError as error:
            error_type = (
                "dns_failure"
                if "DNS lookup failed" in str(error)
                else "invalid_target"
            )
            return _check_result(
                started, status_code, certificate_expires_at, error_type, str(error)
            )

        path = quote(
            parsed.path or "/",
            safe="/%:@!$&'()*+,;=-._~",
        )
        if parsed.query:
            path += "?" + quote(
                parsed.query,
                safe="/%?:@!$&'()*+,;=-._~&=",
            )

        host_header = f"[{hostname}]" if ":" in hostname else hostname
        if port not in (80, 443):
            host_header += f":{port}"

        last_error = None
        response_received = False
        error_type = "connection_error"

        for address in addresses:
            raw_socket = None
            connection = None

            try:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    error_type = "timeout"
                    last_error = TimeoutError("Website check deadline exceeded.")
                    break
                raw_socket = socket.create_connection(
                    (str(address), port), timeout=remaining
                )

                if parsed.scheme == "https":
                    context = ssl.create_default_context()
                    connection = context.wrap_socket(
                        raw_socket, server_hostname=hostname
                    )
                    certificate = connection.getpeercert()
                    not_after = certificate.get("notAfter")
                    if not_after:
                        expires_timestamp = ssl.cert_time_to_seconds(not_after)
                        certificate_expires_at = datetime.fromtimestamp(
                            expires_timestamp, timezone.utc
                        ).isoformat()
                else:
                    connection = raw_socket

                connection.settimeout(max(0.001, deadline - time.perf_counter()))
                request = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {host_header}\r\n"
                    "User-Agent: IncidentGraph-AI-Monitor/1.0\r\n"
                    "Accept: */*\r\n"
                    "Connection: close\r\n\r\n"
                )

                connection.sendall(request.encode("ascii"))
                response = http.client.HTTPResponse(connection)
                response.begin()

                status_code = response.status
                location = response.getheader("Location")
                response.close()
                response_received = True
                break

            except socket.timeout as error:
                error_type = "timeout"
                last_error = error
            except ssl.SSLError as error:
                error_type = "tls_error"
                last_error = error
                remaining = deadline - time.perf_counter()
                if remaining > 0:
                    certificate_expires_at = _read_certificate_expiry(
                        address, hostname, port, remaining
                    ) or certificate_expires_at
            except (OSError, http.client.HTTPException) as error:
                last_error = error

            finally:
                if connection is not None:
                    connection.close()
                elif raw_socket is not None:
                    raw_socket.close()

        if not response_received:
            message = (
                f"Could not connect to any validated public IP for {hostname}"
            )
            if last_error:
                message = f"{message}: {type(last_error).__name__}"
            return _check_result(
                started,
                status_code,
                certificate_expires_at,
                error_type,
                message,
            )

        if status_code not in (301, 302, 303, 307, 308):
            return _check_result(
                started, status_code, certificate_expires_at, None, None
            )

        if not location:
            return _check_result(
                started, status_code, certificate_expires_at, None, None
            )

        if redirect_count >= max_redirects:
            return _check_result(
                started,
                status_code,
                certificate_expires_at,
                "redirect_limit",
                "Maximum redirect limit exceeded.",
            )

        current_url = urljoin(current_url, location)

    return _check_result(
        started,
        status_code,
        certificate_expires_at,
        "redirect_limit",
        "Maximum redirect limit exceeded.",
    )


def _check_result(started, status_code, certificate_expires_at, error_type, message):
    now = datetime.now(timezone.utc)
    expires_at = (
        datetime.fromisoformat(certificate_expires_at)
        if certificate_expires_at
        else None
    )
    return {
        "status_code": status_code,
        "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "ssl_expires_at": certificate_expires_at,
        "ssl_days_remaining": (
            round((expires_at - now).total_seconds() / 86400, 2)
            if expires_at
            else None
        ),
        "error_type": error_type,
        "error_message": message,
    }


def _read_certificate_expiry(address, hostname, port, timeout):
    """Read certificate expiry metadata after a verified TLS handshake fails."""
    raw_socket = None
    connection = None
    try:
        raw_socket = socket.create_connection(
            (str(address), port), timeout=timeout
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = context.wrap_socket(raw_socket, server_hostname=hostname)
        not_after = connection.getpeercert().get("notAfter")
        if not_after:
            return datetime.fromtimestamp(
                ssl.cert_time_to_seconds(not_after), timezone.utc
            ).isoformat()
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        if connection is not None:
            connection.close()
        elif raw_socket is not None:
            raw_socket.close()
    return None