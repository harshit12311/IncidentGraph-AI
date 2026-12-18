from database.storage import record_user_website_observation
from safe_http import safe_check


def monitor_user_website(website):
    """Safely monitor one website registered by a platform user."""
    website_id = website["website_id"]
    user_id = website["user_id"]
    name = website["name"]
    url = website["url"]
    expected_status = website.get("expected_status_code", 200)
    timeout = website.get("timeout_seconds", 10)
    observation = safe_check(url, timeout=timeout)
    status_code = observation["status_code"]
    response_time_ms = observation["response_time_ms"]
    error_type = observation["error_type"]
    error_message = observation["error_message"]

    available = not error_type and status_code == expected_status
    if not error_type and status_code != expected_status:
        error_type = "http_failure"
        error_message = (
            f"Unexpected HTTP status: {status_code}; expected {expected_status}"
        )
    if available and response_time_ms >= 2000:
        available = False
        error_type = "slow_response"
        error_message = f"Slow response: {response_time_ms} ms"

    incident_id = record_user_website_observation(
        user_id=user_id,
        website_id=website_id,
        website_name=name,
        url=url,
        status_code=status_code,
        response_time_ms=response_time_ms,
        available=available,
        error_type=error_type,
        error_message=error_message,
        ssl_expires_at=observation["ssl_expires_at"],
        ssl_days_remaining=observation["ssl_days_remaining"],
        ssl_warning_days=website.get("ssl_warning_days", 14),
    )
    if incident_id:
        print(f"User website incident: {incident_id} | {name}")
