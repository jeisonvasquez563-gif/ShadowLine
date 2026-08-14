import logging

import requests

logger = logging.getLogger("shadowline.notify")


def send_webhook(
    url: str | None,
    scan_id: int,
    started_at: str,
    findings: list[dict],
    timeout: int = 10,
) -> bool:
    if not url:
        return False

    payload = {
        "scan_id": scan_id,
        "started_at": started_at,
        "findings": findings,
        "report_url": None,
    }
    try:
        response = requests.post(url, json=payload, timeout=timeout)
        response.raise_for_status()
        return True
    except requests.RequestException as exc:
        logger.warning("Webhook delivery failed: %s", exc)
        return False
