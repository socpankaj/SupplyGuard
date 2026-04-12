"""
slack.py - Sends risk alerts to a Slack webhook.

Triggered for HIGH and CRITICAL risk results.
Uses the Slack Incoming Webhooks API (no SDK required).
"""

import json
import logging
import urllib.request
import urllib.error
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

# Risk level → Slack message color
LEVEL_COLOR = {
    "LOW": "#36a64f",       # green
    "MEDIUM": "#ffcc00",    # yellow
    "HIGH": "#ff6600",      # orange
    "CRITICAL": "#cc0000",  # red
}

LEVEL_EMOJI = {
    "LOW": ":white_check_mark:",
    "MEDIUM": ":warning:",
    "HIGH": ":rotating_light:",
    "CRITICAL": ":skull_and_crossbones:",
}


def _build_payload(
    package: str,
    old_version: str,
    new_version: str,
    risk_level: str,
    reason: str,
    action: str,
    ecosystem: str,
    llm_verdict: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct the Slack message payload using Block Kit."""
    color = LEVEL_COLOR.get(risk_level.upper(), "#888888")
    emoji = LEVEL_EMOJI.get(risk_level.upper(), ":question:")

    change_str = f"{old_version} → {new_version}"
    title = f"{emoji} SupplyGuard Alert: {risk_level} risk in `{package}`"

    fields = [
        {"title": "Package", "value": f"`{package}`", "short": True},
        {"title": "Ecosystem", "value": ecosystem.upper(), "short": True},
        {"title": "Version Change", "value": change_str, "short": True},
        {"title": "Risk Level", "value": risk_level, "short": True},
        {"title": "Action", "value": action, "short": True},
        {"title": "Reasons", "value": reason, "short": False},
    ]

    if llm_verdict:
        fields.append({"title": "LLM Verdict", "value": llm_verdict, "short": False})

    return {
        "attachments": [
            {
                "color": color,
                "title": title,
                "fields": fields,
                "footer": "SupplyGuard CI Scanner",
                "mrkdwn_in": ["fields"],
            }
        ]
    }


def send_alert(
    webhook_url: str,
    package: str,
    old_version: str,
    new_version: str,
    risk_level: str,
    reason: str,
    action: str = "BLOCKED",
    ecosystem: str = "unknown",
    llm_verdict: Optional[str] = None,
    timeout: int = 10,
) -> bool:
    """
    Post a risk alert to Slack via webhook URL.

    Args:
        webhook_url:  Slack Incoming Webhook URL.
        package:      Package name.
        old_version:  Previous version.
        new_version:  New version.
        risk_level:   'HIGH' or 'CRITICAL'.
        reason:       Human-readable explanation (matched rule descriptions).
        action:       'BLOCKED' or 'FLAGGED'.
        ecosystem:    'pypi' or 'npm'.
        llm_verdict:  Optional LLM analysis summary.
        timeout:      HTTP request timeout in seconds.

    Returns:
        True if the message was delivered successfully.
    """
    if not webhook_url:
        logger.warning("No Slack webhook URL configured; skipping alert for %s", package)
        return False

    payload = _build_payload(
        package=package,
        old_version=old_version,
        new_version=new_version,
        risk_level=risk_level,
        reason=reason,
        action=action,
        ecosystem=ecosystem,
        llm_verdict=llm_verdict,
    )

    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                logger.info("Slack alert sent for %s (%s)", package, risk_level)
                return True
            else:
                logger.warning(
                    "Slack webhook returned status %d for %s", resp.status, package
                )
                return False
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode(errors="replace")
        logger.error(
            "Slack webhook HTTP error %d for %s: %s", exc.code, package, body_text
        )
        return False
    except (urllib.error.URLError, OSError) as exc:
        logger.error("Slack webhook request failed for %s: %s", package, exc)
        return False


def send_alerts_for_results(
    results: list,
    webhook_url: str,
    alert_levels: tuple = ("HIGH", "CRITICAL"),
) -> None:
    """
    Send Slack alerts for all results at or above the alert threshold.

    Args:
        results:      List of RiskResult objects.
        webhook_url:  Slack Incoming Webhook URL.
        alert_levels: Tuple of levels that trigger alerts.
    """
    for result in results:
        if result.level.upper() not in [lvl.upper() for lvl in alert_levels]:
            continue

        llm_verdict = None
        if hasattr(result, "llm_analysis") and result.llm_analysis:
            llm_verdict = (
                f"{result.llm_analysis.get('verdict', '?')} "
                f"({result.llm_analysis.get('confidence', '?')} confidence) — "
                f"{result.llm_analysis.get('reason', '')}"
            )

        send_alert(
            webhook_url=webhook_url,
            package=result.name,
            old_version=result.old_version,
            new_version=result.new_version,
            risk_level=result.level,
            reason=result.summary,
            action="BLOCKED" if result.level in ("HIGH", "CRITICAL") else "FLAGGED",
            ecosystem=result.ecosystem,
            llm_verdict=llm_verdict,
        )
