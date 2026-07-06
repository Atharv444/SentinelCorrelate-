"""
explainer.py - Human-readable explanation string builder for SentinelCorrelate.
Generates the explainability string that accompanies every incident.
"""

from datetime import datetime, timedelta, timezone

from simulator.segments import SEGMENTS, is_new_account
from engine.rule_engine import get_pattern_by_id


def build_explanation(
    user_id: str,
    segment: str,
    risk_score: float,
    ml_score: float,
    rule_score: float,
    pattern_hits: list[str],
    feature_vector: dict,
    correlated_events: list[str],
    action_taken: str,
    cert_in_deadline: str
) -> str:
    """
    Build the human-readable explanation string matching the exact format
    from the spec's 'Explainability String Format' section.

    Args:
        user_id: The affected user ID.
        segment: The user's behavioral segment.
        risk_score: Final composite risk score.
        ml_score: ML contribution to the risk score.
        rule_score: Rule engine contribution.
        pattern_hits: List of matched pattern IDs.
        feature_vector: The 10-feature vector dict.
        correlated_events: List of correlated event IDs.
        action_taken: The RBAC action taken.
        cert_in_deadline: ISO 8601 deadline timestamp.

    Returns:
        Multi-line explanation string.
    """
    # Determine risk tier
    tier = (
        "CRITICAL" if risk_score >= 81 else
        "HIGH" if risk_score >= 61 else
        "MEDIUM" if risk_score >= 31 else
        "LOW"
    )

    # Build lines
    lines = []
    lines.append(f"Risk Score: {int(risk_score)} | Tier: {tier}")
    lines.append("-" * 43)  # separator line

    lines.append(f"Signals detected for User {user_id} ({segment.capitalize() if segment != 'HNI' else 'HNI'} segment):")
    lines.append("")

    # ML anomaly line
    ml_int = int(round(ml_score))
    lines.append(f"  [+{ml_int:02d}] ML anomaly -- behavior deviates significantly from {segment.capitalize() if segment != 'HNI' else 'HNI'} baseline")

    # Pattern hit lines
    for pattern_id in pattern_hits:
        pattern = get_pattern_by_id(pattern_id)
        if pattern:
            boost = pattern["risk_boost"]
            name = pattern["name"]

            lines.append(f"  [+{boost:02d}] PATTERN: {name}")

            # Add detail line based on pattern type
            if pattern_id == "ATO_SIGNAL":
                auth_count = feature_vector.get("auth_failure_count", 0)
                # Find amount from feature vector context
                amount = feature_vector.get("tx_amount_normalized", 0)
                time_delta = feature_vector.get("time_delta_auth_to_tx", 0)
                lines.append(f"        MFA failed {auth_count}x -> high-value transfer within {int(time_delta)} minutes")
            elif pattern_id == "MULE_SETUP":
                lines.append(f"        New device + new beneficiary + transfer in the same session")
            elif pattern_id == "IMPOSSIBLE_GEO":
                lines.append(f"        Login from geographically impossible location within timeframe")
            elif pattern_id == "SESSION_HIJACK":
                lines.append(f"        Concurrent sessions detected alongside high-value transaction")
            elif pattern_id == "INSIDER_THREAT":
                lines.append(f"        Off-hours access combined with privilege escalation")

    # Additional signal lines based on feature vector
    if feature_vector.get("new_device_flag", 0) > 0 and "MULE_SETUP" not in pattern_hits:
        lines.append(f"  [+15] NEW_DEVICE -- New device not in user's registered devices")

    if feature_vector.get("beneficiary_is_new", 0) > 0 and "MULE_SETUP" not in pattern_hits:
        lines.append(f"  [+08] BENEFICIARY_NEW -- Transfer to new beneficiary (first-time)")

    if feature_vector.get("access_time_anomaly", 0) > 0 and "INSIDER_THREAT" not in pattern_hits:
        seg_config = SEGMENTS.get(segment, {})
        typical = seg_config.get("typical_hours", (8, 22))
        lines.append(f"  [+07] OFF_HOURS -- Access outside {typical[0]:02d}:00-{typical[1]:02d}:00 {segment.capitalize() if segment != 'HNI' else 'HNI'} window")

    lines.append("")

    # Action line
    action_desc = _action_description(action_taken, user_id)
    lines.append(f"Action: {action_desc}")

    # CERT-In SLA line
    if cert_in_deadline:
        try:
            deadline = datetime.fromisoformat(cert_in_deadline)
            now = datetime.now(timezone.utc)
            remaining = deadline - now
            hours_remaining = max(0, remaining.total_seconds() / 3600)
            h = int(hours_remaining)
            m = int((hours_remaining - h) * 60)
            # Adjust to IST before formatting
            deadline_ist = deadline + timedelta(hours=5, minutes=30)
            lines.append(f"CERT-In SLA: Mandatory disclosure required by {deadline_ist.strftime('%H:%M')} IST ({h}h {m}m remaining)")
        except (ValueError, TypeError):
            lines.append(f"CERT-In SLA: Mandatory disclosure deadline set")

    # Account/segment/status line
    last_4 = user_id[-4:] if len(user_id) >= 4 else user_id
    masked_account = f"XXXX-XXXX-{last_4}"
    status = "PROVISIONAL (new account)" if is_new_account(user_id) else "ACTIVE"
    lines.append(f"Account: {masked_account} | Segment: {segment} | Status: {status}")

    return "\n".join(lines)


def _action_description(action_taken: str, user_id: str) -> str:
    """Convert action code to human-readable description."""
    if action_taken == "SUSPENDED":
        return f"Session suspended. Transaction blocked. Incident raised."
    elif action_taken == "BLOCKED":
        return f"Transaction blocked. Incident raised."
    elif action_taken == "MFA_CHALLENGE":
        return f"Additional MFA challenge issued. Incident raised."
    elif action_taken == "LOGGED":
        return f"Activity logged for monitoring. No immediate action required."
    else:
        return f"Activity logged."
