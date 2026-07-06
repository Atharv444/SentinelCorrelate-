"""
cross_account.py - Cross-account coordinated attack detector for SentinelCorrelate.
Detects shared devices, shared beneficiaries, and shared IP subnets across users.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone

CROSS_ACCOUNT_RULES = [
    {
        "signal_type": "SHARED_DEVICE",
        "description": "Same device fingerprint used across multiple accounts",
        "threshold": 3,           # >3 unique users from same device
        "window_minutes": 30,
        "risk_boost": 60
    },
    {
        "signal_type": "SHARED_BENEFICIARY",
        "description": "Same beneficiary receiving from multiple unrelated users",
        "threshold": 2,           # >2 unrelated source accounts
        "window_minutes": 60,
        "risk_boost": 55
    },
    {
        "signal_type": "SHARED_IP_SUBNET",
        "description": "Multiple accounts from same /24 IP subnet",
        "threshold": 5,           # >5 accounts
        "window_minutes": 30,
        "risk_boost": 40
    }
]


def _extract_subnet(ip: str) -> str | None:
    """Extract /24 subnet from an IP address (first 3 octets)."""
    if not ip:
        return None
    parts = ip.split(".")
    if len(parts) >= 3:
        return ".".join(parts[:3]) + ".0/24"
    return None


async def detect_cross_account_signals(new_event: dict, db_conn) -> list[dict]:
    """
    Detect cross-account coordinated attack signals by checking for
    shared devices, shared beneficiaries, and shared IP subnets.

    Args:
        new_event: The newly ingested event dict.
        db_conn: An aiosqlite connection.

    Returns:
        List of signal dicts — always returned when the threshold is met
        (so the boost is applied to scoring), but only inserted into the
        cross_account_signals table once per window to avoid duplicates.
    """
    detected_signals = []  # Always returned for scoring + broadcast
    new_signals = []       # Only those that need DB insertion
    now = datetime.now(timezone.utc)

    # --- SHARED_DEVICE check ---
    device_id = new_event.get("device_id")
    if device_id:
        rule = CROSS_ACCOUNT_RULES[0]  # SHARED_DEVICE
        window_start = (now - timedelta(minutes=rule["window_minutes"])).isoformat()

        cursor = await db_conn.execute(
            """SELECT DISTINCT user_id FROM events
               WHERE device_id = ? AND timestamp >= ?""",
            (device_id, window_start)
        )
        rows = await cursor.fetchall()
        distinct_users = [r[0] for r in rows]

        # Include the current event's user if not already in the list
        if new_event.get("user_id") not in distinct_users:
            distinct_users.append(new_event["user_id"])

        if len(distinct_users) > rule["threshold"]:
            signal = {
                "id": str(uuid.uuid4()),
                "signal_type": rule["signal_type"],
                "signal_value": device_id,
                "affected_user_ids": json.dumps(distinct_users),
                "event_count": len(distinct_users),
                "window_minutes": rule["window_minutes"],
                "risk_boost": rule["risk_boost"],
                "detected_at": now.isoformat()
            }
            detected_signals.append(signal)

            # Only insert if not already in DB for this window
            cursor = await db_conn.execute(
                """SELECT 1 FROM cross_account_signals
                   WHERE signal_type = ? AND signal_value = ? AND detected_at >= ?""",
                (rule["signal_type"], device_id, window_start)
            )
            if not await cursor.fetchone():
                new_signals.append(signal)

    # --- SHARED_BENEFICIARY check ---
    beneficiary_id = new_event.get("beneficiary_id")
    if beneficiary_id:
        rule = CROSS_ACCOUNT_RULES[1]  # SHARED_BENEFICIARY
        window_start = (now - timedelta(minutes=rule["window_minutes"])).isoformat()

        cursor = await db_conn.execute(
            """SELECT DISTINCT user_id FROM events
               WHERE beneficiary_id = ? AND timestamp >= ?""",
            (beneficiary_id, window_start)
        )
        rows = await cursor.fetchall()
        distinct_users = [r[0] for r in rows]

        if new_event.get("user_id") not in distinct_users:
            distinct_users.append(new_event["user_id"])

        if len(distinct_users) > rule["threshold"]:
            signal = {
                "id": str(uuid.uuid4()),
                "signal_type": rule["signal_type"],
                "signal_value": beneficiary_id,
                "affected_user_ids": json.dumps(distinct_users),
                "event_count": len(distinct_users),
                "window_minutes": rule["window_minutes"],
                "risk_boost": rule["risk_boost"],
                "detected_at": now.isoformat()
            }
            detected_signals.append(signal)

            # Only insert if not already in DB for this window
            cursor = await db_conn.execute(
                """SELECT 1 FROM cross_account_signals
                   WHERE signal_type = ? AND signal_value = ? AND detected_at >= ?""",
                (rule["signal_type"], beneficiary_id, window_start)
            )
            if not await cursor.fetchone():
                new_signals.append(signal)

    # --- SHARED_IP_SUBNET check ---
    ip = new_event.get("ip")
    subnet = _extract_subnet(ip) if ip else None
    if subnet:
        rule = CROSS_ACCOUNT_RULES[2]  # SHARED_IP_SUBNET
        window_start = (now - timedelta(minutes=rule["window_minutes"])).isoformat()

        # Extract the first 3 octets for LIKE matching
        subnet_prefix = ".".join(ip.split(".")[:3]) + "."

        cursor = await db_conn.execute(
            """SELECT DISTINCT user_id FROM events
               WHERE ip LIKE ? AND timestamp >= ?""",
            (subnet_prefix + "%", window_start)
        )
        rows = await cursor.fetchall()
        distinct_users = [r[0] for r in rows]

        if new_event.get("user_id") not in distinct_users:
            distinct_users.append(new_event["user_id"])

        if len(distinct_users) > rule["threshold"]:
            signal = {
                "id": str(uuid.uuid4()),
                "signal_type": rule["signal_type"],
                "signal_value": subnet,
                "affected_user_ids": json.dumps(distinct_users),
                "event_count": len(distinct_users),
                "window_minutes": rule["window_minutes"],
                "risk_boost": rule["risk_boost"],
                "detected_at": now.isoformat()
            }
            detected_signals.append(signal)

            # Only insert if not already in DB for this window
            cursor = await db_conn.execute(
                """SELECT 1 FROM cross_account_signals
                   WHERE signal_type = ? AND signal_value = ? AND detected_at >= ?""",
                (rule["signal_type"], subnet, window_start)
            )
            if not await cursor.fetchone():
                new_signals.append(signal)

    # --- Insert only NEW signals into cross_account_signals table ---
    for signal in new_signals:
        await db_conn.execute(
            """INSERT INTO cross_account_signals
               (id, signal_type, signal_value, affected_user_ids,
                event_count, window_minutes, risk_boost, detected_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                signal["id"], signal["signal_type"], signal["signal_value"],
                signal["affected_user_ids"], signal["event_count"],
                signal["window_minutes"], signal["risk_boost"],
                signal["detected_at"]
            )
        )
    
    if new_signals:
        await db_conn.commit()

    # Return ALL detected signals (for scoring), not just new ones
    return detected_signals
