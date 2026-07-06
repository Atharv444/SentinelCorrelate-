"""
correlator.py - Sliding-window event matcher and feature vector extractor.
Builds the 10-feature vector used by the Isolation Forest and rule engine.
"""

import json
from datetime import datetime, timedelta, timezone

from simulator.segments import SEGMENTS, get_segment_for_user, is_new_account


async def build_feature_vector(user_id: str, new_event: dict, db_conn) -> tuple[dict, list[str]]:
    """
    Build a 10-feature vector by correlating the new event with recent events
    for the same user within a ±15-minute window.

    Args:
        user_id: The user ID to correlate events for.
        new_event: The newly ingested event dict.
        db_conn: An aiosqlite connection.

    Returns:
        Tuple of (feature_vector dict, list of correlated event IDs).
    """
    segment = get_segment_for_user(user_id)
    seg_config = SEGMENTS[segment]

    # Parse the new event timestamp
    event_ts_str = new_event.get("timestamp", datetime.now(timezone.utc).isoformat())
    try:
        event_ts = datetime.fromisoformat(event_ts_str)
    except (ValueError, TypeError):
        event_ts = datetime.now(timezone.utc)

    # Query all events for this user within ±15 minutes
    window_start = (event_ts - timedelta(minutes=15)).isoformat()
    window_end = (event_ts + timedelta(minutes=15)).isoformat()

    cursor = await db_conn.execute(
        """SELECT id, event_type, category, device_id, ip, amount,
                  beneficiary_id, timestamp, is_attack
           FROM events
           WHERE user_id = ? AND timestamp >= ? AND timestamp <= ?
           ORDER BY timestamp ASC""",
        (user_id, window_start, window_end)
    )
    rows = await cursor.fetchall()

    correlated_event_ids = [row[0] for row in rows]

    # --- Extract the 10 features ---

    # 1. auth_failure_count: count of MFA_FAILURE events in the window
    auth_failure_count = sum(1 for r in rows if r[1] == "MFA_FAILURE")
    # Also count from the new event itself if it's an MFA_FAILURE
    if new_event.get("event_type") == "MFA_FAILURE":
        auth_failure_count += 1

    # 2. new_device_flag: 1.0 if any event in the window has a NEW device
    new_device_in_window = any(
        r[3] and r[3].startswith("D-NEW") for r in rows
    )
    if (new_event.get("device_id") or "").startswith("D-NEW"):
        new_device_in_window = True
    new_device_flag = 1.0 if new_device_in_window else 0.0

    # 3. geo_mismatch_flag: 1.0 if GEO_VELOCITY event in the window
    geo_mismatch = any(r[1] == "GEO_VELOCITY" for r in rows)
    if new_event.get("event_type") == "GEO_VELOCITY":
        geo_mismatch = True
    geo_mismatch_flag = 1.0 if geo_mismatch else 0.0

    # 4. concurrent_session_flag: 1.0 if CONCURRENT_SESSION event in window
    concurrent = any(r[1] == "CONCURRENT_SESSION" for r in rows)
    if new_event.get("event_type") == "CONCURRENT_SESSION":
        concurrent = True
    concurrent_session_flag = 1.0 if concurrent else 0.0

    # 5. has_high_value_tx: 1.0 if any transaction amount > 2x segment avg
    #    OR if there's a HIGH_VALUE_WITHDRAWAL or RTGS with significant amount
    seg_avg = seg_config["avg_tx_amount"]
    has_hvt = any(
        r[2] == "TRANSACTION" and r[5] is not None and r[5] > seg_avg * 0.8
        for r in rows
    )
    if (new_event.get("category") == "TRANSACTION" and
            new_event.get("amount") is not None and
            new_event["amount"] > seg_avg * 0.8):
        has_hvt = True
    has_high_value_tx = 1.0 if has_hvt else 0.0

    # 6. tx_amount_normalized: amount / segment_avg, capped at 1.0
    amount = new_event.get("amount")
    if amount is not None and seg_avg > 0:
        tx_amount_normalized = min(amount / seg_avg, 1.0)
    else:
        # Check if any transaction in the window has an amount
        tx_amounts = [r[5] for r in rows if r[5] is not None]
        if tx_amounts:
            tx_amount_normalized = min(max(tx_amounts) / seg_avg, 1.0)
        else:
            tx_amount_normalized = 0.0

    # 7. time_delta_auth_to_tx: minutes between last MFA_FAILURE and first TRANSACTION
    auth_times = []
    tx_times = []
    for r in rows:
        try:
            ts = datetime.fromisoformat(r[7])
        except (ValueError, TypeError):
            continue
        if r[1] == "MFA_FAILURE":
            auth_times.append(ts)
        if r[2] == "TRANSACTION":
            tx_times.append(ts)

    # Include the new event
    try:
        new_ts = datetime.fromisoformat(new_event.get("timestamp", ""))
    except (ValueError, TypeError):
        new_ts = event_ts

    if new_event.get("event_type") == "MFA_FAILURE":
        auth_times.append(new_ts)
    if new_event.get("category") == "TRANSACTION":
        tx_times.append(new_ts)

    if auth_times and tx_times:
        last_auth = max(auth_times)
        first_tx = min(tx_times)
        time_delta_auth_to_tx = abs((first_tx - last_auth).total_seconds()) / 60.0
    else:
        time_delta_auth_to_tx = 0.0

    # 8. beneficiary_is_new: 1.0 if beneficiary starts with B-NEW
    benef = new_event.get("beneficiary_id") or ""
    benef_new_in_window = any(
        r[6] and r[6].startswith("B-NEW") for r in rows
    )
    if benef and benef.startswith("B-NEW"):
        benef_new_in_window = True
    beneficiary_is_new = 1.0 if benef_new_in_window else 0.0

    # 9. velocity_score: count of all events for this user in the last 60 minutes
    velocity_window_start = (event_ts - timedelta(minutes=60)).isoformat()
    vel_cursor = await db_conn.execute(
        """SELECT COUNT(*) FROM events
           WHERE user_id = ? AND timestamp >= ?""",
        (user_id, velocity_window_start)
    )
    vel_row = await vel_cursor.fetchone()
    velocity_score = float(vel_row[0]) + 1.0  # +1 for the current event not yet saved

    # 10. access_time_anomaly: 1.0 if event is outside segment's typical_hours
    typical_start, typical_end = seg_config["typical_hours"]
    # Use IST (UTC+5:30) for access time check
    ist_offset = timedelta(hours=5, minutes=30)
    event_hour_ist = (event_ts + ist_offset).hour
    access_time_anomaly = 1.0 if (event_hour_ist < typical_start or event_hour_ist >= typical_end) else 0.0

    # Also check for OFF_HOURS_ACCESS event type
    if new_event.get("event_type") == "OFF_HOURS_ACCESS":
        access_time_anomaly = 1.0
    if any(r[1] == "OFF_HOURS_ACCESS" for r in rows):
        access_time_anomaly = 1.0

    # 11. privilege_escalation: 1.0 if PRIVILEGE_ESCALATION event in the window
    # (Used by INSIDER_THREAT pattern, not part of the 10-feature ML vector
    #  but needed for rule engine evaluation)
    priv_esc = any(r[1] == "PRIVILEGE_ESCALATION" for r in rows)
    if new_event.get("event_type") == "PRIVILEGE_ESCALATION":
        priv_esc = True
    privilege_escalation = 1.0 if priv_esc else 0.0

    feature_vector = {
        "auth_failure_count": auth_failure_count,
        "new_device_flag": new_device_flag,
        "geo_mismatch_flag": geo_mismatch_flag,
        "concurrent_session_flag": concurrent_session_flag,
        "has_high_value_tx": has_high_value_tx,
        "tx_amount_normalized": round(tx_amount_normalized, 4),
        "time_delta_auth_to_tx": round(time_delta_auth_to_tx, 2),
        "beneficiary_is_new": beneficiary_is_new,
        "velocity_score": velocity_score,
        "access_time_anomaly": access_time_anomaly,
        "privilege_escalation": privilege_escalation,
    }

    return feature_vector, correlated_event_ids
