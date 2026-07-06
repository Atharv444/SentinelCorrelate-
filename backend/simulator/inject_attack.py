"""
inject_attack.py - Hardcoded attack sequence for SentinelCorrelate demo.
Fires a fully reproducible account-takeover + cross-account mule pattern.
"""

import asyncio
import uuid
import json
from datetime import datetime, timezone

from .segments import get_segment_for_user, is_new_account, SEGMENTS

# All events use fixed IDs so demo is fully reproducible
ATTACK_SEQUENCE = [
    {"delay_seconds": 0,   "category": "TELEMETRY",    "event_type": "MFA_FAILURE",       "user_id": "U1042", "device_id": "D-NEW-8821", "ip": "203.88.12.4"},
    {"delay_seconds": 8,   "category": "TELEMETRY",    "event_type": "MFA_FAILURE",       "user_id": "U1042", "device_id": "D-NEW-8821", "ip": "203.88.12.4"},
    {"delay_seconds": 15,  "category": "TELEMETRY",    "event_type": "MFA_FAILURE",       "user_id": "U1042", "device_id": "D-NEW-8821", "ip": "203.88.12.4"},
    {"delay_seconds": 22,  "category": "TELEMETRY",    "event_type": "NEW_DEVICE",        "user_id": "U1042", "device_id": "D-NEW-8821"},
    {"delay_seconds": 30,  "category": "TRANSACTION",  "event_type": "NEW_BENEFICIARY",   "user_id": "U1042", "beneficiary_id": "B-NEW-1337", "amount": 500000},
    {"delay_seconds": 38,  "category": "TELEMETRY",    "event_type": "GEO_VELOCITY",      "user_id": "U1042", "ip": "141.22.88.9"},
    {"delay_seconds": 45,  "category": "TRANSACTION",  "event_type": "RTGS",              "user_id": "U1042", "amount": 480000, "beneficiary_id": "B-NEW-1337", "device_id": "D-NEW-8821"},
    # Cross-account mule signal — 2 more users transferring to same beneficiary
    {"delay_seconds": 52,  "category": "TRANSACTION",  "event_type": "RTGS",              "user_id": "U2091", "amount": 350000, "beneficiary_id": "B-NEW-1337", "device_id": "D-NEW-8821"},
    {"delay_seconds": 58,  "category": "TRANSACTION",  "event_type": "RTGS",              "user_id": "U3774", "amount": 275000, "beneficiary_id": "B-NEW-1337", "device_id": "D-NEW-8821"},
]
# Expected outcome: U1042 → CRITICAL (91+), cross-account graph shows 3 users → B-NEW-1337


def _build_event_from_attack_step(step: dict) -> dict:
    """
    Convert an attack sequence step into a full event dict
    compatible with the ingestion pipeline.
    """
    user_id = step["user_id"]
    segment = get_segment_for_user(user_id)
    
    event = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "event_type": step["event_type"],
        "category": step["category"],
        "device_id": step.get("device_id"),
        "ip": step.get("ip"),
        "amount": step.get("amount"),
        "beneficiary_id": step.get("beneficiary_id"),
        "channel": None,
        "segment": segment,
        "is_new_account": 1 if is_new_account(user_id) else 0,
        "is_attack": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    
    return event


async def run_attack_sequence(ingest_pipeline_fn, websocket_broadcast_fn=None):
    """
    Fire the exact ATTACK_SEQUENCE with asyncio.sleep(delay_seconds) between events.
    Each event calls the full ingestion pipeline.
    
    DO NOT randomize anything — attack sequence must be 100% reproducible.
    
    Args:
        ingest_pipeline_fn: Async function that takes an event dict and processes it
                           through the full pipeline (correlator → scorer → explainer → broadcaster).
        websocket_broadcast_fn: Optional async function to broadcast events via WebSocket.
    """
    start_time = asyncio.get_event_loop().time()
    
    for i, step in enumerate(ATTACK_SEQUENCE):
        # Wait until the correct delay from start
        elapsed = asyncio.get_event_loop().time() - start_time
        wait_time = step["delay_seconds"] - elapsed
        if wait_time > 0:
            await asyncio.sleep(wait_time)
        
        # Build the event
        event = _build_event_from_attack_step(step)
        
        print(f"[ATTACK] Step {i+1}/{len(ATTACK_SEQUENCE)}: "
              f"{step['event_type']} for {step['user_id']} "
              f"(delay={step['delay_seconds']}s)")
        
        # Run through full pipeline
        await ingest_pipeline_fn(event)
    
    print("[ATTACK] Sequence complete.")
