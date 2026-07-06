"""
telemetry.py - Telemetry event generator for SentinelCorrelate.
Generates synthetic security telemetry events (MFA failures, new devices, etc.)
"""

import uuid
import random
from datetime import datetime, timezone

from .segments import get_segment_for_user, is_new_account

# Pool of 50 user IDs
USER_POOL = [f"U{i}" for i in range(1001, 1051)]

# Event type weights for random selection
TELEMETRY_EVENT_WEIGHTS = {
    "MFA_FAILURE": 25,
    "NEW_DEVICE": 15,
    "SESSION_ANOMALY": 15,
    "GEO_VELOCITY": 10,
    "OFF_HOURS_ACCESS": 20,
    "CONCURRENT_SESSION": 10,
    "PRIVILEGE_ESCALATION": 5,
}

TELEMETRY_EVENT_TYPES = list(TELEMETRY_EVENT_WEIGHTS.keys())
TELEMETRY_EVENT_PROBS = list(TELEMETRY_EVENT_WEIGHTS.values())

# Indian IP ranges
IP_PREFIXES = ["49", "103", "117", "203"]


def _random_ip() -> str:
    """Generate a realistic Indian IP address."""
    prefix = random.choice(IP_PREFIXES)
    return f"{prefix}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def _device_id(user_id: str) -> str:
    """80% chance known device, 20% chance new device."""
    if random.random() < 0.8:
        return f"D-{user_id}-01"
    else:
        return f"D-NEW-{random.randint(1000, 9999)}"


def generate_telemetry_event(user_id: str = None, event_type: str = None) -> dict:
    """
    Generate a synthetic telemetry event.
    
    Args:
        user_id: If None, pick randomly from the pool of 50 user IDs.
        event_type: If None, pick randomly with weighted distribution.
    
    Returns:
        dict with all event fields populated.
    """
    if user_id is None:
        user_id = random.choice(USER_POOL)
    
    if event_type is None:
        event_type = random.choices(TELEMETRY_EVENT_TYPES, weights=TELEMETRY_EVENT_PROBS, k=1)[0]
    
    segment = get_segment_for_user(user_id)
    device_id = _device_id(user_id)
    ip = _random_ip()
    
    event = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "event_type": event_type,
        "category": "TELEMETRY",
        "device_id": device_id,
        "ip": ip,
        "amount": None,
        "beneficiary_id": None,
        "channel": None,
        "segment": segment,
        "is_new_account": 1 if is_new_account(user_id) else 0,
        "is_attack": 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    
    return event
