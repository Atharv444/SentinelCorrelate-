"""
transactions.py - Transaction event generator for SentinelCorrelate.
Generates synthetic financial transaction events scaled to user segments.
"""

import uuid
import random
from datetime import datetime, timezone

from .segments import SEGMENTS, get_segment_for_user, is_new_account

# Pool of 50 user IDs
USER_POOL = [f"U{i}" for i in range(1001, 1051)]

# Transaction event types with equal weights for random selection
TRANSACTION_EVENT_TYPES = [
    "RTGS", "NEFT", "UPI", "NEW_BENEFICIARY",
    "HIGH_VALUE_WITHDRAWAL", "INTERNATIONAL_WIRE", "PROFILE_MODIFICATION"
]


def _beneficiary_id(user_id: str) -> str:
    """70% known beneficiary, 30% new beneficiary."""
    if random.random() < 0.7:
        return f"B-{user_id}-{random.randint(1, 5)}"
    else:
        return f"B-NEW-{random.randint(1000, 9999)}"


def _device_id(user_id: str) -> str:
    """80% chance known device, 20% chance new device."""
    if random.random() < 0.8:
        return f"D-{user_id}-01"
    else:
        return f"D-NEW-{random.randint(1000, 9999)}"


def _random_ip() -> str:
    """Generate a realistic Indian IP address."""
    prefix = random.choice(["49", "103", "117", "203"])
    return f"{prefix}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def generate_transaction_event(user_id: str = None, event_type: str = None) -> dict:
    """
    Generate a synthetic transaction event.
    
    Args:
        user_id: If None, pick randomly from the pool of 50 user IDs.
        event_type: If None, pick randomly from transaction event types.
    
    Returns:
        dict with all event fields populated. Amount is scaled to the user's
        segment avg_tx_amount ± 40% random variance.
    """
    if user_id is None:
        user_id = random.choice(USER_POOL)
    
    if event_type is None:
        event_type = random.choice(TRANSACTION_EVENT_TYPES)
    
    segment = get_segment_for_user(user_id)
    seg_config = SEGMENTS[segment]
    
    # Amount scaled to segment average ± 40% variance
    avg = seg_config["avg_tx_amount"]
    variance = avg * 0.4
    amount = round(random.uniform(avg - variance, avg + variance), 2)
    
    # Channel from segment's typical channels
    channel = random.choice(seg_config["channels"])
    
    beneficiary_id = _beneficiary_id(user_id)
    device_id = _device_id(user_id)
    ip = _random_ip()
    
    event = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "event_type": event_type,
        "category": "TRANSACTION",
        "device_id": device_id,
        "ip": ip,
        "amount": amount,
        "beneficiary_id": beneficiary_id,
        "channel": channel,
        "segment": segment,
        "is_new_account": 1 if is_new_account(user_id) else 0,
        "is_attack": 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    
    return event
