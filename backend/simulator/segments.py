"""
segments.py - Behavioral segment definitions for SentinelCorrelate.
Deterministically assigns HNI/RETAIL/CORPORATE based on user_id hash.
"""

import hashlib

SEGMENTS = {
    "HNI": {
        "avg_tx_amount": 500000,
        "tx_freq_per_week": 3,
        "typical_hours": (9, 20),    # 9AM–8PM
        "channels": ["netbanking", "rtgs"],
        "isolation_forest_contamination": 0.05
    },
    "RETAIL": {
        "avg_tx_amount": 15000,
        "tx_freq_per_week": 10,
        "typical_hours": (8, 22),
        "channels": ["upi", "mobile", "netbanking"],
        "isolation_forest_contamination": 0.08
    },
    "CORPORATE": {
        "avg_tx_amount": 2000000,
        "tx_freq_per_week": 20,
        "typical_hours": (9, 18),
        "channels": ["rtgs", "neft", "api"],
        "isolation_forest_contamination": 0.03
    }
}

SEGMENT_NAMES = list(SEGMENTS.keys())  # ["HNI", "RETAIL", "CORPORATE"]


def get_segment_for_user(user_id: str) -> str:
    """
    Deterministically assign a segment based on user_id hash.
    Same user_id always returns the same segment across calls.
    """
    hash_val = int(hashlib.sha256(user_id.encode()).hexdigest(), 16)
    return SEGMENT_NAMES[hash_val % len(SEGMENT_NAMES)]


def is_new_account(user_id: str) -> bool:
    """
    Returns True for user_ids ending in 8 or 9.
    Simulates ~20% new account rate.
    """
    return user_id.rstrip()[-1] in ("8", "9")
