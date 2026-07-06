"""
rule_engine.py - Pattern library and risk boost calculator for SentinelCorrelate.
Checks feature vectors against 5 defined attack patterns and returns matched patterns + risk boost.
"""

# Pattern conditions must check exact keys in feature_vector — no fuzzy matching
PATTERNS = [
    {
        "id": "ATO_SIGNAL",
        "name": "Account Takeover Signal",
        "description": "MFA failure followed by high-value transfer within 10 minutes",
        "conditions": {"auth_failure_count": (">=", 1), "time_delta_auth_to_tx": ("<=", 10), "has_high_value_tx": True},
        "risk_boost": 40
    },
    {
        "id": "MULE_SETUP",
        "name": "Mule Account Setup",
        "description": "New device + new beneficiary + transfer in the same session",
        "conditions": {"new_device_flag": True, "beneficiary_is_new": True, "has_high_value_tx": True},
        "risk_boost": 50
    },
    {
        "id": "IMPOSSIBLE_GEO",
        "name": "Impossible Geo-Velocity",
        "description": "Login from geographically impossible location within timeframe",
        "conditions": {"geo_mismatch_flag": True},
        "risk_boost": 35
    },
    {
        "id": "SESSION_HIJACK",
        "name": "Session Hijack Indicator",
        "description": "Concurrent sessions detected alongside high-value transaction",
        "conditions": {"concurrent_session_flag": True, "has_high_value_tx": True},
        "risk_boost": 45
    },
    {
        "id": "INSIDER_THREAT",
        "name": "Insider Threat Indicator",
        "description": "Off-hours access combined with privilege escalation",
        "conditions": {"access_time_anomaly": True, "privilege_escalation": True},
        "risk_boost": 30
    }
]


def _check_condition(feature_vector: dict, key: str, condition) -> bool:
    """
    Check a single condition against a feature vector value.
    
    Condition can be:
        - True: checks that the value is truthy (> 0 for floats, > 0 for ints)
        - A tuple like (">=", 1): comparison operator with threshold
    """
    value = feature_vector.get(key)
    if value is None:
        return False

    if isinstance(condition, tuple):
        operator, threshold = condition
        if operator == ">=":
            return value >= threshold
        elif operator == "<=":
            return value <= threshold
        elif operator == ">":
            return value > threshold
        elif operator == "<":
            return value < threshold
        elif operator == "==":
            return value == threshold
        else:
            return False
    elif condition is True:
        # For boolean-like checks: value must be truthy
        # For floats, 1.0 is truthy, 0.0 is not
        if isinstance(value, (int, float)):
            return value > 0
        return bool(value)
    else:
        return value == condition


def evaluate_patterns(feature_vector: dict) -> tuple[list[str], int]:
    """
    Evaluate all 5 patterns against the feature vector.
    
    Args:
        feature_vector: Dict with the 10 feature keys.
    
    Returns:
        Tuple of (list of matched pattern IDs, total risk boost sum).
    """
    matched_patterns = []
    total_boost = 0

    for pattern in PATTERNS:
        conditions = pattern["conditions"]
        all_match = True
        
        for key, condition in conditions.items():
            if not _check_condition(feature_vector, key, condition):
                all_match = False
                break
        
        if all_match:
            matched_patterns.append(pattern["id"])
            total_boost += pattern["risk_boost"]

    return matched_patterns, total_boost


def get_pattern_by_id(pattern_id: str) -> dict | None:
    """Get a pattern definition by its ID."""
    for p in PATTERNS:
        if p["id"] == pattern_id:
            return p
    return None
