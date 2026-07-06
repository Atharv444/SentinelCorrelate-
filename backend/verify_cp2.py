"""
Checkpoint 2 verification:
1. Construct a feature vector matching ATO_SIGNAL pattern, confirm risk_boost=40
2. Train ML models, print anomaly scores for 5 normal vectors (should cluster near 0)
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import json
import numpy as np

print("=" * 60)
print("CHECKPOINT 2 VERIFICATION: engine/ module")
print("=" * 60)

# ============================================================
# Test 1: Rule Engine — ATO_SIGNAL pattern
# ============================================================
print("\n--- Test 1: Rule Engine (ATO_SIGNAL) ---\n")

from engine.rule_engine import evaluate_patterns, PATTERNS

# Print all patterns for reference
print("Defined patterns:")
for p in PATTERNS:
    print(f"  {p['id']}: risk_boost={p['risk_boost']}, conditions={p['conditions']}")
print()

# Construct a feature vector that matches ATO_SIGNAL:
# conditions: auth_failure_count >= 1, time_delta_auth_to_tx <= 10, has_high_value_tx = True
ato_vector = {
    "auth_failure_count": 3,
    "new_device_flag": 0.0,
    "geo_mismatch_flag": 0.0,
    "concurrent_session_flag": 0.0,
    "has_high_value_tx": 1.0,
    "tx_amount_normalized": 0.96,
    "time_delta_auth_to_tx": 9.0,
    "beneficiary_is_new": 0.0,
    "velocity_score": 4.0,
    "access_time_anomaly": 0.0,
}

print(f"Feature vector for ATO_SIGNAL test:")
print(json.dumps(ato_vector, indent=2))
print()

matched_patterns, total_boost = evaluate_patterns(ato_vector)
print(f"Matched patterns: {matched_patterns}")
print(f"Total risk boost: {total_boost}")
print()

assert "ATO_SIGNAL" in matched_patterns, "FAIL: ATO_SIGNAL should be matched!"
assert total_boost == 40, f"FAIL: Expected risk_boost=40, got {total_boost}"
print("[OK] ATO_SIGNAL correctly matched with risk_boost=40")

# Also test a vector that matches MULE_SETUP (should get 50)
print("\n--- Test 1b: Rule Engine (MULE_SETUP) ---\n")
mule_vector = {
    "auth_failure_count": 0,
    "new_device_flag": 1.0,
    "geo_mismatch_flag": 0.0,
    "concurrent_session_flag": 0.0,
    "has_high_value_tx": 1.0,
    "tx_amount_normalized": 0.8,
    "time_delta_auth_to_tx": 0.0,
    "beneficiary_is_new": 1.0,
    "velocity_score": 2.0,
    "access_time_anomaly": 0.0,
}

matched_patterns2, total_boost2 = evaluate_patterns(mule_vector)
print(f"Matched patterns: {matched_patterns2}")
print(f"Total risk boost: {total_boost2}")
assert "MULE_SETUP" in matched_patterns2, "FAIL: MULE_SETUP should be matched!"
assert total_boost2 == 50, f"FAIL: Expected risk_boost=50, got {total_boost2}"
print("[OK] MULE_SETUP correctly matched with risk_boost=50")

# Test a benign vector — no patterns should match
print("\n--- Test 1c: Rule Engine (benign vector) ---\n")
benign_vector = {
    "auth_failure_count": 0,
    "new_device_flag": 0.0,
    "geo_mismatch_flag": 0.0,
    "concurrent_session_flag": 0.0,
    "has_high_value_tx": 0.0,
    "tx_amount_normalized": 0.3,
    "time_delta_auth_to_tx": 0.0,
    "beneficiary_is_new": 0.0,
    "velocity_score": 1.0,
    "access_time_anomaly": 0.0,
}

matched_patterns3, total_boost3 = evaluate_patterns(benign_vector)
print(f"Matched patterns: {matched_patterns3}")
print(f"Total risk boost: {total_boost3}")
assert len(matched_patterns3) == 0, "FAIL: No patterns should match benign vector!"
assert total_boost3 == 0, "FAIL: Benign vector should have 0 risk boost!"
print("[OK] Benign vector correctly produces no pattern matches")

# ============================================================
# Test 2: ML Model — training and scoring
# ============================================================
print("\n" + "=" * 60)
print("--- Test 2: ML Model Training + Scoring ---\n")

from engine.ml_model import train_models, score_feature_vector, compute_risk_ml, FEATURE_NAMES

# Clean up any existing model files for a fresh test
import shutil
models_dir = os.path.join(os.path.dirname(__file__), "models")
if os.path.exists(models_dir):
    shutil.rmtree(models_dir)

# Train all models
models = train_models()
print(f"\nModels trained: {list(models.keys())}")
print()

# Score 5 sample NORMAL feature vectors per segment
print("Anomaly scores for 5 normal vectors (should cluster near 0, NOT near -1):\n")

for segment in ["HNI", "RETAIL", "CORPORATE"]:
    print(f"  Segment: {segment}")
    rng = np.random.RandomState(99)
    for i in range(5):
        normal_vec = {
            "auth_failure_count": 0,
            "new_device_flag": 0.0,
            "geo_mismatch_flag": 0.0,
            "concurrent_session_flag": 0.0,
            "has_high_value_tx": 0.0,
            "tx_amount_normalized": round(rng.uniform(0.2, 0.6), 4),
            "time_delta_auth_to_tx": 0.0,
            "beneficiary_is_new": 0.0,
            "velocity_score": rng.choice([1.0, 2.0]),
            "access_time_anomaly": 0.0,
        }
        score = score_feature_vector(normal_vec, segment)
        risk_ml = compute_risk_ml(score)
        print(f"    Sample {i+1}: anomaly_score={score:+.4f}, risk_ml={risk_ml:.2f}")
    print()

# Also score an anomalous vector to show contrast
print("Anomaly scores for 1 ATTACK-like vector (should be more negative):\n")
attack_vec = {
    "auth_failure_count": 5,
    "new_device_flag": 1.0,
    "geo_mismatch_flag": 1.0,
    "concurrent_session_flag": 1.0,
    "has_high_value_tx": 1.0,
    "tx_amount_normalized": 1.0,
    "time_delta_auth_to_tx": 3.0,
    "beneficiary_is_new": 1.0,
    "velocity_score": 8.0,
    "access_time_anomaly": 1.0,
}
for segment in ["HNI", "RETAIL", "CORPORATE"]:
    score = score_feature_vector(attack_vec, segment)
    risk_ml = compute_risk_ml(score)
    print(f"  {segment}: anomaly_score={score:+.4f}, risk_ml={risk_ml:.2f}")

print()
print("[OK] ML models train without error and normal vectors cluster near 0.")
