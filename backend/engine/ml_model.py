"""
ml_model.py - Per-segment Isolation Forest training, scoring, and persistence.
Trains one IsolationForest per segment (HNI, RETAIL, CORPORATE) on synthetic normal data.
"""

import os
import numpy as np
import joblib
from sklearn.ensemble import IsolationForest

from simulator.segments import SEGMENTS

# Directory for persisted models
MODELS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "models")

# Feature names in fixed order (must match feature_vector dict keys)
FEATURE_NAMES = [
    "auth_failure_count",
    "new_device_flag",
    "geo_mismatch_flag",
    "concurrent_session_flag",
    "has_high_value_tx",
    "tx_amount_normalized",
    "time_delta_auth_to_tx",
    "beneficiary_is_new",
    "velocity_score",
    "access_time_anomaly",
]

# In-memory model storage
_models: dict[str, IsolationForest] = {}


def _model_path(segment: str) -> str:
    """Get the file path for a segment's persisted model."""
    return os.path.join(MODELS_DIR, f"{segment}_isolation_forest.pkl")


def _generate_normal_vectors(segment: str, n: int = 1000) -> np.ndarray:
    """
    Generate n synthetic 'normal' feature vectors for a segment.

    CRITICAL: These distributions must match what correlator.py actually produces
    at inference time. The correlator computes tx_amount_normalized as
    amount / seg_avg_tx_amount (capped at 1.0), so for normal transactions
    with amount ~ avg ± 40%, the normalized value lands in ~0.6–1.0.

    Normal behavior characteristics per segment:
    - Low auth failures (mostly 0)
    - Mostly known devices (flag 0)
    - No geo mismatches (flag 0)
    - No concurrent sessions (flag 0)
    - Transaction amounts distributed realistically around segment avg
    - time_delta_auth_to_tx: 0 for ~90% (no auth event precedes most txns)
    - Mostly known beneficiaries (flag 0)
    - Low velocity (1-5 events/hour)
    - Access during typical hours (flag 0 for ~85%)
    """
    rng = np.random.RandomState(42 + hash(segment) % 1000)

    vectors = np.zeros((n, len(FEATURE_NAMES)))

    # auth_failure_count: mostly 0, occasionally 1
    vectors[:, 0] = rng.choice([0, 0, 0, 0, 0, 0, 0, 0, 0, 1], size=n)

    # new_device_flag: mostly 0 (known devices), 10% new
    vectors[:, 1] = rng.choice([0.0] * 9 + [1.0], size=n)

    # geo_mismatch_flag: almost always 0
    vectors[:, 2] = rng.choice([0.0] * 19 + [1.0], size=n)

    # concurrent_session_flag: almost always 0
    vectors[:, 3] = rng.choice([0.0] * 19 + [1.0], size=n)

    # tx_amount_normalized: simulates amount/seg_avg for normal transactions.
    # Normal transactions have amounts around seg_avg ± 40%, producing
    # normalized values in ~0.6–1.0 (capped). Some transactions are smaller
    # (0.1–0.5 range), and telemetry-only events produce 0.0.
    if segment == "HNI":
        # HNI: fewer transactions, wider amount spread
        # ~30% telemetry (no amount → 0.0), ~70% transactions near avg
        tx_norm = np.zeros(n)
        is_tx = rng.random(n) < 0.70
        tx_norm[is_tx] = np.clip(rng.normal(0.75, 0.25, size=is_tx.sum()), 0.05, 1.0)
        tx_norm[~is_tx] = 0.0
        vectors[:, 5] = tx_norm
    elif segment == "RETAIL":
        # RETAIL: frequent transactions, wider variance in amounts
        tx_norm = np.zeros(n)
        is_tx = rng.random(n) < 0.75
        tx_norm[is_tx] = np.clip(rng.normal(0.65, 0.30, size=is_tx.sum()), 0.02, 1.0)
        tx_norm[~is_tx] = 0.0
        vectors[:, 5] = tx_norm
    else:
        # CORPORATE: very frequent transactions, tighter clustering
        tx_norm = np.zeros(n)
        is_tx = rng.random(n) < 0.80
        tx_norm[is_tx] = np.clip(rng.normal(0.70, 0.20, size=is_tx.sum()), 0.05, 1.0)
        tx_norm[~is_tx] = 0.0
        vectors[:, 5] = tx_norm

    # has_high_value_tx: correlate with tx_amount_normalized
    # If tx_amount_normalized > 0.8, flag is likely set
    vectors[:, 4] = (vectors[:, 5] > 0.8).astype(float)
    # Add some noise: some high-value txns below 0.8 threshold too
    extra_hvt = rng.random(n) < 0.05
    vectors[:, 4] = np.maximum(vectors[:, 4], extra_hvt.astype(float))

    # time_delta_auth_to_tx: 0.0 for ~90% (no auth event precedes most txns)
    # For the ~10% that have an auth event, realistic deltas of 15-120 min
    has_auth = rng.random(n) < 0.10
    vectors[:, 6] = np.where(has_auth, rng.uniform(15, 120, size=n), 0.0)

    # beneficiary_is_new: mostly 0, ~15% new
    vectors[:, 7] = rng.choice([0.0] * 17 + [1.0, 1.0, 1.0], size=n)

    # velocity_score: continuous variation 1-8 events/hour
    # Most normal users: 1-3, some active users: 4-6
    vectors[:, 8] = np.clip(rng.exponential(2.0, size=n) + 1.0, 1.0, 8.0)

    # access_time_anomaly: mostly 0 (during business hours), ~15% off-hours
    vectors[:, 9] = rng.choice([0.0] * 17 + [1.0, 1.0, 1.0], size=n)

    return vectors


def _feature_vector_to_array(feature_vector: dict) -> np.ndarray:
    """Convert a feature vector dict to a numpy array in the correct order."""
    return np.array([[feature_vector.get(name, 0.0) for name in FEATURE_NAMES]])


def train_models() -> dict[str, IsolationForest]:
    """
    Train one IsolationForest per segment on 1000 synthetic normal vectors.
    Saves models to disk and returns the trained models dict.
    """
    global _models
    
    os.makedirs(MODELS_DIR, exist_ok=True)
    
    for segment in SEGMENTS:
        contamination = SEGMENTS[segment]["isolation_forest_contamination"]
        
        print(f"[ML] Training IsolationForest for {segment} "
              f"(contamination={contamination})...")
        
        # Generate synthetic normal data
        X_train = _generate_normal_vectors(segment, n=1000)
        
        # Train the model
        model = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=42,
            n_jobs=-1
        )
        model.fit(X_train)
        
        # Save to disk
        model_file = _model_path(segment)
        joblib.dump(model, model_file)
        print(f"[ML] Saved {segment} model to {model_file}")
        
        _models[segment] = model
    
    print(f"[ML] All {len(SEGMENTS)} models trained and saved.")
    return _models


def load_models() -> dict[str, IsolationForest]:
    """
    Load persisted models from disk. If any model file is missing,
    train all models from scratch.
    """
    global _models
    
    # Check if all model files exist
    all_exist = all(os.path.exists(_model_path(seg)) for seg in SEGMENTS)
    
    if not all_exist:
        print("[ML] Cached models not found — training from scratch...")
        return train_models()
    
    for segment in SEGMENTS:
        model_file = _model_path(segment)
        _models[segment] = joblib.load(model_file)
        print(f"[ML] Loaded {segment} model from {model_file}")
    
    print(f"[ML] All {len(SEGMENTS)} models loaded.")
    return _models


def score_feature_vector(feature_vector: dict, segment: str) -> float:
    """
    Score a feature vector using the segment's Isolation Forest.
    
    Args:
        feature_vector: Dict with the 10 feature keys.
        segment: One of 'HNI', 'RETAIL', 'CORPORATE'.
    
    Returns:
        Anomaly score in [-1, 1]. Normal samples cluster near 0,
        anomalies near -1.
    """
    if segment not in _models:
        # Try loading first
        if os.path.exists(_model_path(segment)):
            _models[segment] = joblib.load(_model_path(segment))
        else:
            raise ValueError(f"No trained model for segment '{segment}'. Call train_models() first.")
    
    model = _models[segment]
    X = _feature_vector_to_array(feature_vector)
    
    # score_samples returns the anomaly score: higher = more normal
    score = model.score_samples(X)[0]
    
    return float(score)


def compute_risk_ml(anomaly_score: float) -> float:
    """
    Convert anomaly score to ML risk contribution.
    risk_ml = round((1 - anomaly_score) * 25, 2) — max 50
    """
    return round((1 - anomaly_score) * 25, 2)


def are_models_loaded() -> bool:
    """Check if all segment models are loaded in memory."""
    return len(_models) == len(SEGMENTS)
