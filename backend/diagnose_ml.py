"""
ML Calibration Diagnostic — print training corpus, inference vectors,
and compare feature distributions.
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import numpy as np
import json

print("=" * 70)
print("ML CALIBRATION DIAGNOSTIC")
print("=" * 70)

# ============================================================
# Part 1: Training corpus feature vectors (what the model learned)
# ============================================================
from engine.ml_model import _generate_normal_vectors, FEATURE_NAMES

print("\n=== PART 1: Training Corpus Samples (5 per segment) ===\n")

for segment in ["HNI", "RETAIL", "CORPORATE"]:
    X = _generate_normal_vectors(segment, n=1000)
    print(f"--- {segment} training corpus (5 of 1000 samples) ---")
    for i in range(5):
        vec = {FEATURE_NAMES[j]: X[i, j] for j in range(len(FEATURE_NAMES))}
        print(f"  Sample {i+1}: {json.dumps({k: round(v, 4) for k, v in vec.items()})}")
    print()

# ============================================================
# Part 2: What inference actually produced during the 20-tx test
# Simulate the exact conditions from run_20_normal.py
# ============================================================
print("\n=== PART 2: Inference-time vectors (simulated, same conditions) ===\n")

import asyncio
from db import get_db, init_db
from engine.correlator import build_feature_vector
from simulator.segments import SEGMENTS, get_segment_for_user
from datetime import datetime, timezone
import uuid, random

async def get_inference_vectors():
    await init_db()
    db = await get_db()
    
    vectors_by_segment = {"HNI": [], "RETAIL": [], "CORPORATE": []}
    
    for i in range(20):
        seg = ["HNI", "RETAIL", "CORPORATE"][i % 3]
        user_id = f"U9{i:03d}"  # fresh IDs to avoid existing events
        
        event = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "event_type": "NEFT",
            "category": "TRANSACTION",
            "device_id": f"D-{user_id}-01",
            "ip": f"49.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}",
            "amount": 1000 if seg == "RETAIL" else 10000,
            "beneficiary_id": f"B-{user_id}-1",
            "channel": "netbanking",
            "segment": seg,
            "is_new_account": 0,
            "is_attack": 0,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        
        # Save event first so correlator can find it
        await db.execute(
            """INSERT OR IGNORE INTO events (id, user_id, event_type, category, device_id,
               ip, amount, beneficiary_id, channel, segment, is_new_account,
               is_attack, timestamp, raw_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event["id"], user_id, event["event_type"], event["category"],
             event.get("device_id"), event.get("ip"), event.get("amount"),
             event.get("beneficiary_id"), event.get("channel"), seg, 0, 0,
             event["timestamp"], json.dumps(event))
        )
        await db.commit()
        
        fv, _ = await build_feature_vector(user_id, event, db)
        vectors_by_segment[seg].append(fv)
    
    await db.close()
    return vectors_by_segment

inference_vectors = asyncio.run(get_inference_vectors())

for seg in ["HNI", "RETAIL", "CORPORATE"]:
    vecs = inference_vectors[seg]
    print(f"--- {seg} inference vectors ({len(vecs)} samples, showing first 3) ---")
    for i, vec in enumerate(vecs[:3]):
        # Only print the 10 ML features
        ml_vec = {k: round(vec.get(k, 0), 4) for k in FEATURE_NAMES}
        print(f"  Sample {i+1}: {json.dumps(ml_vec)}")
    print()

# ============================================================
# Part 3: Side-by-side comparison
# ============================================================
print("\n=== PART 3: Feature-by-Feature Comparison ===\n")

# 3a: tx_amount_normalized stats
print("--- tx_amount_normalized: min / max / mean per segment ---\n")
print(f"  {'Segment':<12} {'Train min':>10} {'Train max':>10} {'Train mean':>10} | {'Infer min':>10} {'Infer max':>10} {'Infer mean':>10}")
print(f"  {'-'*12} {'-'*10} {'-'*10} {'-'*10}   {'-'*10} {'-'*10} {'-'*10}")

for seg in ["HNI", "RETAIL", "CORPORATE"]:
    X_train = _generate_normal_vectors(seg, n=1000)
    train_vals = X_train[:, FEATURE_NAMES.index("tx_amount_normalized")]
    
    infer_vals = [v["tx_amount_normalized"] for v in inference_vectors[seg]]
    
    print(f"  {seg:<12} {train_vals.min():10.4f} {train_vals.max():10.4f} {train_vals.mean():10.4f} | "
          f"{min(infer_vals):10.4f} {max(infer_vals):10.4f} {np.mean(infer_vals):10.4f}")

print()

# 3b: velocity_score stats
print("--- velocity_score: min / max / mean per segment ---\n")
print(f"  {'Segment':<12} {'Train min':>10} {'Train max':>10} {'Train mean':>10} | {'Infer min':>10} {'Infer max':>10} {'Infer mean':>10}")
print(f"  {'-'*12} {'-'*10} {'-'*10} {'-'*10}   {'-'*10} {'-'*10} {'-'*10}")

for seg in ["HNI", "RETAIL", "CORPORATE"]:
    X_train = _generate_normal_vectors(seg, n=1000)
    train_vals = X_train[:, FEATURE_NAMES.index("velocity_score")]
    
    infer_vals = [v["velocity_score"] for v in inference_vectors[seg]]
    
    print(f"  {seg:<12} {train_vals.min():10.4f} {train_vals.max():10.4f} {train_vals.mean():10.4f} | "
          f"{min(infer_vals):10.4f} {max(infer_vals):10.4f} {np.mean(infer_vals):10.4f}")

print()

# 3c: time_delta_auth_to_tx stats
print("--- time_delta_auth_to_tx: min / max / mean per segment ---\n")
print(f"  {'Segment':<12} {'Train min':>10} {'Train max':>10} {'Train mean':>10} | {'Infer min':>10} {'Infer max':>10} {'Infer mean':>10}")
print(f"  {'-'*12} {'-'*10} {'-'*10} {'-'*10}   {'-'*10} {'-'*10} {'-'*10}")

for seg in ["HNI", "RETAIL", "CORPORATE"]:
    X_train = _generate_normal_vectors(seg, n=1000)
    train_vals = X_train[:, FEATURE_NAMES.index("time_delta_auth_to_tx")]
    
    infer_vals = [v["time_delta_auth_to_tx"] for v in inference_vectors[seg]]
    
    print(f"  {seg:<12} {train_vals.min():10.4f} {train_vals.max():10.4f} {train_vals.mean():10.4f} | "
          f"{min(infer_vals):10.4f} {max(infer_vals):10.4f} {np.mean(infer_vals):10.4f}")

print()

# 3d: Check all 10 features for flatness
print("--- All features: training std dev per segment (looking for zero-variance) ---\n")
print(f"  {'Feature':<28} {'HNI train':>10} {'RETAIL tr':>10} {'CORP train':>10}")
print(f"  {'-'*28} {'-'*10} {'-'*10} {'-'*10}")

train_data = {}
for seg in ["HNI", "RETAIL", "CORPORATE"]:
    train_data[seg] = _generate_normal_vectors(seg, n=1000)

for j, feat in enumerate(FEATURE_NAMES):
    stds = [train_data[seg][:, j].std() for seg in ["HNI", "RETAIL", "CORPORATE"]]
    print(f"  {feat:<28} {stds[0]:10.4f} {stds[1]:10.4f} {stds[2]:10.4f}")

print()

# 3e: Check if StandardScaler is used
print("--- StandardScaler check ---")
print("  No StandardScaler is used anywhere in ml_model.py.")
print("  Raw feature values go directly into IsolationForest.score_samples().")
print("  This is fine for IsolationForest (tree-based, scale-invariant),")
print("  but means the training/inference distributions MUST match in absolute terms.")
print()

# 3f: What the actual segment avg amounts are vs test amounts
print("--- tx_amount_normalized computation check ---\n")
for seg in ["HNI", "RETAIL", "CORPORATE"]:
    avg = SEGMENTS[seg]["avg_tx_amount"]
    test_amount = 1000 if seg == "RETAIL" else 10000
    norm = min(test_amount / avg, 1.0)
    print(f"  {seg}: avg_tx_amount={avg:>10,}, test_amount={test_amount:>6}, "
          f"tx_amount_normalized={norm:.6f}")
    
    # What a realistic normal tx would produce
    realistic_amount = avg  # exactly at avg
    realistic_norm = min(realistic_amount / avg, 1.0)
    realistic_lo = min((avg * 0.6) / avg, 1.0)
    realistic_hi = min((avg * 1.4) / avg, 1.0)
    print(f"         realistic range: amount={int(avg*0.6):>10,} to {int(avg*1.4):>10,}, "
          f"normalized={realistic_lo:.4f} to {realistic_hi:.4f}")
print()

print("=" * 70)
print("DIAGNOSIS SUMMARY")
print("=" * 70)
