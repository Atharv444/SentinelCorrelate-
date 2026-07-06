import asyncio
import json
import httpx

async def run_eval():
    with open("data/evaluation_set.json", "r") as f:
        sessions = json.load(f)

    # Convert to binary classification
    # HIGH / CRITICAL -> Positive (Attack)
    # LOW / MEDIUM -> Negative (Normal)

    TP = 0
    FP = 0
    TN = 0
    FN = 0

    false_positives = []
    false_negatives = []

    async with httpx.AsyncClient(timeout=15.0) as client:
        # Clear the DB using the stream stop (which we already know doesn't clear the DB).
        # Actually, to be perfectly clean, we shouldn't rely on the web API if it lacks a reset.
        # But we'll just ingest them. The attack users are unique, so they won't interfere.
        # Normal users might get velocity spikes, but let's see.

        for i, session in enumerate(sessions):
            print(f"Processing session {i+1}/{len(sessions)}...", end="\r")
            max_tier = "LOW"
            max_score = 0
            all_patterns = set()

            for event in session["events"]:
                resp = await client.post("http://localhost:8000/api/events/ingest", json=event)
                if resp.status_code != 200:
                    print(f"Error ingesting event: {resp.text}")
                    continue
                
                data = resp.json()["correlation_result"]
                tier = data["tier"]
                score = data["risk_score"]
                patterns = data["pattern_hits"]
                
                if score > max_score:
                    max_score = score
                    max_tier = tier
                for p in patterns:
                    all_patterns.add(p)

            is_attack_actual = session["is_attack"]
            is_attack_predicted = max_tier in ["HIGH", "CRITICAL"]

            if is_attack_actual and is_attack_predicted:
                TP += 1
            elif not is_attack_actual and not is_attack_predicted:
                TN += 1
            elif not is_attack_actual and is_attack_predicted:
                FP += 1
                false_positives.append({
                    "session_id": session["session_id"],
                    "user_id": session["user_id"],
                    "score": max_score,
                    "patterns": list(all_patterns)
                })
            elif is_attack_actual and not is_attack_predicted:
                FN += 1
                false_negatives.append({
                    "session_id": session["session_id"],
                    "user_id": session["user_id"],
                    "type": session["attack_type"],
                    "score": max_score,
                    "patterns": list(all_patterns)
                })
    print()

    precision = TP / (TP + FP) if (TP + FP) > 0 else 0
    recall = TP / (TP + FN) if (TP + FN) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    fpr = FP / (FP + TN) if (FP + TN) > 0 else 0

    print("=== EVALUATION RESULTS ===")
    print(f"True Positives  (TP): {TP}")
    print(f"False Positives (FP): {FP}")
    print(f"True Negatives  (TN): {TN}")
    print(f"False Negatives (FN): {FN}")
    print()
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1 Score:  {f1:.4f}")
    print(f"FPR:       {fpr:.4f}")
    print()

    if fpr > 0.25:
        print("FPR is above 25%.")
        print()

    print("=== FALSE POSITIVES (Normal flagged as HIGH/CRITICAL) ===")
    if not false_positives:
        print("None")
    else:
        for fp in false_positives:
            print(f"  Session: {fp['session_id']}, User: {fp['user_id']}, Score: {fp['score']}, Patterns: {fp['patterns']}")
    print()

    print("=== FALSE NEGATIVES (Attack flagged as LOW/MEDIUM) ===")
    if not false_negatives:
        print("None")
    else:
        for fn in false_negatives:
            print(f"  Session: {fn['session_id']}, Type: {fn['type']}, User: {fn['user_id']}, Score: {fn['score']}, Patterns: {fn['patterns']}")

if __name__ == "__main__":
    asyncio.run(run_eval())
