"""
score_distribution_audit.py — Report risk_score distribution for normal sessions.
Re-runs the 500-session evaluation set and captures per-session scores.
"""
import asyncio
import json
import statistics
import httpx


async def run():
    with open("data/evaluation_set.json", "r") as f:
        sessions = json.load(f)

    normal_scores = []
    normal_details = []  # (session_id, user_id, max_score, max_tier, feature_vectors, patterns)

    async with httpx.AsyncClient(timeout=15.0) as client:
        for i, session in enumerate(sessions):
            print(f"Processing session {i+1}/{len(sessions)}...", end="\r")
            max_tier = "LOW"
            max_score = 0
            all_patterns = set()
            all_vectors = []

            for event in session["events"]:
                resp = await client.post("http://localhost:8000/api/events/ingest", json=event)
                if resp.status_code != 200:
                    print(f"Error: {resp.text}")
                    continue

                data = resp.json()["correlation_result"]
                tier = data["tier"]
                score = data["risk_score"]
                patterns = data["pattern_hits"]
                # Capture the feature vector from the correlation result
                vec = {
                    "ml_score": data.get("ml_score"),
                    "rule_score": data.get("rule_score"),
                    "risk_score": score,
                    "tier": tier,
                    "pattern_hits": patterns,
                }
                all_vectors.append(vec)

                if score > max_score:
                    max_score = score
                    max_tier = tier
                for p in patterns:
                    all_patterns.add(p)

            if not session["is_attack"]:
                normal_scores.append(max_score)
                normal_details.append({
                    "session_id": session["session_id"],
                    "user_id": session["user_id"],
                    "segment": session["segment"],
                    "score": max_score,
                    "tier": max_tier,
                    "patterns": list(all_patterns),
                    "vectors": all_vectors,
                })

    print()
    print("=" * 80)
    print("NORMAL SESSION SCORE DISTRIBUTION (n=%d)" % len(normal_scores))
    print("=" * 80)

    normal_scores_sorted = sorted(normal_scores)
    n = len(normal_scores_sorted)
    p95_idx = int(n * 0.95)
    p95 = normal_scores_sorted[min(p95_idx, n - 1)]

    mn = min(normal_scores)
    mx = max(normal_scores)
    mean = statistics.mean(normal_scores)
    median = statistics.median(normal_scores)

    print(f"  Min:    {mn}")
    print(f"  Max:    {mx}")
    print(f"  Mean:   {mean:.2f}")
    print(f"  Median: {median}")
    print(f"  P95:    {p95}")
    print()

    HIGH_THRESHOLD = 61
    gap = HIGH_THRESHOLD - mx
    print(f"  HIGH tier threshold: {HIGH_THRESHOLD}")
    print(f"  Distance (max normal -> HIGH): {gap:.2f} points")
    if gap > 15:
        print(f"  Max normal score is more than 15 points below 61.")
    print()

    # Histogram buckets
    buckets = [(0, 10), (10, 20), (20, 30), (30, 40), (40, 50), (50, 60), (60, 70)]
    print("  Score distribution:")
    for lo, hi in buckets:
        count = sum(1 for s in normal_scores if lo <= s < hi)
        bar = "#" * count
        print(f"    [{lo:2d}-{hi:2d}): {count:4d}  {bar}")
    print()

    # Top 5 highest-scoring normal sessions
    normal_details.sort(key=lambda x: x["score"], reverse=True)
    top5 = normal_details[:5]

    print("=" * 80)
    print("TOP 5 HIGHEST-SCORING NORMAL SESSIONS")
    print("=" * 80)
    for rank, d in enumerate(top5, 1):
        print(f"\n  #{rank}: {d['session_id']} (User: {d['user_id']}, Segment: {d['segment']})")
        print(f"    Score: {d['score']}, Tier: {d['tier']}, Patterns: {d['patterns']}")
        for vi, v in enumerate(d["vectors"]):
            print(f"    Event {vi}: ml_score={v['ml_score']}, rule_score={v['rule_score']}, "
                  f"risk_score={v['risk_score']}, tier={v['tier']}, patterns={v['pattern_hits']}")

    # Now get detailed feature vectors for the top 5 by re-querying correlator
    # We need to use aiosqlite to call build_feature_vector
    import sys
    import os
    sys.path.insert(0, os.path.dirname(__file__))
    import aiosqlite
    from engine.correlator import build_feature_vector

    print()
    print("=" * 80)
    print("FEATURE VECTORS FOR TOP 5 NORMAL SESSIONS")
    print("=" * 80)

    async with aiosqlite.connect("sentinelcorrelate.db") as conn:
        conn.row_factory = aiosqlite.Row
        for rank, d in enumerate(top5, 1):
            user_id = d["user_id"]
            db_events = await conn.execute_fetchall(
                "SELECT * FROM events WHERE user_id=? ORDER BY timestamp DESC LIMIT 1",
                (user_id,)
            )
            if not db_events:
                print(f"\n  #{rank}: {d['session_id']} — no events in DB")
                continue

            last_event = dict(db_events[0])
            vec, _ = await build_feature_vector(user_id, last_event, conn)
            print(f"\n  #{rank}: {d['session_id']} (User: {user_id}, Segment: {d['segment']}, Score: {d['score']})")
            for k, v in vec.items():
                print(f"    {k}: {v}")


if __name__ == "__main__":
    asyncio.run(run())
