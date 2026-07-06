"""
Re-run 20 transactions with corrected methodology:
- User IDs from defined pool (U1001-U1050)
- Distinct realistic IP per transaction
- Known devices and known beneficiaries ONLY
- Realistic amounts (segment avg ± 40%)
- Reports min/max/mean/spread per segment
"""
import asyncio
import httpx
import random
import json

random.seed(42)

# User pool from spec
USER_POOL = [f"U{i}" for i in range(1001, 1051)]

# Segment averages
SEG_AVG = {"HNI": 500000, "RETAIL": 15000, "CORPORATE": 2000000}

# IP ranges for variety
def random_ip():
    prefixes = ["49", "103", "117", "203"]
    p = random.choice(prefixes)
    return f"{p}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"

async def run():
    url = "http://localhost:8000/api/events/ingest"

    # Pre-determine which users map to which segments
    # (we need to know so we can set realistic amounts)
    import sys, os
    sys.path.insert(0, os.path.dirname(__file__))
    from simulator.segments import get_segment_for_user

    # Pick users ensuring segment balance
    hni_users = [u for u in USER_POOL if get_segment_for_user(u) == "HNI"]
    retail_users = [u for u in USER_POOL if get_segment_for_user(u) == "RETAIL"]
    corp_users = [u for u in USER_POOL if get_segment_for_user(u) == "CORPORATE"]

    print(f"Pool: {len(hni_users)} HNI, {len(retail_users)} RETAIL, {len(corp_users)} CORPORATE\n")

    # Build 20 transactions: ~7 per segment
    test_cases = []
    for users, seg in [(hni_users, "HNI"), (retail_users, "RETAIL"), (corp_users, "CORPORATE")]:
        for u in users[:7]:
            avg = SEG_AVG[seg]
            # Amount: avg ± 40% random variance
            amount = round(random.uniform(avg * 0.6, avg * 1.4), 2)
            test_cases.append((u, seg, amount))

    # Truncate to 20
    test_cases = test_cases[:21]
    random.shuffle(test_cases)

    results_by_seg = {"HNI": [], "RETAIL": [], "CORPORATE": []}
    all_results = []

    # Stop background simulation first
    async with httpx.AsyncClient(timeout=10) as client:
        await client.post(f"http://localhost:8000/api/stream/stop")

        for i, (user_id, seg, amount) in enumerate(test_cases):
            body = {
                "category": "TRANSACTION",
                "event_type": "NEFT",
                "user_id": user_id,
                "device_id": f"D-{user_id}-01",  # KNOWN device
                "ip": random_ip(),                 # DISTINCT IP
                "amount": amount,
                "beneficiary_id": f"B-{user_id}-1",  # KNOWN beneficiary
                "channel": "netbanking",
                "segment": seg,
            }

            r = await client.post(url, json=body)
            data = r.json()
            cr = data["correlation_result"]
            score = cr["risk_score"]
            tier = cr["tier"]
            ml = cr["ml_score"]
            rule = cr["rule_score"]
            patterns = cr["pattern_hits"]

            results_by_seg[seg].append(score)
            all_results.append(score)
            print(f"  #{i+1:2d} {seg:<10} {user_id:<6} amt={amount:>12,.2f}  "
                  f"risk={score:5.1f} tier={tier:<8} ml={ml:5.1f} rule={rule:4.0f} patterns={patterns}")

    print(f"\n{'='*70}")
    print(f"RESULTS: Per-Segment Distribution")
    print(f"{'='*70}")
    for seg in ["HNI", "RETAIL", "CORPORATE"]:
        scores = results_by_seg[seg]
        if scores:
            import numpy as np
            arr = np.array(scores)
            print(f"  {seg:<10}  n={len(scores):2d}  min={arr.min():5.1f}  max={arr.max():5.1f}  "
                  f"mean={arr.mean():5.1f}  spread={arr.max()-arr.min():5.1f}")
        else:
            print(f"  {seg:<10}  n= 0  (no transactions)")

    import numpy as np
    arr = np.array(all_results)
    print(f"\n  {'ALL':<10}  n={len(all_results):2d}  min={arr.min():5.1f}  max={arr.max():5.1f}  "
          f"mean={arr.mean():5.1f}  spread={arr.max()-arr.min():5.1f}")

    below_medium = sum(1 for s in all_results if s < 31)
    print(f"\n  Transactions scoring below MEDIUM (<31): {below_medium}/{len(all_results)}")

asyncio.run(run())
