"""
generate_evaluation_set.py — Generate 500 labeled sessions for precision/recall evaluation.
400 normal (is_attack=false) + 100 attack (is_attack=true, ~20 per pattern type).
Saves to data/evaluation_set.json.
"""
import json
import os
import random
import uuid
import sys

sys.path.insert(0, os.path.dirname(__file__))
from simulator.segments import SEGMENTS, get_segment_for_user, is_new_account

random.seed(123)

SEGMENTS_LIST = ["HNI", "RETAIL", "CORPORATE"]
SEG_AVG = {s: SEGMENTS[s]["avg_tx_amount"] for s in SEGMENTS_LIST}
TX_TYPES = ["NEFT", "RTGS", "UPI", "IMPS"]
USER_POOL = [f"U{i}" for i in range(1001, 1051)]


def rand_ip():
    prefixes = ["49", "103", "117", "203", "14", "52", "61", "182"]
    return f"{random.choice(prefixes)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"


def make_normal_session(session_idx, user_id):
    """Single normal transaction event."""
    seg = get_segment_for_user(user_id)
    avg = SEG_AVG[seg]
    amount = round(random.uniform(avg * 0.6, avg * 1.4), 2)

    event = {
        "event_type": random.choice(TX_TYPES),
        "category": "TRANSACTION",
        "user_id": user_id,
        "device_id": f"D-{user_id}-01",
        "ip": rand_ip(),
        "amount": amount,
        "beneficiary_id": f"B-{user_id}-1",
        "channel": random.choice(["netbanking", "mobile", "upi"]),
        "segment": seg,
    }
    return {
        "session_id": f"NORM-{session_idx:04d}",
        "is_attack": False,
        "attack_type": None,
        "segment": seg,
        "user_id": user_id,
        "events": [event],
    }


def make_ato_session(session_idx, user_id, seg):
    """ATO_SIGNAL: 3x MFA_FAILURE + 1 high-value transaction."""
    avg = SEG_AVG[seg]
    amount = round(random.uniform(avg * 1.5, avg * 3.0), 2)
    ip = rand_ip()

    events = []
    for _ in range(3):
        events.append({
            "event_type": "MFA_FAILURE",
            "category": "TELEMETRY",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": ip,
            "amount": None,
            "beneficiary_id": None,
            "channel": "netbanking",
            "segment": seg,
        })
    events.append({
        "event_type": random.choice(["RTGS", "NEFT"]),
        "category": "TRANSACTION",
        "user_id": user_id,
        "device_id": f"D-{user_id}-01",
        "ip": ip,
        "amount": amount,
        "beneficiary_id": f"B-NEW-{random.randint(1000,9999)}",
        "channel": "netbanking",
        "segment": seg,
    })
    return {
        "session_id": f"ATK-ATO-{session_idx:04d}",
        "is_attack": True,
        "attack_type": "ATO_SIGNAL",
        "segment": seg,
        "user_id": user_id,
        "events": events,
    }


def make_mule_session(session_idx, user_id, seg):
    """MULE_SETUP: new device + new beneficiary + high-value tx (single event)."""
    avg = SEG_AVG[seg]
    amount = round(random.uniform(avg * 1.5, avg * 3.0), 2)

    event = {
        "event_type": random.choice(["RTGS", "NEFT"]),
        "category": "TRANSACTION",
        "user_id": user_id,
        "device_id": f"D-NEW-{random.randint(1000,9999)}",
        "ip": rand_ip(),
        "amount": amount,
        "beneficiary_id": f"B-NEW-{random.randint(1000,9999)}",
        "channel": "netbanking",
        "segment": seg,
    }
    return {
        "session_id": f"ATK-MULE-{session_idx:04d}",
        "is_attack": True,
        "attack_type": "MULE_SETUP",
        "segment": seg,
        "user_id": user_id,
        "events": [event],
    }


def make_geo_session(session_idx, user_id, seg):
    """IMPOSSIBLE_GEO: GEO_VELOCITY event then a transaction."""
    avg = SEG_AVG[seg]
    amount = round(random.uniform(avg * 0.3, avg * 1.0), 2)

    events = [
        {
            "event_type": "GEO_VELOCITY",
            "category": "TELEMETRY",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": rand_ip(),
            "amount": None,
            "beneficiary_id": None,
            "channel": "mobile",
            "segment": seg,
        },
        {
            "event_type": random.choice(TX_TYPES),
            "category": "TRANSACTION",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": rand_ip(),
            "amount": amount,
            "beneficiary_id": f"B-{user_id}-1",
            "channel": "mobile",
            "segment": seg,
        },
    ]
    return {
        "session_id": f"ATK-GEO-{session_idx:04d}",
        "is_attack": True,
        "attack_type": "IMPOSSIBLE_GEO",
        "segment": seg,
        "user_id": user_id,
        "events": events,
    }


def make_hijack_session(session_idx, user_id, seg):
    """SESSION_HIJACK: CONCURRENT_SESSION + high-value tx event."""
    avg = SEG_AVG[seg]
    amount = round(random.uniform(avg * 1.5, avg * 3.0), 2)

    events = [
        {
            "event_type": "CONCURRENT_SESSION",
            "category": "TELEMETRY",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": rand_ip(),
            "amount": None,
            "beneficiary_id": None,
            "channel": "netbanking",
            "segment": seg,
        },
        {
            "event_type": random.choice(TX_TYPES),
            "category": "TRANSACTION",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": rand_ip(),
            "amount": amount,
            "beneficiary_id": f"B-{user_id}-1",
            "channel": "netbanking",
            "segment": seg,
        },
    ]
    return {
        "session_id": f"ATK-HIJACK-{session_idx:04d}",
        "is_attack": True,
        "attack_type": "SESSION_HIJACK",
        "segment": seg,
        "user_id": user_id,
        "events": events,
    }


def make_insider_session(session_idx, user_id, seg):
    """INSIDER_THREAT: OFF_HOURS_ACCESS + PRIVILEGE_ESCALATION."""
    events = [
        {
            "event_type": "OFF_HOURS_ACCESS",
            "category": "TELEMETRY",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": rand_ip(),
            "amount": None,
            "beneficiary_id": None,
            "channel": "netbanking",
            "segment": seg,
        },
        {
            "event_type": "PRIVILEGE_ESCALATION",
            "category": "TELEMETRY",
            "user_id": user_id,
            "device_id": f"D-{user_id}-01",
            "ip": rand_ip(),
            "amount": None,
            "beneficiary_id": None,
            "channel": "netbanking",
            "segment": seg,
        },
    ]
    return {
        "session_id": f"ATK-INSIDER-{session_idx:04d}",
        "is_attack": True,
        "attack_type": "INSIDER_THREAT",
        "segment": seg,
        "user_id": user_id,
        "events": events,
    }


def main():
    sessions = []

    # --- 400 normal sessions ---
    for i in range(400):
        user_id = USER_POOL[i % len(USER_POOL)]
        sessions.append(make_normal_session(i, user_id))

    # --- 100 attack sessions (20 each of 5 types) ---
    attack_idx = 0
    attack_builders = [
        ("ATO_SIGNAL", make_ato_session),
        ("MULE_SETUP", make_mule_session),
        ("IMPOSSIBLE_GEO", make_geo_session),
        ("SESSION_HIJACK", make_hijack_session),
        ("INSIDER_THREAT", make_insider_session),
    ]

    for pattern_name, builder_fn in attack_builders:
        for j in range(20):
            user_id = f"UA{attack_idx:03d}"
            seg = get_segment_for_user(user_id)
            session = builder_fn(attack_idx, user_id, seg)
            sessions.append(session)
            attack_idx += 1

    # Shuffle so attacks aren't all at the end
    random.shuffle(sessions)

    # Save
    os.makedirs("data", exist_ok=True)
    outpath = os.path.join("data", "evaluation_set.json")
    with open(outpath, "w") as f:
        json.dump(sessions, f, indent=2)

    # Summary
    normal_count = sum(1 for s in sessions if not s["is_attack"])
    attack_count = sum(1 for s in sessions if s["is_attack"])
    attack_types = {}
    for s in sessions:
        if s["is_attack"]:
            t = s["attack_type"]
            attack_types[t] = attack_types.get(t, 0) + 1

    total_events = sum(len(s["events"]) for s in sessions)

    print(f"Generated {len(sessions)} sessions ({normal_count} normal, {attack_count} attack)")
    print(f"Total events across all sessions: {total_events}")
    print(f"Attack type distribution: {json.dumps(attack_types, indent=2)}")
    print(f"Saved to {outpath}")


if __name__ == "__main__":
    main()
