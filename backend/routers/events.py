"""
events.py - Event ingestion endpoint for SentinelCorrelate.
POST /api/events/ingest — full pipeline from event to incident.
"""

import uuid
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException

from db import get_db
from models import EventIngestRequest, EventIngestResponse, CorrelationResult
from simulator.segments import get_segment_for_user, is_new_account, SEGMENTS
from engine.correlator import build_feature_vector
from engine.rule_engine import evaluate_patterns
from engine.ml_model import score_feature_vector, compute_risk_ml
from engine.explainer import build_explanation
from engine.cross_account import detect_cross_account_signals

router = APIRouter()

# Reference to the WebSocket broadcast function — set by main.py at startup
_broadcast_fn = None


def set_broadcast_fn(fn):
    """Set the WebSocket broadcast function reference."""
    global _broadcast_fn
    _broadcast_fn = fn


def _determine_action(tier: str) -> str:
    """Determine RBAC action based on risk tier."""
    if tier == "CRITICAL":
        return "SUSPENDED"
    elif tier == "HIGH":
        return "BLOCKED"
    elif tier == "MEDIUM":
        return "MFA_CHALLENGE"
    else:
        return "LOGGED"


async def ingest_event(event: dict) -> dict:
    """
    Full ingestion pipeline — called by both the API endpoint and the simulator.
    
    Pipeline: save event -> build feature vector -> ML score -> rule engine ->
    composite score -> explainer -> cross-account check -> save incident if score > 30 ->
    fire RBAC action -> broadcast via WebSocket
    
    Returns the full correlation result dict.
    """
    db = await get_db()
    try:
        user_id = event["user_id"]
        segment = event.get("segment") or get_segment_for_user(user_id)
        event["segment"] = segment
        
        if "id" not in event or not event["id"]:
            event["id"] = str(uuid.uuid4())
        
        if "timestamp" not in event or not event["timestamp"]:
            event["timestamp"] = datetime.now(timezone.utc).isoformat()
        
        if "is_new_account" not in event:
            event["is_new_account"] = 1 if is_new_account(user_id) else 0

        # 1. Save event to DB
        await db.execute(
            """INSERT INTO events (id, user_id, event_type, category, device_id,
               ip, amount, beneficiary_id, channel, segment, is_new_account,
               is_attack, timestamp, raw_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event["id"], user_id, event["event_type"], event["category"],
                event.get("device_id"), event.get("ip"), event.get("amount"),
                event.get("beneficiary_id"), event.get("channel"), segment,
                event.get("is_new_account", 0), event.get("is_attack", 0),
                event["timestamp"], json.dumps(event)
            )
        )
        await db.commit()

        # 2. Build feature vector
        feature_vector, correlated_event_ids = await build_feature_vector(
            user_id, event, db
        )

        # 3. ML score
        anomaly_score = score_feature_vector(feature_vector, segment)
        risk_ml = compute_risk_ml(anomaly_score)

        # 4. Rule engine
        pattern_hits, rule_boost = evaluate_patterns(feature_vector)
        risk_rules = min(rule_boost, 50)  # capped at 50

        # Cold-start: +10 risk boost for new accounts with transactions > 10000
        cold_start_boost = 0
        if event.get("is_new_account") and event.get("category") == "TRANSACTION":
            amount = event.get("amount", 0) or 0
            if amount > 10000:
                cold_start_boost = 10

        # 4.5 Cross-account check
        cross_account_signals = await detect_cross_account_signals(event, db)
        cross_account_boost = sum(s["risk_boost"] for s in cross_account_signals)

        # 5. Composite score
        final_risk = min(risk_ml + risk_rules + cold_start_boost + cross_account_boost, 100)
        tier = (
            "CRITICAL" if final_risk >= 81 else
            "HIGH" if final_risk >= 61 else
            "MEDIUM" if final_risk >= 31 else
            "LOW"
        )

        # 6. Determine action
        action_taken = _determine_action(tier)

        # 7. CERT-In deadline (6 hours from now)
        now = datetime.now(timezone.utc)
        cert_in_deadline = (now + timedelta(hours=6)).isoformat()

        # 8. Build explanation
        explanation = build_explanation(
            user_id=user_id,
            segment=segment,
            risk_score=final_risk,
            ml_score=risk_ml,
            rule_score=risk_rules,
            pattern_hits=pattern_hits,
            feature_vector=feature_vector,
            correlated_events=correlated_event_ids,
            action_taken=action_taken,
            cert_in_deadline=cert_in_deadline
        )

        # 9. Save incident if score > 30
        incident_id = None
        if final_risk > 30:
            incident_id = str(uuid.uuid4())
            await db.execute(
                """INSERT INTO incidents (id, user_id, risk_score, risk_tier,
                   ml_score, rule_score, cross_account_boost, cold_start_boost, explanation, pattern_hits,
                   correlated_event_ids, action_taken, cert_in_deadline, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    incident_id, user_id, final_risk, tier,
                    risk_ml, risk_rules, cross_account_boost, cold_start_boost, explanation,
                    json.dumps(pattern_hits), json.dumps(correlated_event_ids),
                    action_taken, cert_in_deadline, now.isoformat()
                )
            )
            await db.commit()

        # 11. Broadcast via WebSocket
        if _broadcast_fn:
            # Broadcast the event
            await _broadcast_fn({
                "type": "EVENT",
                "payload": {
                    "event_id": event["id"],
                    "user_id": user_id,
                    "event_type": event["event_type"],
                    "category": event["category"],
                    "segment": segment,
                    "timestamp": event["timestamp"],
                    "risk_score": final_risk,
                    "risk_tier": tier,
                }
            })

            # Broadcast incident if created
            if incident_id:
                await _broadcast_fn({
                    "type": "INCIDENT",
                    "payload": {
                        "incident_id": incident_id,
                        "user_id": user_id,
                        "risk_score": final_risk,
                        "risk_tier": tier,
                        "pattern_hits": pattern_hits,
                        "action_taken": action_taken,
                        "explanation": explanation,
                        "cross_account_signals": cross_account_signals,
                        "has_cross_account_signal": len(cross_account_signals) > 0 or cross_account_boost > 0.0,
                        "cold_start_boost": cold_start_boost
                    }
                })

            # Broadcast cross-account alerts
            for signal in cross_account_signals:
                await _broadcast_fn({
                    "type": "CROSS_ACCOUNT_ALERT",
                    "payload": signal
                })

        # Build result
        correlation_result = {
            "risk_score": final_risk,
            "tier": tier,
            "explanation": explanation,
            "pattern_hits": pattern_hits,
            "action_taken": action_taken,
            "ml_score": risk_ml,
            "rule_score": risk_rules,
            "incident_id": incident_id,
            "correlated_event_ids": correlated_event_ids,
            "cross_account_signals": cross_account_signals,
        }

        return {
            "event_id": event["id"],
            "correlation_result": correlation_result
        }

    finally:
        await db.close()


@router.post("/events/ingest")
async def ingest_event_endpoint(request: EventIngestRequest):
    """
    POST /api/events/ingest
    Full pipeline: save event -> correlate -> score -> explain -> broadcast
    """
    event = {
        "id": str(uuid.uuid4()),
        "user_id": request.user_id,
        "event_type": request.event_type,
        "category": request.category,
        "device_id": request.device_id,
        "ip": request.ip,
        "amount": request.amount,
        "beneficiary_id": request.beneficiary_id,
        "channel": request.channel,
        "segment": request.segment or get_segment_for_user(request.user_id),
        "is_new_account": 1 if is_new_account(request.user_id) else 0,
        "is_attack": request.is_attack or 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    result = await ingest_event(event)
    return result


@router.get("/events")
async def get_events(ids: str):
    """
    GET /api/events?ids=id1,id2,id3
    Fetch multiple events by ID, returned in chronological order.
    """
    if not ids:
        return {"events": []}
        
    db = await get_db()
    event_ids = [id.strip() for id in ids.split(",")]
    placeholders = ",".join(["?"] * len(event_ids))
    
    cursor = await db.execute(
        f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
        event_ids
    )
    rows = await cursor.fetchall()
    
    # row_factory is sqlite3.Row, convert to dict
    events = [dict(row) for row in rows]
    return {"events": events}
