"""
incidents.py - Incident management endpoints for SentinelCorrelate.
GET /api/incidents - list incidents with filters
PATCH /api/incidents/{id} - analyst review update
"""

import json
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, HTTPException

from db import get_db
from models import IncidentUpdateRequest

router = APIRouter()


async def _get_signals_for_incident(db, user_id: str, created_at: str) -> list[dict]:
    try:
        created_dt = datetime.fromisoformat(created_at.replace('Z', '+00:00'))
        window_start = (created_dt - timedelta(minutes=60)).isoformat()
        
        cursor = await db.execute(
            """SELECT signal_type, signal_value, affected_user_ids, risk_boost, detected_at
               FROM cross_account_signals
               WHERE detected_at >= ? AND detected_at <= ?""",
            (window_start, created_at)
        )
        sig_rows = await cursor.fetchall()
        matching_signals = []
        for s in sig_rows:
            try:
                users = json.loads(s[2])
                if user_id in users:
                    matching_signals.append({
                        "signal_type": s[0],
                        "signal_value": s[1],
                        "affected_user_ids": users,
                        "risk_boost": s[3],
                        "detected_at": s[4]
                    })
            except Exception:
                continue
        return matching_signals
    except Exception as e:
        print(f"Error fetching signals: {e}")
        return []


@router.get("/incidents")
async def list_incidents(status: str = None, limit: int = 20, min_risk: float = 0):
    """
    GET /api/incidents
    Query params: status, limit (default 20), min_risk (default 0)
    """
    db = await get_db()
    try:
        query = """SELECT id, user_id, risk_score, risk_tier, ml_score, rule_score,
                          cross_account_boost, cold_start_boost, explanation, pattern_hits,
                          correlated_event_ids, action_taken, analyst_status,
                          analyst_id, analyst_timestamp, cert_in_deadline, created_at
                   FROM incidents WHERE risk_score >= ?"""
        params = [min_risk]

        if status:
            query += " AND analyst_status = ?"
            params.append(status)

        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        cursor = await db.execute(query, params)
        rows = await cursor.fetchall()

        incidents = []
        for row in rows:
            user_id = row[1]
            created_at = row[16]
            cross_boost = row[6] or 0.0
            
            signals = await _get_signals_for_incident(db, user_id, created_at)
            has_signal = len(signals) > 0 or cross_boost > 0.0
            
            incident = {
                "id": row[0],
                "user_id": user_id,
                "risk_score": row[2],
                "risk_tier": row[3],
                "ml_score": row[4],
                "rule_score": row[5],
                "cross_account_boost": row[6],
                "cold_start_boost": row[7],
                "explanation": row[8],
                "pattern_hits": row[9],
                "correlated_event_ids": row[10],
                "action_taken": row[11],
                "analyst_status": row[12],
                "analyst_id": row[13],
                "analyst_timestamp": row[14],
                "cert_in_deadline": row[15],
                "created_at": created_at,
                "cross_account_signals": signals,
                "has_cross_account_signal": has_signal
            }
            incidents.append(incident)

        return {"incidents": incidents}

    finally:
        await db.close()


@router.patch("/incidents/{incident_id}")
async def update_incident(incident_id: str, request: IncidentUpdateRequest):
    """
    PATCH /api/incidents/{id}
    Updates analyst_status, analyst_id, analyst_timestamp.
    """
    db = await get_db()
    try:
        # Check incident exists
        cursor = await db.execute(
            "SELECT id FROM incidents WHERE id = ?", (incident_id,)
        )
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")

        now = datetime.now(timezone.utc).isoformat()

        await db.execute(
            """UPDATE incidents
               SET analyst_status = ?, analyst_id = ?, analyst_timestamp = ?
               WHERE id = ?""",
            (request.analyst_status, request.analyst_id, now, incident_id)
        )
        await db.commit()

        # Fetch updated incident
        cursor = await db.execute(
            """SELECT id, user_id, risk_score, risk_tier, ml_score, rule_score,
                      cross_account_boost, cold_start_boost, explanation, pattern_hits,
                      correlated_event_ids, action_taken, analyst_status,
                      analyst_id, analyst_timestamp, cert_in_deadline, created_at
               FROM incidents WHERE id = ?""", (incident_id,)
        )
        row = await cursor.fetchone()

        user_id = row[1]
        created_at = row[16]
        cross_boost = row[6] or 0.0
        
        signals = await _get_signals_for_incident(db, user_id, created_at)
        has_signal = len(signals) > 0 or cross_boost > 0.0

        incident = {
            "id": row[0],
            "user_id": user_id,
            "risk_score": row[2],
            "risk_tier": row[3],
            "ml_score": row[4],
            "rule_score": row[5],
            "cross_account_boost": row[6],
            "cold_start_boost": row[7],
            "explanation": row[8],
            "pattern_hits": row[9],
            "correlated_event_ids": row[10],
            "action_taken": row[11],
            "analyst_status": row[12],
            "analyst_id": row[13],
            "analyst_timestamp": row[14],
            "cert_in_deadline": row[15],
            "created_at": created_at,
            "cross_account_signals": signals,
            "has_cross_account_signal": has_signal
        }

        return {"incident": incident}

    finally:
        await db.close()
