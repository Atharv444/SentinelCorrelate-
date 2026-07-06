"""
access_control.py - Access control endpoint for SentinelCorrelate.
POST /api/access-control/block — logs RBAC action to incidents table.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from db import get_db
from models import AccessControlRequest

router = APIRouter()


@router.post("/access-control/block")
async def block_action(request: AccessControlRequest):
    """
    POST /api/access-control/block
    Logs action to incidents table (updates action_taken field).
    """
    db = await get_db()
    try:
        # Map action to action_taken value
        action_map = {
            "MFA_CHALLENGE": "MFA_CHALLENGE",
            "BLOCK_TX": "BLOCKED",
            "SUSPEND_SESSION": "SUSPENDED",
        }
        action_taken = action_map.get(request.action, request.action)

        # Update the incident's action_taken field
        cursor = await db.execute(
            "SELECT id FROM incidents WHERE id = ?", (request.incident_id,)
        )
        row = await cursor.fetchone()

        if row:
            await db.execute(
                "UPDATE incidents SET action_taken = ? WHERE id = ?",
                (action_taken, request.incident_id)
            )
            await db.commit()

        now = datetime.now(timezone.utc).isoformat()

        return {
            "success": True,
            "action_taken": action_taken,
            "timestamp": now,
            "user_id": request.user_id,
        }

    finally:
        await db.close()
