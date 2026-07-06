"""
admin.py - Administrative endpoints for SentinelCorrelate.
Includes a demonstration database reset endpoint.

WARNING: This router contains demo-tooling endpoints only.
None of these endpoints are production-safe and they MUST be removed 
or heavily secured with OAuth/RBAC in any deployed environment.
"""

from fastapi import APIRouter, HTTPException
from db import get_db

router = APIRouter()

@router.post("/admin/reset-demo-data")
async def reset_demo_data():
    """
    POST /api/admin/reset-demo-data
    Deletes all records from events, incidents, qpc_log, and cross_account_signals.
    Preserves ML models.
    """
    db = await get_db()
    try:
        # Delete simulated and correlated data
        await db.execute("DELETE FROM events")
        await db.execute("DELETE FROM incidents")
        await db.execute("DELETE FROM qpc_log")
        await db.execute("DELETE FROM cross_account_signals")
        await db.commit()
        return {
            "status": "success",
            "message": "Demo database cleared successfully. ML models persisted."
        }
    except Exception as e:
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Database clear failed: {str(e)}")
    finally:
        await db.close()
