"""
qpc_vault.py - QPC Vault endpoints for SentinelCorrelate.
POST /api/qpc/seal — Kyber-768 seal + log to qpc_log table.
POST /api/qpc/compare — RSA vs Kyber side-by-side comparison.
"""

import uuid
import json
from datetime import datetime, timezone

from fastapi import APIRouter

from db import get_db
from models import QPCSealRequest, QPCCompareRequest
from qpc.vault import seal_payload
from qpc.rsa_compare import compare_encryption

router = APIRouter()


@router.post("/qpc/seal")
async def seal_endpoint(request: QPCSealRequest):
    """
    POST /api/qpc/seal
    Calls vault.seal_payload and saves to qpc_log table.
    """
    result = seal_payload(request.tx_id, request.payload)

    # Save to qpc_log
    db = await get_db()
    try:
        log_id = str(uuid.uuid4())
        plaintext_preview = json.dumps(request.payload)[:20]
        now = datetime.now(timezone.utc).isoformat()

        await db.execute(
            """INSERT INTO qpc_log (id, incident_id, tx_id, plaintext_preview,
               kyber_ciphertext_hex, public_key_fingerprint, algorithm, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                log_id, None, request.tx_id, plaintext_preview,
                result["kyber_ciphertext_hex"],
                result["public_key_fingerprint"],
                result["algorithm"], now
            )
        )
        await db.commit()
    finally:
        await db.close()

    return {
        "kyber_ciphertext_hex": result["kyber_ciphertext_hex"],
        "public_key_fingerprint": result["public_key_fingerprint"],
        "algorithm": result["algorithm"],
        "sealed_at": result["sealed_at"],
    }


@router.post("/qpc/compare")
async def compare_endpoint(request: QPCCompareRequest):
    """
    POST /api/qpc/compare
    Calls rsa_compare.compare_encryption for side-by-side display.
    """
    result = compare_encryption(request.payload)
    return result
