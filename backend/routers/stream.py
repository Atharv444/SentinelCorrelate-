"""
stream.py - Simulation stream control endpoints for SentinelCorrelate.
POST /api/stream/start — starts background simulation loop
POST /api/stream/stop — stops background simulation loop
POST /api/stream/inject-attack — fires the hardcoded attack sequence
"""

import asyncio
import random
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks
from fastapi.responses import JSONResponse

from simulator.telemetry import generate_telemetry_event
from simulator.transactions import generate_transaction_event
from simulator.inject_attack import run_attack_sequence

router = APIRouter()

# Reference to the ingest function — set by main.py
_ingest_fn = None
_broadcast_fn = None

# Background simulation state
_simulation_task: asyncio.Task | None = None
_simulation_running = False

_attack_in_progress = False
_attack_lock = None


def set_ingest_fn(fn):
    """Set the ingestion pipeline function reference."""
    global _ingest_fn
    _ingest_fn = fn


def set_broadcast_fn(fn):
    """Set the WebSocket broadcast function reference."""
    global _broadcast_fn
    _broadcast_fn = fn


async def _simulation_loop():
    """Background loop that generates 1 event every 3 seconds."""
    global _simulation_running
    _simulation_running = True

    print("[STREAM] Simulation loop started")

    while _simulation_running:
        try:
            # 50/50 chance of telemetry vs transaction event
            if random.random() < 0.5:
                event = generate_telemetry_event()
            else:
                event = generate_transaction_event()

            if _ingest_fn:
                await _ingest_fn(event)

        except Exception as e:
            print(f"[STREAM] Error in simulation loop: {e}")

        await asyncio.sleep(3)

    print("[STREAM] Simulation loop stopped")


async def start_simulation():
    """Start the background simulation if not already running."""
    global _simulation_task, _simulation_running

    if _simulation_task and not _simulation_task.done():
        return False  # Already running

    _simulation_running = True
    _simulation_task = asyncio.create_task(_simulation_loop())
    return True


async def stop_simulation():
    """Stop the background simulation."""
    global _simulation_task, _simulation_running

    _simulation_running = False

    if _simulation_task and not _simulation_task.done():
        _simulation_task.cancel()
        try:
            await _simulation_task
        except asyncio.CancelledError:
            pass
    _simulation_task = None


@router.post("/stream/start")
async def start_stream():
    """POST /api/stream/start — starts background simulation if not already running."""
    started = await start_simulation()
    if started:
        return {"status": "started", "message": "Simulation loop started (1 event every 3s)"}
    else:
        return {"status": "already_running", "message": "Simulation loop is already running"}


@router.post("/stream/stop")
async def stop_stream():
    """POST /api/stream/stop — stops background simulation."""
    await stop_simulation()
    return {"status": "stopped", "message": "Simulation loop stopped"}


@router.post("/stream/inject-attack")
async def inject_attack(background_tasks: BackgroundTasks):
    """POST /api/stream/inject-attack — runs the attack sequence as a background task."""
    global _attack_in_progress, _attack_lock
    if _attack_lock is None:
        _attack_lock = asyncio.Lock()

    if not _ingest_fn:
        return {"status": "error", "message": "Ingestion pipeline not initialized"}

    async with _attack_lock:
        if _attack_in_progress:
            return JSONResponse(
                status_code=409,
                content={"status": "already_running", "message": "Attack sequence already in progress"}
            )
        _attack_in_progress = True

    async def _run_attack():
        global _attack_in_progress, _attack_lock
        try:
            await run_attack_sequence(
                ingest_pipeline_fn=_ingest_fn,
                websocket_broadcast_fn=_broadcast_fn
            )
        finally:
            async with _attack_lock:
                _attack_in_progress = False

    background_tasks.add_task(_run_attack)

    return {
        "status": "started",
        "message": "Attack sequence started (9 events over ~58 seconds)",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
