"""
main.py - FastAPI application entry point for SentinelCorrelate.
Includes CORS, WebSocket manager, all routers, startup initialization.
"""

import asyncio
import json
from datetime import datetime, timezone
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from db import init_db
from engine.ml_model import load_models, are_models_loaded
from routers import events, incidents, access_control, qpc_vault, stream, admin


# --- WebSocket Manager ---

class WebSocketManager:
    """Maintains list of connected WebSocket clients and broadcasts messages."""

    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        print(f"[WS] Client connected ({len(self.active_connections)} total)")

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        print(f"[WS] Client disconnected ({len(self.active_connections)} total)")

    async def broadcast(self, message: dict):
        """Send message to all connected clients."""
        disconnected = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.append(connection)

        for conn in disconnected:
            self.disconnect(conn)


ws_manager = WebSocketManager()


# --- Lifespan ---

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    # Startup
    print("[STARTUP] Initializing database...")
    await init_db()
    print("[STARTUP] Database initialized.")

    print("[STARTUP] Loading/training ML models...")
    load_models()
    print("[STARTUP] ML models ready.")

    # Wire up broadcast function and ingest function to routers
    events.set_broadcast_fn(ws_manager.broadcast)
    stream.set_broadcast_fn(ws_manager.broadcast)
    stream.set_ingest_fn(events.ingest_event)

    # Simulation loop is NOT auto-started at boot.
    # Call POST /api/stream/start to begin simulation explicitly.
    print("[STARTUP] Simulation loop ready (call /api/stream/start to begin).")

    print("[STARTUP] SentinelCorrelate backend ready.")
    
    yield
    
    # Shutdown
    print("[SHUTDOWN] Stopping simulation...")
    await stream.stop_simulation()
    print("[SHUTDOWN] Done.")


# --- App ---

app = FastAPI(
    title="SentinelCorrelate",
    description="AI-driven cybersecurity correlation engine for banking",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "https://*.vercel.app"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers with /api prefix
app.include_router(events.router, prefix="/api")
app.include_router(incidents.router, prefix="/api")
app.include_router(access_control.router, prefix="/api")
app.include_router(qpc_vault.router, prefix="/api")
app.include_router(stream.router, prefix="/api")
app.include_router(admin.router, prefix="/api")


# --- Health endpoint ---

@app.get("/api/health")
async def health():
    """GET /api/health — returns status and model loading state."""
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "models_loaded": are_models_loaded(),
    }


# --- WebSocket endpoint ---

@app.websocket("/ws/events")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time event streaming."""
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive; client can send pings
            data = await websocket.receive_text()
            # Echo back as acknowledgment
            await websocket.send_json({"type": "ACK", "payload": {"message": data}})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
