"""
models.py - Pydantic models for all request/response shapes in SentinelCorrelate.
"""

from pydantic import BaseModel, Field
from typing import Optional, List
from enum import Enum
from datetime import datetime


# --- Enums ---

class TelemetryEventType(str, Enum):
    MFA_FAILURE = "MFA_FAILURE"
    NEW_DEVICE = "NEW_DEVICE"
    SESSION_ANOMALY = "SESSION_ANOMALY"
    GEO_VELOCITY = "GEO_VELOCITY"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    OFF_HOURS_ACCESS = "OFF_HOURS_ACCESS"
    CONCURRENT_SESSION = "CONCURRENT_SESSION"


class TransactionEventType(str, Enum):
    RTGS = "RTGS"
    NEFT = "NEFT"
    UPI = "UPI"
    NEW_BENEFICIARY = "NEW_BENEFICIARY"
    HIGH_VALUE_WITHDRAWAL = "HIGH_VALUE_WITHDRAWAL"
    INTERNATIONAL_WIRE = "INTERNATIONAL_WIRE"
    PROFILE_MODIFICATION = "PROFILE_MODIFICATION"


class EventCategory(str, Enum):
    TELEMETRY = "TELEMETRY"
    TRANSACTION = "TRANSACTION"


class Segment(str, Enum):
    HNI = "HNI"
    RETAIL = "RETAIL"
    CORPORATE = "CORPORATE"


class RiskTier(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AnalystStatus(str, Enum):
    PENDING = "PENDING"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ESCALATED = "ESCALATED"


class ActionTaken(str, Enum):
    LOGGED = "LOGGED"
    MFA_CHALLENGE = "MFA_CHALLENGE"
    BLOCKED = "BLOCKED"
    SUSPENDED = "SUSPENDED"


# --- Request Models ---

class EventIngestRequest(BaseModel):
    category: str
    event_type: str
    user_id: str
    device_id: Optional[str] = None
    ip: Optional[str] = None
    amount: Optional[float] = None
    beneficiary_id: Optional[str] = None
    channel: Optional[str] = None
    segment: Optional[str] = None
    is_attack: Optional[int] = 0


class IncidentUpdateRequest(BaseModel):
    analyst_status: str
    analyst_id: str


class AccessControlRequest(BaseModel):
    user_id: str
    incident_id: str
    action: str


class QPCSealRequest(BaseModel):
    tx_id: str
    payload: dict


class QPCCompareRequest(BaseModel):
    payload: dict


# --- Response Models ---

class CorrelationResult(BaseModel):
    risk_score: float
    tier: str
    explanation: str
    pattern_hits: List[str]
    action_taken: str


class EventIngestResponse(BaseModel):
    event_id: str
    correlation_result: CorrelationResult


class IncidentResponse(BaseModel):
    id: str
    user_id: str
    risk_score: float
    risk_tier: str
    ml_score: Optional[float] = None
    rule_score: Optional[float] = None
    cross_account_boost: Optional[float] = None
    cold_start_boost: Optional[float] = None
    explanation: str
    pattern_hits: str
    correlated_event_ids: Optional[str] = None
    action_taken: Optional[str] = None
    analyst_status: str = "PENDING"
    analyst_id: Optional[str] = None
    analyst_timestamp: Optional[str] = None
    cert_in_deadline: Optional[str] = None
    created_at: str
    cross_account_signals: Optional[List[dict]] = None
    has_cross_account_signal: Optional[bool] = None


class IncidentListResponse(BaseModel):
    incidents: List[IncidentResponse]


class AccessControlResponse(BaseModel):
    success: bool
    action_taken: str
    timestamp: str
    user_id: str


class QPCSealResponse(BaseModel):
    kyber_ciphertext_hex: str
    public_key_fingerprint: str
    algorithm: str
    sealed_at: str


class QPCCompareResponse(BaseModel):
    rsa: dict
    kyber: dict


class HealthResponse(BaseModel):
    status: str
    timestamp: str
    models_loaded: bool


class WebSocketMessage(BaseModel):
    type: str  # "EVENT" | "INCIDENT" | "CROSS_ACCOUNT_ALERT"
    payload: dict
