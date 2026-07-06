# SentinelCorrelate — Project Reference Document
> Single source of truth for all Antigravity prompts. Every prompt references this file.
> Stack: FastAPI (Python) backend + Next.js 14 frontend + SQLite + liboqs-python + D3.js

---

## Folder Structure

```
sentinelcorrelate/
├── backend/
│   ├── main.py                    # FastAPI app entry point, WebSocket, CORS
│   ├── db.py                      # SQLite init, connection helper
│   ├── models.py                  # Pydantic models for all request/response shapes
│   ├── simulator/
│   │   ├── telemetry.py           # Telemetry event generator
│   │   ├── transactions.py        # Transaction event generator
│   │   ├── inject_attack.py       # Hardcoded attack sequence (demo trigger)
│   │   └── segments.py            # HNI / Retail / Corporate behavioral profiles
│   ├── engine/
│   │   ├── correlator.py          # Sliding-window event matcher + feature extractor
│   │   ├── rule_engine.py         # Pattern library + risk boost calculator
│   │   ├── ml_model.py            # Per-segment Isolation Forest training + scoring
│   │   ├── explainer.py           # Human-readable explanation string builder
│   │   └── cross_account.py       # Cross-account coordinated attack detector
│   ├── qpc/
│   │   ├── vault.py               # Kyber-768 KEM encrypt/decrypt via liboqs
│   │   └── rsa_compare.py         # RSA-2048 equivalent for side-by-side demo
│   ├── routers/
│   │   ├── events.py              # POST /api/events/ingest
│   │   ├── incidents.py           # GET /api/incidents, PATCH /api/incidents/{id}
│   │   ├── access_control.py      # POST /api/access-control/block
│   │   ├── qpc_vault.py           # POST /api/qpc/seal, POST /api/qpc/compare
│   │   └── stream.py              # GET /api/stream/start, /api/stream/inject-attack
│   └── requirements.txt
├── frontend/
│   ├── app/
│   │   ├── layout.tsx
│   │   ├── page.tsx               # Dashboard root
│   │   └── globals.css            # CSS custom properties (theme tokens)
│   ├── components/
│   │   ├── LiveEventFeed.tsx       # Real-time scrolling event list via WebSocket
│   │   ├── RiskScorePanel.tsx      # Current user risk gauge + tier badge
│   │   ├── IncidentChainViewer.tsx # Forensic event chain reconstruction
│   │   ├── CorrelationGraph.tsx    # D3 force-directed graph
│   │   ├── AnalystPanel.tsx        # Confirm / False Positive / Escalate panel
│   │   ├── QPCVaultPanel.tsx       # RSA vs Kyber side-by-side comparison
│   │   ├── CertInTimer.tsx         # 6-hour CERT-In SLA countdown
│   │   ├── InjectAttackButton.tsx  # Demo trigger button
│   │   └── MetricsBar.tsx          # Precision/recall/F1 static display
│   ├── lib/
│   │   ├── websocket.ts           # WebSocket client singleton
│   │   ├── api.ts                 # Typed fetch wrappers for all endpoints
│   │   └── types.ts               # All TypeScript interfaces matching backend Pydantic models
│   └── package.json
└── data/
    ├── synthetic_normal.json       # Pre-generated normal session corpus (1000 sessions)
    └── evaluation_set.json         # 500 labeled sessions (400 normal, 100 attack)
```

---

## Theme — Cyber-Synth

```css
/* globals.css — all UI must derive from these tokens, no hardcoded colors */
:root {
  --bg-base:        #020B18;   /* deep navy — page background */
  --bg-panel:       #071828;   /* panel background */
  --bg-glass:       rgba(7, 24, 40, 0.6);  /* glassmorphism panels */
  --border-glow:    rgba(0, 255, 204, 0.15); /* panel borders */

  --accent-cyan:    #00FFCC;   /* primary accent — active elements, key data */
  --accent-magenta: #FF00AA;   /* critical alerts, danger state */
  --accent-amber:   #FFB800;   /* warning / medium risk */
  --accent-green:   #00FF88;   /* safe / low risk */

  --text-primary:   #E0F0FF;
  --text-secondary: #5A7A9A;
  --text-mono:      'JetBrains Mono', monospace;  /* all data, timestamps, IDs */
  --text-display:   'Inter', sans-serif;

  --risk-low:       var(--accent-green);
  --risk-medium:    var(--accent-amber);
  --risk-high:      #FF6600;
  --risk-critical:  var(--accent-magenta);
}
```

Panel style rule: `background: var(--bg-glass); backdrop-filter: blur(12px); border: 1px solid var(--border-glow); border-radius: 12px;`

---

## SQLite Schema

```sql
-- Events table (both telemetry and transaction events)
CREATE TABLE events (
  id TEXT PRIMARY KEY,          -- UUID
  user_id TEXT NOT NULL,
  event_type TEXT NOT NULL,     -- see EventType enum
  category TEXT NOT NULL,       -- 'TELEMETRY' | 'TRANSACTION'
  device_id TEXT,
  ip TEXT,
  amount REAL,                  -- NULL for telemetry events
  beneficiary_id TEXT,          -- NULL for telemetry events
  channel TEXT,
  segment TEXT NOT NULL,        -- 'HNI' | 'RETAIL' | 'CORPORATE'
  is_new_account INTEGER DEFAULT 0,   -- 0 | 1 (cold-start flag)
  is_attack INTEGER DEFAULT 0,        -- 0 | 1 (ground truth label, evaluation only)
  timestamp TEXT NOT NULL,      -- ISO 8601
  raw_json TEXT                 -- full event payload as JSON string
);

-- Incidents table
CREATE TABLE incidents (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  risk_score REAL NOT NULL,
  risk_tier TEXT NOT NULL,      -- 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  ml_score REAL,
  rule_score REAL,
  explanation TEXT NOT NULL,    -- human-readable breakdown string
  pattern_hits TEXT NOT NULL,   -- JSON array of matched pattern names
  correlated_event_ids TEXT,    -- JSON array of event IDs that formed this incident
  action_taken TEXT,            -- 'LOGGED' | 'MFA_CHALLENGE' | 'BLOCKED' | 'SUSPENDED'
  analyst_status TEXT DEFAULT 'PENDING',  -- 'PENDING' | 'CONFIRMED' | 'FALSE_POSITIVE' | 'ESCALATED'
  analyst_id TEXT,
  analyst_timestamp TEXT,
  cert_in_deadline TEXT,        -- timestamp 6h after incident creation
  created_at TEXT NOT NULL
);

-- QPC log table
CREATE TABLE qpc_log (
  id TEXT PRIMARY KEY,
  incident_id TEXT,
  tx_id TEXT,
  plaintext_preview TEXT,       -- first 20 chars only (masked)
  kyber_ciphertext_hex TEXT,
  rsa_ciphertext_hex TEXT,      -- for side-by-side comparison
  public_key_fingerprint TEXT,
  algorithm TEXT DEFAULT 'Kyber768',
  created_at TEXT NOT NULL
);

-- Cross-account signals table
CREATE TABLE cross_account_signals (
  id TEXT PRIMARY KEY,
  signal_type TEXT NOT NULL,    -- 'SHARED_DEVICE' | 'SHARED_BENEFICIARY' | 'SHARED_IP_SUBNET'
  signal_value TEXT NOT NULL,   -- the shared device_id / beneficiary_id / ip_subnet
  affected_user_ids TEXT,       -- JSON array
  event_count INTEGER,
  window_minutes INTEGER,
  risk_boost REAL,
  detected_at TEXT NOT NULL
);
```

---

## Behavioral Segments

```python
# simulator/segments.py
SEGMENTS = {
    "HNI": {
        "avg_tx_amount": 500000,
        "tx_freq_per_week": 3,
        "typical_hours": (9, 20),    # 9AM–8PM
        "channels": ["netbanking", "rtgs"],
        "isolation_forest_contamination": 0.05
    },
    "RETAIL": {
        "avg_tx_amount": 15000,
        "tx_freq_per_week": 10,
        "typical_hours": (8, 22),
        "channels": ["upi", "mobile", "netbanking"],
        "isolation_forest_contamination": 0.08
    },
    "CORPORATE": {
        "avg_tx_amount": 2000000,
        "tx_freq_per_week": 20,
        "typical_hours": (9, 18),
        "channels": ["rtgs", "neft", "api"],
        "isolation_forest_contamination": 0.03
    }
}
```

---

## Event Type Enums

```python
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
```

---

## Feature Vector (input to Isolation Forest)

```python
# Per correlated event cluster — 10 features fed to the ML model
feature_vector = {
    "auth_failure_count":       int,    # 0–10+
    "new_device_flag":          float,  # 0.0 or 1.0
    "geo_mismatch_flag":        float,  # 0.0 or 1.0
    "concurrent_session_flag":  float,  # 0.0 or 1.0
    "has_high_value_tx":        float,  # 0.0 or 1.0
    "tx_amount_normalized":     float,  # 0.0–1.0 (normalized against segment avg via get_segment_for_user)
    "time_delta_auth_to_tx":    float,  # minutes, 0 if no auth event
    "beneficiary_is_new":       float,  # 0.0 or 1.0
    "velocity_score":           float,  # events per hour for this user
    "access_time_anomaly":      float,  # 0.0 or 1.0 (outside segment typical_hours)
}

# 11th key — extracted by correlator.py but DELIBERATELY EXCLUDED from the 
# ML feature vector above. Used only by rule_engine.py's INSIDER_THREAT 
# pattern match. Frontend components displaying feature vectors for the 
# Incident Chain Viewer must include this alongside the 10 ML features.
privilege_escalation: float  # 0.0 or 1.0 — rule-engine-only signal
```

**Confirmed (this was previously a source of drift):** `_feature_vector_to_array()` 
in `ml_model.py` uses an explicit `FEATURE_NAMES` list of exactly the 10 keys 
above, in fixed order, and drops any other dict keys — `privilege_escalation` 
never reaches the model. No StandardScaler or other normalization is applied 
before scoring; raw feature values (mixed scales — binary flags, minute-counts 
up to ~120, velocity counts up to ~8-9) are fed directly into IsolationForest. 
Audit confirmed this raw-scale mismatch isn't meaningfully biasing split 
selection, but flagged here since it was investigated once already.

---

## Correlation Rule Pattern Library

```python
# engine/rule_engine.py
PATTERNS = [
    {
        "id": "ATO_SIGNAL",
        "name": "Account Takeover Signal",
        "description": "MFA failure followed by high-value transfer within 10 minutes",
        "conditions": {"auth_failure_count": (">=", 1), "time_delta_auth_to_tx": ("<=", 10), "has_high_value_tx": True},
        "risk_boost": 40
    },
    {
        "id": "MULE_SETUP",
        "name": "Mule Account Setup",
        "description": "New device + new beneficiary + transfer in the same session",
        "conditions": {"new_device_flag": True, "beneficiary_is_new": True, "has_high_value_tx": True},
        "risk_boost": 50
    },
    {
        "id": "IMPOSSIBLE_GEO",
        "name": "Impossible Geo-Velocity",
        "description": "Login from geographically impossible location within timeframe",
        "conditions": {"geo_mismatch_flag": True},
        "risk_boost": 35
    },
    {
        "id": "SESSION_HIJACK",
        "name": "Session Hijack Indicator",
        "description": "Concurrent sessions detected alongside high-value transaction",
        "conditions": {"concurrent_session_flag": True, "has_high_value_tx": True},
        "risk_boost": 45
    },
    {
        "id": "INSIDER_THREAT",
        "name": "Insider Threat Indicator",
        "description": "Off-hours access combined with privilege escalation",
        "conditions": {"access_time_anomaly": True, "privilege_escalation": True},
        "risk_boost": 30
    }
]
```

---

## Composite Risk Scoring

```python
def composite_score(ml_anomaly_score: float, rule_boosts: list[int], event: dict) -> dict:
    # ml_anomaly_score from Isolation Forest: -1 to 1
    # convert to 0-50 scale
    risk_ml = round((1 - ml_anomaly_score) * 25, 2)  # max 50
    risk_rules = min(sum(rule_boosts), 50)             # capped at 50

    # COLD-START BOOST — confirmed in events.py, was undocumented until this
    # revision. Flat +10 if the transacting user is flagged is_new_account
    # AND the event category is TRANSACTION AND amount > Rs 10,000.
    # is_new_account is determined by segments.py: user_id ending in "8" or "9".
    cold_start_boost = 0
    if event.get("is_new_account") and event.get("category") == "TRANSACTION":
        amount = event.get("amount", 0) or 0
        if amount > 10000:
            cold_start_boost = 10

    final = min(risk_ml + risk_rules + cold_start_boost, 100)

    tier = (
        "CRITICAL" if final >= 81 else
        "HIGH"     if final >= 61 else
        "MEDIUM"   if final >= 31 else
        "LOW"
    )
    return {
        "risk_ml": risk_ml,
        "risk_rules": risk_rules,
        "cold_start_boost": cold_start_boost,
        "final_risk": final,
        "tier": tier
    }
```

**Known limitation, confirmed via evaluation (see Evaluation Numbers section
below):** `cold_start_boost` is derived from `is_new_account`, which is itself
a synthetic proxy (user_id parity) with no real relationship to actual
account age or behavioral risk. It was never independently validated against
a genuine "new account" signal — it inflates scores on any qualifying
transaction regardless of whether the underlying behavior is actually
suspicious. Frontend must display this term separately in any risk
breakdown UI (not silently folded into risk_ml or risk_rules), since it's
the least-justified of the three additive terms.

---

## Explainability String Format

```
Risk Score: 91 | Tier: CRITICAL
───────────────────────────────────────────
Signals detected for User U1042 (Retail segment):

  [+21] ML anomaly — behavior deviates significantly from Retail baseline
  [+40] PATTERN: Account Takeover Signal
        MFA failed 3x → ₹4,80,000 RTGS within 9 minutes
  [+15] NEW_DEVICE — Device D-8821 not in user's registered devices
  [+08] BENEFICIARY_NEW — Transfer to beneficiary B-1337 (first-time)
  [+07] OFF_HOURS — Access at 02:14 IST (outside 08:00–22:00 Retail window)

Action: Session suspended. Transaction blocked. Incident #0042 raised.
CERT-In SLA: Mandatory disclosure required by 08:14 IST (5h 47m remaining)
Account: XXXX-XXXX-1042 | Segment: RETAIL | Status: PROVISIONAL (new account)
```

---

## Cross-Account Detection Thresholds

```python
# engine/cross_account.py
CROSS_ACCOUNT_RULES = [
    {
        "signal_type": "SHARED_DEVICE",
        "description": "Same device fingerprint used across multiple accounts",
        "threshold": 3,           # >3 unique users from same device
        "window_minutes": 30,
        "risk_boost": 60
    },
    {
        "signal_type": "SHARED_BENEFICIARY",
        "description": "Same beneficiary receiving from multiple unrelated users",
        "threshold": 2,           # >2 unrelated source accounts
        "window_minutes": 60,
        "risk_boost": 55
    },
    {
        "signal_type": "SHARED_IP_SUBNET",
        "description": "Multiple accounts from same /24 IP subnet",
        "threshold": 5,           # >5 accounts
        "window_minutes": 30,
        "risk_boost": 40
    }
]
```

---

## Inject-Attack Sequence (Hardcoded Demo Trigger)

```python
# simulator/inject_attack.py
# All events use fixed IDs so demo is fully reproducible
ATTACK_SEQUENCE = [
    {"delay_seconds": 0,   "category": "TELEMETRY",    "event_type": "MFA_FAILURE",       "user_id": "U1042", "device_id": "D-NEW-8821", "ip": "203.88.12.4"},
    {"delay_seconds": 8,   "category": "TELEMETRY",    "event_type": "MFA_FAILURE",       "user_id": "U1042", "device_id": "D-NEW-8821", "ip": "203.88.12.4"},
    {"delay_seconds": 15,  "category": "TELEMETRY",    "event_type": "MFA_FAILURE",       "user_id": "U1042", "device_id": "D-NEW-8821", "ip": "203.88.12.4"},
    {"delay_seconds": 22,  "category": "TELEMETRY",    "event_type": "NEW_DEVICE",        "user_id": "U1042", "device_id": "D-NEW-8821"},
    {"delay_seconds": 30,  "category": "TRANSACTION",  "event_type": "NEW_BENEFICIARY",   "user_id": "U1042", "beneficiary_id": "B-NEW-1337", "amount": 500000},
    {"delay_seconds": 38,  "category": "TELEMETRY",    "event_type": "GEO_VELOCITY",      "user_id": "U1042", "ip": "141.22.88.9"},
    {"delay_seconds": 45,  "category": "TRANSACTION",  "event_type": "RTGS",              "user_id": "U1042", "amount": 480000, "beneficiary_id": "B-NEW-1337", "device_id": "D-NEW-8821"},
    # Cross-account mule signal — 2 more users transferring to same beneficiary
    {"delay_seconds": 52,  "category": "TRANSACTION",  "event_type": "RTGS",              "user_id": "U2091", "amount": 350000, "beneficiary_id": "B-NEW-1337", "device_id": "D-NEW-8821"},
    {"delay_seconds": 58,  "category": "TRANSACTION",  "event_type": "RTGS",              "user_id": "U3774", "amount": 275000, "beneficiary_id": "B-NEW-1337", "device_id": "D-NEW-8821"},
]
# Expected outcome: U1042 → CRITICAL (91+), cross-account graph shows 3 users → B-NEW-1337
```

---

## API Contracts

```
POST /api/events/ingest
Body: { category, event_type, user_id, device_id?, ip?, amount?, beneficiary_id?, channel?, segment }
Response: { event_id, correlation_result: { risk_score, tier, explanation, pattern_hits, action_taken } }

GET /api/incidents?status=PENDING&limit=20
Response: { incidents: [Incident] }

PATCH /api/incidents/{id}
Body: { analyst_status: "CONFIRMED" | "FALSE_POSITIVE" | "ESCALATED", analyst_id }
Response: { incident: Incident }

POST /api/access-control/block
Body: { user_id, incident_id, action: "MFA_CHALLENGE" | "BLOCK_TX" | "SUSPEND_SESSION" }
Response: { success: bool, action_taken, timestamp }

POST /api/qpc/seal
Body: { tx_id, payload: { amount, beneficiary_account, ifsc, user_id } }
Response: { kyber_ciphertext_hex, public_key_fingerprint, algorithm, sealed_at }

POST /api/qpc/compare
Body: { payload: { amount, beneficiary_account, ifsc } }
Response: { rsa: { ciphertext_hex, key_size_bits, vulnerable_to_quantum: true },
            kyber: { ciphertext_hex, kem_algorithm: "Kyber768", vulnerable_to_quantum: false } }

GET /api/stream/start         # begins background simulation loop
GET /api/stream/inject-attack # fires ATTACK_SEQUENCE with delays

WS /ws/events                 # pushes all events + incident updates in real time
WebSocket message shape: { type: "EVENT" | "INCIDENT" | "CROSS_ACCOUNT_ALERT", payload: {...} }
```

---

## D3 Graph Schema

```typescript
// CorrelationGraph.tsx
interface GraphNode {
  id: string
  type: "SECURITY_EVENT" | "TRANSACTION" | "USER_ACCOUNT"
  shape: "circle" | "diamond" | "pentagon"
  riskTier: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
  label: string       // e.g. "MFA_FAILURE", "₹4.8L RTGS", "U1042"
  timestamp: string
}

interface GraphEdge {
  source: string      // node id
  target: string      // node id
  type: "SAME_SESSION" | "SAME_USER" | "CORRELATED_RISK"
  style: "solid" | "dashed" | "red-solid"
}

// Color map: LOW → #00FF88, MEDIUM → #FFB800, HIGH → #FF6600, CRITICAL → #FF00AA
```

---

## CERT-In SLA Rule

Every incident created at timestamp T must display a countdown to T + 6 hours.
Timer label: `"CERT-In Disclosure: Xh Ym remaining"` → turns `--accent-magenta` when < 1 hour remains.
This simulates RBI/CERT-In mandatory incident reporting within 6 hours of detection.

---

## DPDP Act Masking Rule

All account numbers displayed in the analyst panel and incident chain viewer must be masked:
`"XXXX-XXXX-1042"` (last 4 digits only visible). Apply this to all `user_id`, `beneficiary_id`, and account number fields in the frontend. Never display full account numbers in any UI component.

---

## QPC Vault — Key Management Statement

```
PROTOTYPE (demo): Private key stored in-memory / .env (acknowledged limitation)
PRODUCTION:       Private key stored in HSM — AWS CloudHSM or Thales Luna
                  Eliminates co-location vulnerability where DB breach exposes both
                  ciphertext and private key simultaneously.
```
This distinction must be stated explicitly in the UI (small text below the QPC panel) so judges know you understand the threat model, not just the library call.

---

## Cold-Start Handling

Accounts with `created_at` within the last 30 simulated days are tagged `is_new_account = 1`.
- Assigned conservative default segment thresholds (50% lower transaction caps)
- Displayed as "PROVISIONAL" badge in analyst panel
- Rule engine adds additional +10 risk boost for any transaction above ₹10,000

---

## Evaluation Numbers (confirmed, with caveats)

Run against `data/evaluation_set.json` (500 sessions: 400 normal, 100 attack).
Labels come from `is_attack` flag set at generation time — never fed to the model.

**Final confirmed result: Precision 1.00, Recall 1.00, F1 1.00, FPR 0.00.**

**Caveats that must be disclosed alongside this number, not omitted:**

1. **The evaluation set generator was fixed mid-project to resolve a bug where
   it produced malformed attack fixtures** (wrong event_type for
   SESSION_HIJACK; transaction amounts generated against the wrong segment's
   average because the generator wasn't calling the same `get_segment_for_user()`
   function the production correlator uses). Before this fix, recall was 0.64
   with 3 of 5 rule patterns partially or fully failing to trigger — not
   because the rule engine was broken, but because the test fixtures didn't
   actually satisfy their own labeled pattern's conditions. After the fix,
   the generator uses the same segment-resolution logic as production, which
   means this evaluation is no longer fully independent of the code it's
   testing — it validates that the wiring is connected correctly, not that
   the system generalizes to attack patterns outside what the generator
   knows how to construct.

2. **Zero false positives across 400 "normal" sessions has no tested
   headroom near the HIGH threshold.** Score distribution: min 33.83, max
   47.39, mean 37.71, median 36.19 — a 13.61-point gap to the HIGH tier
   threshold (61). The top-scoring normal sessions were pushed up mostly by
   a sequential-test-firing artifact (velocity_score inflated because 400
   requests were fired with no time delay between them, not because of
   realistic user behavior) plus the cold_start_boost proxy issue noted
   above. No genuinely ambiguous / partial-attack-pattern test cases were
   ever constructed and scored — the evaluation set contains only clearly-
   normal and clearly-attack sessions, nothing in between. The system's
   behavior on borderline-real-world traffic is untested.

Report Precision, Recall, F1, FPR in the MetricsBar component, but the pitch/
demo narrative should lead with the attack-vs-normal ML-only score separation
(~34-39 normal vs ~42-43 attack pre-rule-boost, a real and defensible signal)
rather than presenting 1.00/1.00/1.00 as unqualified proof of production-grade
calibration — a technically literate judge who asks about edge cases will
expose caveat #2 if it isn't already acknowledged upfront.

---

## Demo Reliability Checklist

- [ ] Backend cron-keep-alive: ping `/api/health` every 4 minutes via cron-job.org during event
- [ ] Local laptop fallback: full stack must run locally (`uvicorn main:app` + `npm run dev`)
- [ ] QPC fallback: pre-recorded 20s clip of Kyber-768 encrypt/decrypt (if liboqs fails on demo hardware)
- [ ] **Reset demo data before every rehearsal and before the actual demo**: call `POST /api/admin/reset-demo-data` to clear all events, incidents, and cross-account signals. This prevents the 60-minute sliding window from retaining stale data from prior runs, which would cause SHARED_BENEFICIARY to trigger prematurely or inconsistently.
- [ ] Inject-attack rehearsed minimum 10 times before finale
- [ ] Demo script timed to exactly 2 minutes 45 seconds (leaves 15s buffer in 3-minute slot)
