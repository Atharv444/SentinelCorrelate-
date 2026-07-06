import asyncio
import aiohttp
import sqlite3
import json

async def run_inject():
    url = "http://localhost:8000/api/stream/inject-attack"
    async with aiohttp.ClientSession() as session:
        resp = await session.post(url)
        body = await resp.json()
        print(f"Inject attack initiated: {body}")
    print("Waiting 65 seconds for attack sequence to complete...")
    await asyncio.sleep(65)

async def reset_db():
    url = "http://localhost:8000/api/admin/reset-demo-data"
    async with aiohttp.ClientSession() as session:
        resp = await session.post(url)
        body = await resp.json()
        print(f"DB Reset: {body}")

def check_db_contamination():
    db_path = 'c:/SentinelCorrelate/backend/sentinelcorrelate.db'
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("SELECT id, timestamp FROM events WHERE user_id = 'U1042' ORDER BY timestamp DESC LIMIT 5")
    events = cursor.fetchall()
    
    cursor.execute("SELECT id, created_at, risk_score, cross_account_boost FROM incidents WHERE user_id = 'U3774' ORDER BY created_at DESC")
    incidents = cursor.fetchall()
    
    cursor.execute("SELECT id, detected_at, signal_type, signal_value, risk_boost, affected_user_ids FROM cross_account_signals")
    cas = cursor.fetchall()
    
    print("\n--- DB STATE ---")
    print(f"Total events for U1042: {len(events)}")
    print(f"U3774 Incidents: {len(incidents)}")
    for inc in incidents:
        print(f"  Incident ID: {inc['id']}, Created: {inc['created_at']}, Risk: {inc['risk_score']}, CABoost: {inc['cross_account_boost']}")
    
    print(f"Cross Account Signals: {len(cas)}")
    for sig in cas:
         print(f"  CAS ID: {sig['id']}, Detected: {sig['detected_at']}, Type: {sig['signal_type']}, Affected: {sig['affected_user_ids']}")
    print("----------------\n")

async def main():
    print("=== PHASE 1: Fresh Run ===")
    await reset_db()
    await run_inject()
    check_db_contamination()
    
    print("=== PHASE 2: Contaminated Double Run (No Reset) ===")
    print("Running inject again WITHOUT resetting the database...")
    await run_inject()
    check_db_contamination()
    
    print("=== PHASE 3: Clean Run Post-Reset ===")
    await reset_db()
    await run_inject()
    check_db_contamination()

if __name__ == "__main__":
    asyncio.run(main())
