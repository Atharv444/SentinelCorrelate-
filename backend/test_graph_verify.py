"""
Verify Checkpoint 4: D3 Correlation Graph data integrity.
Resets DB, runs inject-attack, waits, then verifies the API response
contains the correct cross-account signals for graph rendering.
"""
import asyncio
import aiohttp
import json

async def main():
    base = "http://localhost:8000/api"
    
    async with aiohttp.ClientSession() as session:
        # 1. Reset
        async with session.post(f"{base}/admin/reset-demo-data") as resp:
            print(f"Reset: {await resp.json()}")
        
        # 2. Inject
        async with session.post(f"{base}/stream/inject-attack") as resp:
            print(f"Inject: {await resp.json()}")
        
        # 3. Wait for completion
        print("Waiting 65s for attack sequence...")
        await asyncio.sleep(65)
        
        # 4. Fetch incidents
        async with session.get(f"{base}/incidents?status=PENDING&limit=20") as resp:
            data = await resp.json()
        
        incidents = data.get("incidents", [])
        print(f"\nTotal incidents: {len(incidents)}")
        
        for inc in incidents:
            uid = inc["user_id"]
            score = inc["risk_score"]
            tier = inc["risk_tier"]
            ca_boost = inc.get("cross_account_boost", 0)
            ca_sigs = inc.get("cross_account_signals", [])
            has_ca = inc.get("has_cross_account_signal", False)
            
            print(f"\n  User: {uid}")
            print(f"    Score: {score}, Tier: {tier}")
            print(f"    cross_account_boost: {ca_boost}")
            print(f"    has_cross_account_signal: {has_ca}")
            print(f"    cross_account_signals count: {len(ca_sigs)}")
            
            for sig in ca_sigs:
                print(f"    Signal: type={sig['signal_type']}, value={sig['signal_value']}")
                print(f"      affected_user_ids: {sig['affected_user_ids']}")
        
        # 5. Verify the graph would render correctly
        print("\n--- GRAPH RENDERING VERIFICATION ---")
        # Find the incident with cross-account signals (should be U3774's)
        ca_incidents = [i for i in incidents if i.get("cross_account_signals")]
        
        if not ca_incidents:
            print("FAIL: No incidents have cross_account_signals!")
            return
        
        latest = max(ca_incidents, key=lambda i: i["created_at"])
        print(f"Latest incident with CA signals: user={latest['user_id']}, id={latest['id'][:8]}")
        
        for sig in latest["cross_account_signals"]:
            affected = sig["affected_user_ids"]
            print(f"\nShared node: {sig['signal_value']} (type={sig['signal_type']})")
            print(f"Connected user nodes: {affected}")
            
            expected_users = {"U1042", "U2091", "U3774"}
            actual_users = set(affected)
            
            if expected_users == actual_users:
                print("PASS: All 3 users (U1042, U2091, U3774) connected to beneficiary")
            else:
                missing = expected_users - actual_users
                extra = actual_users - expected_users
                print(f"FAIL: Missing={missing}, Extra={extra}")
        
        print("\n--- EXPECTED D3 GRAPH STRUCTURE ---")
        print("Nodes:")
        print(f"  [pentagon] {latest['user_id']} (primary user, {latest['risk_tier']})")
        for sig in latest["cross_account_signals"]:
            print(f"  [diamond]  {sig['signal_value']} (shared beneficiary, CRITICAL)")
            for uid in sig["affected_user_ids"]:
                if uid != latest["user_id"]:
                    print(f"  [pentagon] {uid} (affected user, HIGH)")
        print("Edges:")
        for sig in latest["cross_account_signals"]:
            for uid in sig["affected_user_ids"]:
                print(f"  {uid} --[red-solid CORRELATED_RISK]--> {sig['signal_value']}")

if __name__ == "__main__":
    asyncio.run(main())
