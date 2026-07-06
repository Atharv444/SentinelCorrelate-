import asyncio
import aiohttp
import sqlite3
import json
from datetime import datetime, timezone

async def main():
    start_time = datetime.now(timezone.utc).isoformat()
    print(f"Starting test at {start_time}")
    
    url = "http://localhost:8000/api/stream/inject-attack"
    
    async with aiohttp.ClientSession() as session:
        # Fire 3 rapid requests
        tasks = [session.post(url) for _ in range(3)]
        responses = await asyncio.gather(*tasks)
        
        for i, resp in enumerate(responses):
            body = await resp.json()
            print(f"Request {i+1} status: {resp.status} - {body.get('status')}")

    print("Waiting 65 seconds for the attack sequence to fully complete...")
    await asyncio.sleep(65)
    
    # Check database
    db_path = 'c:/SentinelCorrelate/backend/sentinelcorrelate.db'
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Ensure we only count events generated after the test started
    cursor.execute("""
        SELECT event_type, COUNT(*) as count 
        FROM events 
        WHERE user_id = 'U1042' AND timestamp >= ? 
        GROUP BY event_type
    """, (start_time,))
    
    rows = cursor.fetchall()
    print("\nEvent counts for U1042 in DB during test:")
    for row in rows:
        print(f"  {row['event_type']}: {row['count']}")
        
if __name__ == "__main__":
    asyncio.run(main())
