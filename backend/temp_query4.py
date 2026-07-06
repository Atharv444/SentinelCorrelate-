import sqlite3
import json

db_path = 'c:/SentinelCorrelate/backend/sentinelcorrelate.db'
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute("SELECT event_type, timestamp FROM events WHERE user_id = 'U1042' AND timestamp BETWEEN '2026-07-04T05:34:00' AND '2026-07-04T05:35:10' ORDER BY timestamp ASC")
rows = cursor.fetchall()
print(json.dumps([dict(r) for r in rows], indent=2))
