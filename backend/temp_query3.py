import sqlite3
import json

db_path = 'c:/SentinelCorrelate/backend/sentinelcorrelate.db'
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute("SELECT id, timestamp FROM events WHERE user_id = 'U1042' AND event_type = 'NEW_DEVICE' ORDER BY timestamp DESC")
rows = cursor.fetchall()
print(json.dumps([dict(r) for r in rows], indent=2))
