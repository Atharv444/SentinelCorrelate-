import sqlite3
import json

db_path = 'c:/SentinelCorrelate/backend/sentinelcorrelate.db'
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute("SELECT * FROM incidents WHERE user_id = 'U1042' ORDER BY created_at DESC LIMIT 1")
row = cursor.fetchone()
print(json.dumps(dict(row), indent=2))
