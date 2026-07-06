import sqlite3
import json

db_path = 'c:/SentinelCorrelate/backend/sentinelcorrelate.db'
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute("SELECT risk_score, ml_score, rule_score, explanation FROM incidents WHERE user_id = 'U1042' ORDER BY created_at DESC LIMIT 1")
row = cursor.fetchone()
d = dict(row)
print(f"risk_score: {d['risk_score']}")
print(f"ml_score: {d['ml_score']}")
print(f"rule_score: {d['rule_score']}")
# Just print the first few lines of explanation
print("explanation lines:")
for line in d['explanation'].split('\n')[:8]:
    print(line)
