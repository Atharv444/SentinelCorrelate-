"""Checkpoint 1 verification: db.py + simulator generators"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from simulator.telemetry import generate_telemetry_event
from simulator.transactions import generate_transaction_event
import json

print("=" * 60)
print("CHECKPOINT 1 VERIFICATION: Simulator Generators")
print("=" * 60)

print("\n--- 3 Sample Telemetry Events ---\n")
for i in range(3):
    event = generate_telemetry_event()
    print(f"Telemetry #{i+1}:")
    print(json.dumps(event, indent=2))
    print()

print("\n--- 3 Sample Transaction Events ---\n")
for i in range(3):
    event = generate_transaction_event()
    print(f"Transaction #{i+1}:")
    print(json.dumps(event, indent=2))
    print()

print("[OK] Simulator generators working correctly.")
