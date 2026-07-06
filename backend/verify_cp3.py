"""
Checkpoint 3 verification:
1. Attempt real oqs.KeyEncapsulation import — report success or fallback
2. Test seal_payload() and compare_encryption()
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

import json

print("=" * 60)
print("CHECKPOINT 3 VERIFICATION: qpc/ module")
print("=" * 60)

# ============================================================
# Test 1: liboqs import attempt — explicit report
# ============================================================
print("\n--- Test 1: liboqs import attempt ---\n")

oqs_available = False
oqs_error = None
try:
    import oqs
    kem = oqs.KeyEncapsulation("Kyber768")
    oqs_available = True
    print("[RESULT] oqs.KeyEncapsulation('Kyber768') SUCCEEDED")
    print(f"         liboqs version / module: {oqs}")
    del kem
except ImportError as e:
    oqs_error = f"ImportError: {e}"
    print(f"[RESULT] oqs import FAILED: {oqs_error}")
except Exception as e:
    oqs_error = f"{type(e).__name__}: {e}"
    print(f"[RESULT] oqs import FAILED: {oqs_error}")

if oqs_available:
    print("\n  >>> USING REAL liboqs Kyber-768 KEM <<<")
else:
    print("\n  >>> FELL BACK TO MOCK QPC OUTPUT <<<")
    print(f"  >>> Reason: {oqs_error}")

# ============================================================
# Test 2: vault.seal_payload()
# ============================================================
print("\n--- Test 2: vault.seal_payload() ---\n")

from qpc.vault import seal_payload, is_using_real_oqs

print(f"vault.is_using_real_oqs() = {is_using_real_oqs()}")
print()

test_payload = {
    "amount": 480000,
    "beneficiary_account": "1234567890",
    "ifsc": "HDFC0001234",
    "user_id": "U1042"
}

result = seal_payload("TX-TEST-001", test_payload)
print("seal_payload() result:")
print(f"  algorithm: {result['algorithm']}")
print(f"  sealed_at: {result['sealed_at']}")
print(f"  public_key_fingerprint: {result['public_key_fingerprint']}")
print(f"  using_real_oqs: {result['using_real_oqs']}")
print(f"  kyber_ciphertext_hex (first 80 chars): {result['kyber_ciphertext_hex'][:80]}...")
print(f"  kyber_ciphertext_hex length: {len(result['kyber_ciphertext_hex'])} hex chars")

assert result["algorithm"] == "Kyber768"
assert len(result["kyber_ciphertext_hex"]) > 0
assert len(result["public_key_fingerprint"]) == 32  # 16 bytes = 32 hex chars
print("\n[OK] seal_payload() works correctly")

# ============================================================
# Test 3: rsa_compare.compare_encryption()
# ============================================================
print("\n--- Test 3: rsa_compare.compare_encryption() ---\n")

from qpc.rsa_compare import compare_encryption

compare_payload = {
    "amount": 480000,
    "beneficiary_account": "1234567890",
    "ifsc": "HDFC0001234"
}

comparison = compare_encryption(compare_payload)
print("compare_encryption() result:")
print()
print("  RSA:")
print(f"    algorithm: {comparison['rsa']['algorithm']}")
print(f"    key_size_bits: {comparison['rsa']['key_size_bits']}")
print(f"    vulnerable_to_quantum: {comparison['rsa']['vulnerable_to_quantum']}")
print(f"    ciphertext_hex (first 80 chars): {comparison['rsa']['ciphertext_hex'][:80]}...")
print(f"    ciphertext_hex length: {len(comparison['rsa']['ciphertext_hex'])} hex chars")
print()
print("  Kyber:")
print(f"    kem_algorithm: {comparison['kyber']['kem_algorithm']}")
print(f"    key_size_bits: {comparison['kyber']['key_size_bits']}")
print(f"    vulnerable_to_quantum: {comparison['kyber']['vulnerable_to_quantum']}")
print(f"    ciphertext_hex (first 80 chars): {comparison['kyber']['ciphertext_hex'][:80]}...")
print(f"    ciphertext_hex length: {len(comparison['kyber']['ciphertext_hex'])} hex chars")

assert comparison["rsa"]["vulnerable_to_quantum"] == True
assert comparison["kyber"]["vulnerable_to_quantum"] == False
assert comparison["rsa"]["algorithm"] == "RSA-OAEP-SHA256"
assert comparison["kyber"]["kem_algorithm"] == "Kyber768"
assert comparison["kyber"]["key_size_bits"] == 1568
assert len(comparison["rsa"]["ciphertext_hex"]) > 0
assert len(comparison["kyber"]["ciphertext_hex"]) > 0

print("\n[OK] compare_encryption() works correctly — both ciphertexts generated")

# ============================================================
# Summary
# ============================================================
print("\n" + "=" * 60)
print("CHECKPOINT 3 SUMMARY")
print("=" * 60)
if oqs_available:
    print("  liboqs: REAL Kyber-768 KEM (succeeded)")
else:
    print(f"  liboqs: MOCK FALLBACK (reason: {oqs_error})")
print("  seal_payload(): OK")
print("  compare_encryption(): OK")
print("  No crashes, all assertions passed.")
