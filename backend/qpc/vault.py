"""
vault.py - Kyber-768 KEM encrypt via liboqs for SentinelCorrelate QPC Vault.

IMPORTANT: Wraps all oqs calls in try/except. If liboqs is not available,
falls back to a mock that returns realistic-looking hex strings.

# DEMO ONLY: Production deployment requires HSM (AWS CloudHSM / Thales Luna)
"""

import json
import hashlib
import os
import secrets
from datetime import datetime, timezone

# Track whether we are using real liboqs or mock fallback
_USING_REAL_OQS = False
_oqs_module = None

try:
    import oqs
    _oqs_module = oqs
    # Verify Kyber768 is actually available
    _test_kem = oqs.KeyEncapsulation("Kyber768")
    _USING_REAL_OQS = True
    del _test_kem
    print("[QPC] liboqs loaded successfully — using real Kyber-768 KEM")
except Exception as e:
    _USING_REAL_OQS = False
    print(f"[FALLBACK] liboqs not available — using mock QPC output (reason: {e})")


def _real_seal(payload_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """
    Seal payload using real liboqs Kyber-768 KEM.
    Returns (ciphertext, public_key, shared_secret).
    """
    # Generate a Kyber-768 keypair
    kem = _oqs_module.KeyEncapsulation("Kyber768")
    public_key = kem.generate_keypair()

    # Encapsulate: generates ciphertext + shared_secret
    ciphertext, shared_secret = kem.encap_secret(public_key)

    # Use shared_secret as AES key to encrypt the payload
    # We use AES-GCM via the cryptography library
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    # Derive a 256-bit key from the shared secret
    aes_key = hashlib.sha256(shared_secret).digest()
    nonce = os.urandom(12)  # 96-bit nonce for AES-GCM

    aesgcm = AESGCM(aes_key)
    encrypted_payload = aesgcm.encrypt(nonce, payload_bytes, None)

    # Combine nonce + encrypted payload as the full ciphertext
    full_ciphertext = nonce + encrypted_payload

    # DEMO ONLY: Private key stored in memory only
    # Production deployment requires HSM (AWS CloudHSM / Thales Luna)

    return full_ciphertext, public_key, shared_secret


def _mock_seal(payload_bytes: bytes) -> tuple[bytes, bytes, bytes]:
    """
    Mock seal when liboqs is not available.
    Returns realistic-looking hex strings that mimic Kyber-768 output sizes.
    """
    # Kyber-768 ciphertext is 1088 bytes; we simulate with nonce(12) + encrypted
    mock_shared_secret = secrets.token_bytes(32)

    # Use real AES-GCM encryption with a random key to produce realistic output
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    aes_key = hashlib.sha256(mock_shared_secret).digest()
    nonce = os.urandom(12)

    aesgcm = AESGCM(aes_key)
    encrypted_payload = aesgcm.encrypt(nonce, payload_bytes, None)
    full_ciphertext = nonce + encrypted_payload

    # Mock public key (Kyber-768 public key is 1184 bytes)
    mock_public_key = secrets.token_bytes(1184)

    return full_ciphertext, mock_public_key, mock_shared_secret


def is_using_real_oqs() -> bool:
    """Returns True if real liboqs is available and being used."""
    return _USING_REAL_OQS


def seal_payload(tx_id: str, payload: dict) -> dict:
    """
    Seal a transaction payload using Kyber-768 KEM (or mock fallback).

    Args:
        tx_id: Transaction ID for reference.
        payload: Dict to encrypt (e.g., {amount, beneficiary_account, ifsc}).

    Returns:
        Dict with kyber_ciphertext_hex, public_key_fingerprint, algorithm, sealed_at.
    """
    payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")

    if _USING_REAL_OQS:
        ciphertext, public_key, shared_secret = _real_seal(payload_bytes)
    else:
        ciphertext, public_key, shared_secret = _mock_seal(payload_bytes)

    # Public key fingerprint: first 16 bytes of public_key as hex
    fingerprint = public_key[:16].hex()

    result = {
        "kyber_ciphertext_hex": ciphertext.hex(),
        "public_key_fingerprint": fingerprint,
        "algorithm": "Kyber768",
        "sealed_at": datetime.now(timezone.utc).isoformat(),
        "tx_id": tx_id,
        "using_real_oqs": _USING_REAL_OQS,
    }

    return result
