"""
rsa_compare.py - RSA-2048 encryption for side-by-side comparison with Kyber-768.
Demonstrates the quantum vulnerability gap between classical and post-quantum crypto.
"""

import json
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

from .vault import seal_payload


def _encrypt_rsa(payload_bytes: bytes) -> tuple[bytes, int]:
    """
    Encrypt payload bytes with RSA-2048 (RSA-OAEP-SHA256).
    
    Returns:
        Tuple of (ciphertext_bytes, key_size_bits).
    """
    # Generate RSA-2048 private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    # RSA-OAEP can only encrypt up to (key_size/8 - 2*hash_size - 2) bytes
    # For RSA-2048 with SHA-256: 256 - 66 = 190 bytes max
    # If payload is larger, we truncate for demo purposes (real world would use hybrid)
    max_plaintext_len = (2048 // 8) - 2 * 32 - 2  # 190 bytes
    data_to_encrypt = payload_bytes[:max_plaintext_len]

    ciphertext = public_key.encrypt(
        data_to_encrypt,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext, 2048


def compare_encryption(payload: dict) -> dict:
    """
    Encrypt the same payload with both RSA-2048 and Kyber-768 for
    side-by-side comparison.

    Args:
        payload: Dict to encrypt (e.g., {amount, beneficiary_account, ifsc}).

    Returns:
        Dict with 'rsa' and 'kyber' sub-dicts containing ciphertext + metadata.
    """
    payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")

    # --- RSA-2048 encryption ---
    rsa_ciphertext, rsa_key_size = _encrypt_rsa(payload_bytes)

    # --- Kyber-768 encryption (via vault.py) ---
    # Use a temporary tx_id for comparison
    tx_id = f"compare-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    kyber_result = seal_payload(tx_id, payload)

    result = {
        "rsa": {
            "ciphertext_hex": rsa_ciphertext.hex(),
            "key_size_bits": rsa_key_size,
            "algorithm": "RSA-OAEP-SHA256",
            "vulnerable_to_quantum": True,
        },
        "kyber": {
            "ciphertext_hex": kyber_result["kyber_ciphertext_hex"],
            "kem_algorithm": "Kyber768",
            "key_size_bits": 1568,
            "vulnerable_to_quantum": False,
        }
    }

    return result
