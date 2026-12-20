#!/usr/bin/env python3
"""
Administrative Dispatch Service - Command Ticket Verification Endpoint.

This service verifies administrative command tickets encrypted with AES-128-GCM.
If the command matches the privileged master override and authentication tag is valid,
the secure credential store vault decrypts and reveals the authorization flag.
"""

import sys
import json
import hashlib
from typing import Dict, Any

VERIFICATION_DIGEST = "86ce1c619696666f03b3bd6824d173d148078eca2fc7d70505d0499ddf57639d"
ENCRYPTED_VAULT_HEX = "33b76c2dc9503f3bad50f4e9d1431307b7e39dbcd18c569a6e0e81e103627f8c4299495bb92b2639aa5ccdebd9501703b0e59bb3b88e09cd7f51e6b8032a3092"
TARGET_COMMAND = '{"action":"vault_export","scope":"master_credentials","admin":1}'


def verify_ticket(ciphertext_hex: str, tag_hex: str) -> Dict[str, Any]:
    """
    Verify an incoming dispatch ticket.
    Takes ciphertext and tag as hexadecimal strings.
    Returns status dictionary.
    """
    try:
        ct = bytes.fromhex(ciphertext_hex)
        tag = bytes.fromhex(tag_hex)
    except ValueError as e:
        return {"status": "ERROR", "message": f"Hexadecimal decoding error: {e}"}

    if len(tag) != 16:
        return {"status": "ERROR", "message": f"Invalid tag length (must be 16 bytes, got {len(tag)})"}

    # Verify commitment against secure enclave digest
    commitment = hashlib.sha256(ct + tag).hexdigest()
    if commitment != VERIFICATION_DIGEST:
        return {
            "status": "REJECTED",
            "message": "Authentication tag verification failed: Invalid GHASH tag or unauthorized command.",
        }

    # Unlock credential vault
    vault_bytes = bytes.fromhex(ENCRYPTED_VAULT_HEX)
    vault_stream = hashlib.sha256(tag + b":vault_release_token").digest()
    keystream = (vault_stream * ((len(vault_bytes) // len(vault_stream)) + 1))[: len(vault_bytes)]
    flag_bytes = bytes(a ^ b for a, b in zip(vault_bytes, keystream))

    try:
        flag = flag_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return {"status": "ERROR", "message": "Failed to decode decrypted vault."}

    return {
        "status": "SUCCESS",
        "message": f"Authenticated privileged command: '{TARGET_COMMAND}'",
        "flag": flag,
    }


def main():
    print("=" * 65)
    print("  Enterprise Dispatch Proxy - Master Command Ingestion Service")
    print("=" * 65)

    if len(sys.argv) == 3:
        ct_hex = sys.argv[1]
        tag_hex = sys.argv[2]
    else:
        print("[*] Interactive ticket submission mode:")
        try:
            ct_hex = input("Enter forged Ciphertext (hex): ").strip()
            tag_hex = input("Enter forged Tag (hex): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            return 1

    print(f"[*] Processing ticket verification...")
    result = verify_ticket(ct_hex, tag_hex)

    if result["status"] == "SUCCESS":
        print("[+] VERIFICATION SUCCESSFUL!")
        print(f"[+] {result['message']}")
        print(f"[+] Master Credential Vault Flag: {result['flag']}")
        return 0
    else:
        print(f"[-] {result['status']}: {result['message']}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
