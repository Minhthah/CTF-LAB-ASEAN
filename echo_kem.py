#!/usr/bin/env python3
"""
Echo-LWE: Lightweight Post-Quantum Key Encapsulation Mechanism.
Implements parameter generation, encapsulation, and decapsulation routines.
"""

import os
import hashlib
import numpy as np
from typing import Tuple, Dict, Any

# Cryptosystem Parameters
Q = 12289   # Modulus (NTT-friendly prime)
N = 32      # Secret dimension (lattice dimension)
M = 40      # Number of public LWE samples
L = 128     # Shared secret bit length (16 bytes)
BIAS = 40   # Hardware sensor DC bias applied to secret key coefficients

# AES-256 S-Box and Key Schedule Constants for Self-Contained Symmetric Cryptography
_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5e, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]
_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

def _xt(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1)

def _aes_key_expansion_256(key: bytes):
    w = list(key)
    for i in range(8, 60):
        t = w[(i-1)*4 : i*4]
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 8], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[x] for x in t]
        for j in range(4):
            w.append(w[(i-8)*4 + j] ^ t[j])
    return [w[i*16 : (i+1)*16] for i in range(15)]

def _aes_block_encrypt(blk: bytes, rkeys) -> bytes:
    s = list(blk)
    for j in range(16): s[j] ^= rkeys[0][j]
    for r in range(1, 14):
        s = [_SBOX[x] for x in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        ns = [0] * 16
        for c in range(4):
            i = c * 4
            s0, s1, s2, s3 = s[i], s[i+1], s[i+2], s[i+3]
            ns[i]   = _xt(s0 ^ s1) ^ s1 ^ s2 ^ s3
            ns[i+1] = _xt(s1 ^ s2) ^ s2 ^ s3 ^ s0
            ns[i+2] = _xt(s2 ^ s3) ^ s3 ^ s0 ^ s1
            ns[i+3] = _xt(s3 ^ s0) ^ s0 ^ s1 ^ s2
        s = [ns[j] ^ rkeys[r][j] for j in range(16)]
    s = [_SBOX[x] for x in s]
    s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
    return bytes(s[j] ^ rkeys[14][j] for j in range(16))

def aes_ctr_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """AES-256-CTR encrypt/decrypt routine."""
    rkeys = _aes_key_expansion_256(key)
    out = bytearray()
    for block_idx in range((len(data) + 15) // 16):
        ctr_block = nonce + block_idx.to_bytes(4, 'big')
        keystream = _aes_block_encrypt(ctr_block, rkeys)
        chunk = data[block_idx*16 : (block_idx+1)*16]
        for a, b in zip(chunk, keystream):
            out.append(a ^ b)
    return bytes(out)

# ---------------------------------------------------------------------------
# Echo-LWE Key Encapsulation Mechanism
# ---------------------------------------------------------------------------

def keygen(rng: np.random.Generator = None) -> Tuple[Tuple[np.ndarray, np.ndarray], np.ndarray]:
    """
    Generate Echo-LWE keypair.
    Public Key: (A, b) where b = (A * s + e) mod Q
    Private Key: s (biased secret vector in {BIAS-1, BIAS, BIAS+1}^N)
    """
    if rng is None:
        rng = np.random.default_rng()

    # Public random matrix A in Z_q^(M x N)
    A = rng.integers(0, Q, size=(M, N), dtype=np.int64)

    # Secret key: hardware-biased coefficients centered at BIAS
    s = rng.choice([-1, 0, 1], size=N) + BIAS

    # Error vector: small bounded noise in {-2, -1, 0, 1, 2}^M
    e = rng.choice([-2, -1, 0, 1, 2], size=M)

    # Public vector b in Z_q^M
    b = (np.dot(A, s) + e) % Q

    return (A, b), s

def encaps(A: np.ndarray, b: np.ndarray, rng: np.random.Generator = None) -> Tuple[Tuple[np.ndarray, np.ndarray], bytes]:
    """
    Encapsulate a random 128-bit shared secret.
    Returns: ((C1, c2), shared_secret_bytes)
      C1 = (R * A + E1) mod Q
      c2 = (R * b + e2 + floor(Q/2) * m) mod Q
    """
    if rng is None:
        rng = np.random.default_rng()

    # Generate 128-bit ephemeral shared secret
    shared_secret = os.urandom(L // 8)
    msg_bits = np.array([(byte >> (7 - j)) & 1 for byte in shared_secret for j in range(8)], dtype=np.int64)

    # Ephemeral ternary matrix R in {-1, 0, 1}^(L x M)
    R = rng.choice([-1, 0, 1], size=(L, M))

    # Small ephemeral error matrices
    E1 = rng.choice([-1, 0, 1], size=(L, N))
    e2 = rng.choice([-1, 0, 1], size=L)

    # Ciphertext components
    C1 = (np.dot(R, A) + E1) % Q
    c2 = (np.dot(R, b) + e2 + (Q // 2) * msg_bits) % Q

    return (C1, c2), shared_secret

def decaps(s: np.ndarray, C1: np.ndarray, c2: np.ndarray) -> bytes:
    """
    Decapsulate ciphertext using private secret vector s.
    v = (c2 - C1 * s) mod Q
    Bit decoding: bit_i = 1 if |v_i - floor(Q/2)| < floor(Q/4) else 0
    """
    v = (c2 - np.dot(C1, s)) % Q
    threshold = Q // 4
    half_q = Q // 2

    bits = [1 if abs(val - half_q) < threshold else 0 for val in v]

    # Reconstruct 16-byte shared secret from bitstream
    secret_bytes = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i+8]:
            byte = (byte << 1) | bit
        secret_bytes.append(byte)
    return bytes(secret_bytes)

def derive_aes_key(shared_secret: bytes) -> bytes:
    """Derive 256-bit symmetric key from shared secret using SHA-256."""
    return hashlib.sha256(shared_secret).digest()

def encrypt_flag(aes_key: bytes, flag: str) -> Dict[str, str]:
    """Encrypt plaintext flag with AES-256-CTR."""
    nonce = os.urandom(12)
    ct = aes_ctr_crypt(aes_key, nonce, flag.encode('utf-8'))
    return {
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ct.hex()
    }

def decrypt_flag(aes_key: bytes, enc_payload: Dict[str, str]) -> str:
    """Decrypt flag payload dictionary with AES-256-CTR."""
    nonce = bytes.fromhex(enc_payload["nonce_hex"])
    ct = bytes.fromhex(enc_payload["ciphertext_hex"])
    pt = aes_ctr_crypt(aes_key, nonce, ct)
    return pt.decode('utf-8', errors='replace')
