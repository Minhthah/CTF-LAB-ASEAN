# hydrapulse

## Steps

1. Read `hydrapulse_telemetry.py` -> stream cipher using a 64-bit LCG, `X_{n+1} = (a * X_n + c) mod 2^64`, with `a` and `c` unknown. Each output is written as 8 little-endian bytes and XORed with the data.
2. Read `telemetry_capture.json` -> 5 routine packets with known 8-byte plaintext (`{"t":21}`, `{"p":45}`, ...), plus one long encrypted `emergency_packet`. Each routine packet is exactly one LCG output.
3. Recover the keystream words: `ciphertext XOR plaintext`, read as little-endian 64-bit ints, gives 5 consecutive outputs `X1..X5`.
4. Recover `a`: consecutive differences satisfy `(X[n+2] - X[n+1]) = a * (X[n+1] - X[n]) mod 2^64`. The differences can be even, so a plain modular inverse is not safe. Lift `a` bit by bit instead, keeping every candidate that satisfies all the difference equations mod `2^k`. This leaves exactly one multiplier, `a = 0x5851f42d4c957f2d`.
5. Recover `c = X2 - a * X1 mod 2^64 = 0x14057b7ef767814f`. Check that `a` and `c` reproduce all of `X1..X5`.
6. The emergency packet continues the same stream. Start `HydraPulseCipher(a, c, X5)` and decrypt it. The output is printable JSON containing the flag.

```python
import json
from hydrapulse_telemetry import HydraPulseCipher

M = 1 << 64
cap = json.load(open("telemetry_capture.json"))

# keystream words from known plaintext (one 64-bit LCG output per packet)
X = []
for p in cap["routine_packets"]:
    ct = bytes.fromhex(p["ciphertext_hex"])
    pt = p["plaintext"].encode()
    ks = bytes(c ^ q for c, q in zip(ct, pt))
    X.append(int.from_bytes(ks, "little"))

# solve a * d[i] = d[i+1] (mod 2^64) by lifting a bit by bit
d = [(X[i + 1] - X[i]) % M for i in range(len(X) - 1)]
cands = [0]
for k in range(1, 65):
    mod = 1 << k
    cands = [
        a | (bit << (k - 1))
        for a in cands
        for bit in (0, 1)
        if all(((a | (bit << (k - 1))) * d[i] - d[i + 1]) % mod == 0
               for i in range(len(d) - 1))
    ]

ct = bytes.fromhex(cap["emergency_packet"]["ciphertext_hex"])
for a in cands:
    c = (X[1] - a * X[0]) % M
    if all((a * X[i] + c) % M == X[i + 1] for i in range(len(X) - 1)):
        print(HydraPulseCipher(a, c, X[-1]).decrypt(ct).decode())
```

## Flag

`AJCCBC{lc_prng_st4t3_r3c0v3ry-7d006fe85184fdb00350647e604acd3a}`
