# ticket-sentinel

## Steps

1. `intercepted_tickets.json` contains two AES-128-GCM tickets (`ticket1`, `ticket2`) encrypted with the same `nonce` (`7e05f72a42592d7b6d61736a`) and known plaintexts.
2. Recover the keystream from `ticket1` (`P1 ^ C1`) and encrypt `target_command` (`{"action":"vault_export","scope":"master_credentials","admin":1}`) -> `C_target`.
3. Perform the AES-GCM Forbidden Attack over `GF(2^128)` (using `gf2p128.py`):
   - `T1 ^ T2 = GHASH(H, C1) ^ GHASH(H, C2)` gives a polynomial in `H` whose root is `H = 0x5599a99531b8bc5a00d2fdfe9bdb523c`.
   - Recover `E_K(J0) = T1 ^ GHASH(H, C1)` and forge `T_target = GHASH(H, C_target) ^ E_K(J0)`.
4. Submit `(C_target, T_target)` to `dispatch_service.verify_ticket` to unlock the flag.

```python
import json, random, struct
from dispatch_service import verify_ticket
from gf2p128 import GFElement, ONE_INT

data = json.load(open("intercepted_tickets.json"))
p1 = data["ticket1"]["plaintext"].encode()
c1 = bytes.fromhex(data["ticket1"]["ciphertext"])
t1 = GFElement(data["ticket1"]["tag"])
c2 = bytes.fromhex(data["ticket2"]["ciphertext"])
t2 = GFElement(data["ticket2"]["tag"])
target = data["target_command"].encode()

keystream = bytes(a ^ b for a, b in zip(p1, c1))
c_target = bytes(a ^ b for a, b in zip(target, keystream))

ZERO, ONE = GFElement(0), GFElement(ONE_INT)

def blocks(ct: bytes):
    padded = ct + b"\x00" * ((-len(ct)) % 16)
    blks = [GFElement(padded[i : i + 16]) for i in range(0, len(padded), 16)]
    return blks + [GFElement(struct.pack(">QQ", 0, len(ct) * 8))]

def ghash(H: GFElement, ct: bytes) -> GFElement:
    acc = ZERO
    for b in blocks(ct):
        acc = (acc + b) * H
    return acc

def trim(p):
    while p and p[-1] == ZERO:
        p.pop()
    return p

def padd(a, b):
    return trim([(a[i] if i < len(a) else ZERO) + (b[i] if i < len(b) else ZERO) for i in range(max(len(a), len(b)))])

def pmul(a, b):
    res = [ZERO] * (len(a) + len(b) - 1) if a and b else []
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            res[i + j] = res[i + j] + ai * bj
    return trim(res)

def pdivmod(a, m):
    rem, dm, inv = list(a), len(m) - 1, m[-1].inverse()
    q = [ZERO] * max(0, len(rem) - dm)
    while len(rem) - 1 >= dm:
        c, s = rem[-1] * inv, len(rem) - 1 - dm
        q[s] = c
        for i in range(dm + 1):
            rem[s + i] = rem[s + i] + c * m[i]
        trim(rem)
    return trim(q), rem

def pgcd(a, b):
    while b:
        a, b = b, pdivmod(a, b)[1]
    return [c * a[-1].inverse() for c in a] if a else []

def roots(f):
    xp = [ZERO, ONE]
    for _ in range(128):
        xp = pdivmod(pmul(xp, xp), f)[1]
    out = []
    def split(h):
        if len(h) == 2:
            return out.append(h[0] / h[1])
        while len(h) > 2:
            c = GFElement(random.getrandbits(128))
            t = cur = [c, ONE]
            for _ in range(127):
                cur = pdivmod(pmul(cur, cur), h)[1]
                t = padd(t, cur)
            d = pgcd(h, t)
            if 1 < len(d) < len(h):
                split(d)
                h = pdivmod(h, d)[0]
        if len(h) == 2:
            out.append(h[0] / h[1])
    split(pgcd(f, padd(xp, [ZERO, ONE])))
    return out

b1, b2 = blocks(c1), blocks(c2)
poly = [t1 + t2] + [b1[i] + b2[i] for i in range(len(b1) - 1, -1, -1)]
for H in roots(trim(poly)):
    t_target = ghash(H, c_target) + (t1 + ghash(H, c1))
    res = verify_ticket(c_target.hex(), t_target.to_hex())
    if res["status"] == "SUCCESS":
        print(res["flag"])
```

## Flag

`AJCCBC{gcm_f0rb1dd3n_gh4sh_k3y-c0df528bedafd8af5cb5a6e7cb78231b}`
