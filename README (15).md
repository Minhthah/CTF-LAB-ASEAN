# bastion-agent

## Steps

1. Run `file` / `strings` on `bastion_agent` -> stripped x86-64 PIE ELF; no config strings or C2 endpoints, but imports `ptrace`, `fopen`, `strtol`, `strlen` and references `/proc/self/status` / `TracerPid:` (anti-debug) plus the string `SENTINEL_IV_2026`. Static analysis only (`objdump -d -M intel`).
2. Disassemble `main` (`0x10c0`): `argv[1]` must be exactly `0x13` (19) bytes -> matches `AUTH-XXXX-XXXX-XXXX`. It then checks `TracerPid` in `/proc/self/status` and calls `ptrace(PTRACE_TRACEME)`; the result seeds the initial DFA state (`0` when untraced, `0xff` when traced), so debugging breaks validation.
3. Key validation is a DFA: for each of the 19 chars, `state = table[(state << 8) + char]` with the table at `0x3260` (8 states x 256 bytes). `0xff` means reject and the final state must be `7`. Dump the table and run a DP/backtrack over the known format (`AUTH-` + digits, hyphens at index 9 and 14) -> exactly **one** accepted key: `AUTH-7731-9842-8819`.
4. Post-validation, the binary derives the payload key: build the AES S-box at runtime (GF(2^8) inverse + affine `0x63`), compute `SHA-256(key)` (single block, length `0x98` bits = 19 bytes, standard IVs / K constants at `0x3060`), take `digest[:16]` as an AES-128 key (44-word schedule, Rcon at `0x3040`) and run **AES-128-CTR** with the initial counter block `SENTINEL_IV_2026` (big-endian increment) over the 62-byte blob at `0x3220`.
5. Re-implement the routine in Python with the recovered key, decrypt the blob, and confirm by running the binary: `./bastion_agent AUTH-7731-9842-8819` -> `[+] Sentinel authorization accepted.`

```python
import hashlib

d = open("bastion_agent", "rb").read()

# 1) recover the only key accepted by the DFA (table @ 0x3260, accept state 7)
T = d[0x3260:0x3260 + 8 * 256]
allowed = []
for i in range(19):
    if i < 5:           allowed.append([ord("AUTH-"[i])])
    elif i in (9, 14):  allowed.append([ord("-")])
    else:               allowed.append(list(range(48, 58)))

sol = []
def dfs(i, s, p):
    if i == 19:
        if s == 7: sol.append(bytes(p))
        return
    for c in allowed[i]:
        t = T[s * 256 + c]
        if t != 0xFF and t < 8:
            dfs(i + 1, t, p + [c])
dfs(0, 0, [])
key = sol[0]
print(key.decode())

# 2) AES-128-CTR (S-box generated like the binary), key = SHA256(key)[:16]
def mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r

S = [0x63] + [0] * 255
for x in range(1, 256):
    inv = next(y for y in range(1, 256) if mul(x, y) == 1)
    r = inv
    for k in (1, 2, 3, 4):
        r ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
    S[x] = r ^ 0x63

xt = lambda a: ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def expand(k):
    w, rc = [list(k[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = [S[b] for b in t[1:] + t[:1]]
            t[0] ^= rc
            rc = xt(rc)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]

def enc(rk, blk):
    s = [a ^ b for a, b in zip(blk, rk[0])]
    for r in range(1, 11):
        s = [S[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows
        if r < 10:                                           # MixColumns
            o = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                o += [xt(a[0]) ^ xt(a[1]) ^ a[1] ^ a[2] ^ a[3],
                      a[0] ^ xt(a[1]) ^ xt(a[2]) ^ a[2] ^ a[3],
                      a[0] ^ a[1] ^ xt(a[2]) ^ xt(a[3]) ^ a[3],
                      xt(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xt(a[3])]
            s = o
        s = [a ^ b for a, b in zip(s, rk[r])]
    return s

rk = expand(hashlib.sha256(key).digest()[:16])
ct = d[0x3220:0x3220 + 0x3E]
ctr, out = bytearray(b"SENTINEL_IV_2026"), b""
for i in range(0, len(ct), 16):
    ks = enc(rk, list(ctr))
    out += bytes(a ^ b for a, b in zip(ct[i:i + 16], ks))
    for j in range(15, -1, -1):
        ctr[j] = (ctr[j] + 1) & 0xFF
        if ctr[j]: break

print(out.decode())
```

## Activation Key

`AUTH-7731-9842-8819`

## Flag

`AJCCBC{b4st10n_st4t3_m4ch1n3-4d0fbd3cb08e31d445f5f3a8fa8ba8fb}`
