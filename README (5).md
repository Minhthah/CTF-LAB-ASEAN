# rogue-mdm-core

## Steps

1. Unpack `RogueMDM.apk` (`unzip`) and parse the binary manifest: package `com.ajccbc.mdm`, a single exported launcher activity `.MainActivity`, labelled "Enterprise MDM Agent". The bundle contains only `classes.dex` plus `lib/{arm64-v8a,x86_64}/libmdmcore.so`, so the interesting logic must be native.
2. Dump `classes.dex` (androguard). `MainActivity` does `System.loadLibrary("mdmcore")`, and `handleEnrollment(String)` calls the **native** `verifyEnrollment(String)`. If it returns `null`, the app shows `Enrollment Rejected: Integrity violation or invalid credential.` So `verifyEnrollment` takes the passcode and returns the flag.
3. Reverse `libmdmcore.so` (x86_64 build, easiest to disassemble; the arm64 build has byte-identical tables). `JNI_OnLoad` (`0x14f0`) calls `RegisterNatives` with `verifyEnrollment` -> `0x1180`. That function does:
   - **Anti-debug:** reads `/proc/self/status`, parses `TracerPid:` with `strtol`, and returns `NULL` if it is `> 0`.
   - **Root detection:** `access()` on 8 `su` paths (`/system/bin/su`, `/sbin/su`, ...); returns `NULL` if any exists.
   - **Length check:** the passcode must be exactly 16 characters.
   - **Substitution:** `state[i] = SBOX[passcode[i]]` with the 256-byte permutation at `0x2100`.
   - **8 mixing rounds** (round key = 16 bytes at `0x2200 + 16*r`), all XOR:
     - `T[j] = S[j] ^ S[j+1] ^ K[j]` for `j = 0..14`
     - `T[15] = S[15] ^ T[0] ^ K[15]`
   - **Compare** the result with the 16 bytes at `0x2280` (`fb0083a003367295 d709eabe36da1dbb`).
   - **Flag decrypt** on success: for `i in 0..57`, `out[i] = CT[i] ^ r9 ^ SBOX[(esi + (int8)passcode[i & 15] + 0x37) & 0xff]`, with `r9` starting at `0x5a` (`+7` per byte) and `esi` starting at `0` (`+0xd` per byte). `CT` is the 58-byte blob at `0x2290`. The key stream uses the **original** passcode, so the right passcode is required to get the flag.
4. The anti-debug and root checks only gate runtime behaviour and don't touch the maths, so they can be ignored when solving statically.
5. Invert the check. Each round is affine over GF(2), so build the 16x16 linear map, invert it with Gauss-Jordan elimination, and undo the 8 rounds starting from the `0x2280` target. Then apply the inverse S-box. This recovers the passcode `MDM-ALPHA-SEC-26`.
6. Feed the passcode into the flag decryption routine. Verified by loading the real `libmdmcore.so` with a fake `JNIEnv` and calling `verifyEnrollment("MDM-ALPHA-SEC-26")`, which returns the flag (a wrong passcode or wrong length returns `NULL`).

```python
d = open("lib/x86_64/libmdmcore.so", "rb").read()
SBOX = list(d[0x2100:0x2200]); ISBOX = [0] * 256
for i, v in enumerate(SBOX): ISBOX[v] = i
RK = [list(d[0x2200 + 16*r : 0x2210 + 16*r]) for r in range(8)]
TARGET = list(d[0x2280:0x2290]); CT = list(d[0x2290 : 0x2290 + 0x3a])

def rnd(S, k):
    T = [S[j] ^ S[j+1] ^ k[j] for j in range(15)]
    T.append(S[15] ^ T[0] ^ k[15])
    return T

def xor_dot(row, v):
    a = 0
    for m, b in zip(row, v):
        if m: a ^= b
    return a

# the round is affine: T = M*S ^ c(k). Build M and invert it over GF(2).
Z = [0] * 16
M = [[rnd([int(i == j) for i in range(16)], Z)[r] for j in range(16)] for r in range(16)]
A = [M[i] + [int(i == j) for j in range(16)] for i in range(16)]
for c in range(16):
    p = next(r for r in range(c, 16) if A[r][c]); A[c], A[p] = A[p], A[c]
    for r in range(16):
        if r != c and A[r][c]: A[r] = [x ^ y for x, y in zip(A[r], A[c])]
Minv = [row[16:] for row in A]

def inv_round(T, k):
    kc = rnd(Z, k)
    v = [T[i] ^ kc[i] for i in range(16)]
    return [xor_dot(Minv[i], v) for i in range(16)]

S = TARGET
for k in reversed(RK): S = inv_round(S, k)
pw = bytes(ISBOX[b] for b in S)
print(pw)                                   # b'MDM-ALPHA-SEC-26'

out, r9, esi = bytearray(), 0x5A, 0
for i in range(0x3a):
    sb = pw[i & 15]
    sb -= 256 if sb > 127 else 0
    out.append(CT[i] ^ r9 ^ SBOX[(esi + sb + 0x37) & 0xff])
    r9 = (r9 + 7) & 0xff; esi += 0xd
print(out.decode())
```

Passcode: `MDM-ALPHA-SEC-26`

## Flag

`AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}`
