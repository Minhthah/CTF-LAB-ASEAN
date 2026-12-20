# ajccbc-writeups
<img width="1000" height="838" alt="Screenshot 2026-12-19 125018" src="https://github.com/user-attachments/assets/4674de2c-3c6c-4c57-a2b4-c15994065def" />

## CRYPTOGRAPHY

<details>
<summary>echo-kem</summary>

![echo-kem](CRYPTOGRAPHY/echo-kem/Screenshot%202026-12-19%20121159.png)

# echo-kem

## Steps

1. Read `echo_kem.py` -> Echo-LWE KEM with `q=12289`, `n=32`, `m=40`. The secret is `s = t + BIAS` where `t` is in `{-1,0,1}^32` and `BIAS = 40` is public. The error `e` is in `[-2, 2]`. The flag is encrypted with AES-256-CTR, keyed by `SHA-256(shared_secret)`.
2. Remove the bias: `b' = b - 40 * rowsum(A) mod q = A*t + e`. This is plain LWE with a ternary secret and tiny noise, far smaller than `q`.
3. Build a Kannan embedding lattice (dim `n+m+1 = 73`) and run LLL. The short vector `(t, -e, 1)` shows up in the reduced basis. Recover `s = t + 40` and check that every `b - A*s` entry is within `±2`.
4. Run `decaps(s, C1, c2)` -> shared secret `3797dca4e6be106770f936dbe01a6594`. Derive the AES key with `SHA-256` and decrypt `encrypted_flag`.
5. Use the challenge's own `aes_ctr_crypt` for decryption. Its S-box has one byte changed from standard AES (`0x5e` instead of `0x5c`), so a normal AES library gives garbage.

```python
import json, numpy as np
from fpylll import IntegerMatrix, LLL
import echo_kem as ek

pub = json.load(open("public_data.json"))
Q, N, M, BIAS = ek.Q, ek.N, ek.M, ek.BIAS
A = np.array(pub["public_key"]["A"], dtype=np.int64)
b = np.array(pub["public_key"]["b"], dtype=np.int64)
C1 = np.array(pub["ciphertext"]["C1"], dtype=np.int64)
c2 = np.array(pub["ciphertext"]["c2"], dtype=np.int64)

bp = (b - BIAS * A.sum(axis=1)) % Q          # b' = A*t + e

dim = N + M + 1
B = IntegerMatrix(dim, dim)
for i in range(N):
    B[i, i] = 1
    for j in range(M):
        B[i, N + j] = int(A[j, i])
for j in range(M):
    B[N + j, N + j] = Q
    B[N + M, N + j] = int((-bp[j]) % Q)
B[N + M, N + M] = 1

LLL.reduction(B)

for r in range(dim):
    row = list(B[r])
    if abs(row[-1]) != 1:
        continue
    t = np.array([row[-1] * x for x in row[:N]])
    if np.all(np.abs(t) <= 1):
        s = t + BIAS
        e = (b - A.dot(s)) % Q
        e = np.where(e > Q // 2, e - Q, e)
        if np.all(np.abs(e) <= 2):
            break

ss = ek.decaps(s, C1, c2)
print(ek.decrypt_flag(ek.derive_aes_key(ss), pub["encrypted_flag"]))
```

Needs `pip install fpylll cysignals numpy`.

## Flag

`AJCCBC{lll_sh0rt_v3ct0r_lwe_brk-5a5c640312c6ee24db460c9dab89f99a}`

</details>

<details>
<summary>scada-pulse</summary>

![scada-pulse](CRYPTOGRAPHY/scada-pulse/Screenshot%202026-12-19%20121736.png)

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

</details>

<details>
<summary>ticket-sentinel</summary>

![ticket-sentinel](CRYPTOGRAPHY/ticket-sentinel/Screenshot%202026-12-19%20115933.png)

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

</details>

## FORENSICS

<details>
<summary>chronos_anomaly</summary>

![chronos_anomaly](FORENSICS/chronos_anomaly/Screenshot%202026-12-19%20122332.png)

due to file size i decided to delete `$MFT` file

# chronos-anomaly

## Steps

1. `Security.evtx` (4688) -> logs wiped with `wevtutil cl`, then recon. At 23:33:12 an `-EncodedCommand` PowerShell runs. Base64-decoded (UTF-16LE), it reads the ADS `syspulse.dat` of `C:\ProgramData\Diagnostics\diagtrack_cache.dat`, base64-decodes it, and XORs it with `LastWriteTimeUtc.ToFileTimeUtc()` (8 bytes, LE).
2. Search `$MFT` for `syspulse` / `diagtrack_cache` -> record 153662 (in use). It has a resident named `$DATA` stream `syspulse.dat` (base64).
3. Timestomped: `$SI` times are `2021-03-24 06:15:00`, `$FN` times are the real `2026-11-17 23:32:36`. The `$SI` key gives garbage, the `$FN` key (`0x01dd76ebedbe2305`) gives printable JSON.

```python
import base64, struct

blob = base64.b64decode(open("syspulse.b64", "rb").read().lstrip(b"\xef\xbb\xbf").strip())
key = struct.pack("<Q", 0x01DD76EBEDBE2305)   # $FN modified FILETIME
print(bytes(b ^ key[i % 8] for i, b in enumerate(blob)).decode())
```

Output: `{"status":"active","channel":"c2.chronos-telemetry.internal","sync_interval":60,"payload":"AJCCBC{...}"}`

## Flag

`AJCCBC{mft_t1m3st0mp_4ds_hunt-faed7d39aa0e6c7222ce39fa48ef7f2f}`

</details>

<details>
<summary>sticky-fingers</summary>

![sticky-fingers](FORENSICS/sticky-fingers/Screenshot%202026-12-19%20113213.png)

# sticky-fingers

## Steps

1. Check `Windows\INF\setupapi.dev.log` and `Windows\System32\config\SYSTEM` (`MountedDevices`) -> SanDisk Ultra Fit USB (`4C530001280424103173&0`) mounted as `E:\`.
2. Inspect ShellBags (`Local Settings\Software\Microsoft\Windows\Shell\BagMRU`) in `Users\jdoe\AppData\Local\Microsoft\Windows\UsrClass.dat` -> `E:\` -> `Confidential_Payroll` -> `Executive_Comp` -> `TOKEN-<hex>`.
3. Hex-decode the `TOKEN-` suffix.

```python
import re

data = open("Users/jdoe/AppData/Local/Microsoft/Windows/UsrClass.dat", "rb").read()
m = re.search(rb"T\x00O\x00K\x00E\x00N\x00-\x00((?:[0-9a-f]\x00)+)", data)
token = bytes.fromhex(m.group(1).decode("utf-16le")).decode()
print(f"AJCCBC{{{token}}}")
```

## Flag

`AJCCBC{usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778}`

</details>

## MOBILESEC

<details>
<summary>rogue_mdm_core</summary>

![rogue_mdm_core](MOBILESEC/rogue_mdm_core/Screenshot%202026-12-19%20124836.png)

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

</details>

<details>
<summary>shadow_courier</summary>

![shadow_courier](MOBILESEC/shadow_courier/Screenshot%202026-12-19%20105422.png)

# deep-link-dropper

## Steps

1. Decompile the APK in Ghidra -> `Stage2Activity.handleDeepLink()` only calls `unlockVault()` when the intent URI is `cyberauth://stage2/unlock?auth_token=CYBER-MASTER-2026&action=decrypt`.
2. Read `Stage2Activity.unlockVault()` -> key = first 16 bytes of `SHA-256("<auth_token>:AJCCBC_SEC_VAULT_2026")`, so `SHA-256("CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026")[:16]`.
3. Extract `assets/vault.enc` from the APK (`unzip app.apk assets/vault.enc`) -> first 16 bytes are the IV, the rest is `AES/CBC/PKCS5Padding` ciphertext.
4. Decrypt offline (no need to run the app) -> JSON whose `telemetry.access_token` is the flag.

```python
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

key = hashlib.sha256(b"CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026").digest()[:16]
data = open("vault.enc", "rb").read()
iv, ct = data[:16], data[16:]

pt = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
pt = pt.update(ct) + pt.finalize()

u = padding.PKCS7(128).unpadder()
print((u.update(pt) + u.finalize()).decode())
```

## Ghidra code

`Stage2Activity.handleDeepLink`

```c
void handleDeepLink(Stage2Activity this)

{
  boolean bVar1;
  Intent ref;
  Uri pUVar2;
  String pSVar3;
  String pSVar4;
  String pSVar5;
  undefined puVar6;
  
  ref = this.getIntent();
  pSVar5 = "Stage2Activity";
  if ((ref != null) && (pUVar2 = ref.getData(), pUVar2 != null)) {
    pUVar2 = ref.getData();
    pSVar3 = pUVar2.getScheme();
    puVar6 = "cyberauth";
    bVar1 = puVar6.equals(pSVar3);
    if (bVar1) {
      pSVar3 = pUVar2.getHost();
      puVar6 = "stage2";
      bVar1 = puVar6.equals(pSVar3);
      if (bVar1) {
        pSVar3 = pUVar2.getPath();
        puVar6 = "/unlock";
        bVar1 = puVar6.equals(pSVar3);
        if (bVar1) {
          pSVar3 = pUVar2.getQueryParameter("auth_token");
          pSVar4 = pUVar2.getQueryParameter("action");
          puVar6 = "CYBER-MASTER-2026";
          bVar1 = puVar6.equals(pSVar3);
          if ((bVar1) && (puVar6 = "decrypt", bVar1 = puVar6.equals(pSVar4), bVar1)) {
            Log_i(pSVar5,"Authentication token valid. Unlocking telemetry vault...");
            this.unlockVault(pSVar3);
          }
          else {
            Log_e(pSVar5,"Authentication rejected. Invalid credentials or action.");
          }
          return;
        }
      }
    }
    Log_w(pSVar5,"Invalid deep link path or scheme");
    return;
  }
  Log_w(pSVar5,"No deep link data provided");
  return;
}
```

`Stage2Activity.unlockVault`

```c
void unlockVault(Stage2Activity this,String p1)

{
  String pSVar1;
  MessageDigest ref;
  byte[] pbVar2;
  AssetManager ref_00;
  InputStream ref_01;
  int iVar3;
  byte[] pbVar4;
  Cipher ref_02;
  StringBuilder pSVar5;
  AlgorithmParameterSpec ref_03;
  byte[] pbVar6;
  Key ref_04;
  
  pSVar5 = new StringBuilder();
  pSVar5.append(p1);
  pSVar5.append(":");
  pSVar5.append("AJCCBC_SEC_VAULT_2026");
  pSVar1 = pSVar5.toString();
  ref = MessageDigest_getInstance("SHA-256");
  pbVar2 = pSVar1.getBytes(StandardCharsets_UTF_8);
  pbVar2 = ref.digest(pbVar2);
  pbVar2 = Arrays_copyOfRange(pbVar2,0,0x10);
  ref_00 = this.getAssets();
  ref_01 = ref_00.open("vault.enc");
  iVar3 = ref_01.available();
  pbVar6 = new byte[iVar3];
  ref_01.read(pbVar6);
  ref_01.close();
  pbVar4 = Arrays_copyOfRange(pbVar6,0,0x10);
  pbVar6 = Arrays_copyOfRange(pbVar6,0x10,pbVar6.length);
  ref_02 = Cipher_getInstance("AES/CBC/PKCS5Padding");
  ref_04 = new Key(pbVar2,"AES");
  ref_03 = new AlgorithmParameterSpec(pbVar4);
  ref_02.init(2,ref_04,ref_03);
  pbVar2 = ref_02.doFinal(pbVar6);
  pSVar1 = new String(pbVar2,StandardCharsets_UTF_8);
  pSVar5 = new StringBuilder();
  pSVar5.append("Stage-2 telemetry payload decrypted: ");
  pSVar5.append(pSVar1);
  pSVar1 = pSVar5.toString();
  Log_i("Stage2Activity",pSVar1);
  return;
}
```

`Stage2Activity.onCreate`

```c
void onCreate(Stage2Activity this,Bundle p1)

{
  super.onCreate(p1);
  this.handleDeepLink();
  return;
}
```

## Flag

`AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}`

</details>

<details>
<summary>stealth_drm_guard</summary>

![stealth_drm_guard](MOBILESEC/stealth_drm_guard/Screenshot%202026-12-19%20115353.png)

# stealth_drm_guard

## Steps

1. Inspect `GuardActivity` (`classes.dex`) -> loads native library `libdrmguard.so` and calls `loadSecureCore()`.
2. Reverse `lib/x86_64/libdrmguard.so`: `derive_drm_key` derives a 32-byte ChaCha20 key from two `.rodata` buffers (`0x32e0` and `0x3300`), and `loadSecureCore` decrypts `assets/stage2.bin` with nonce `AJCCBC_DRM26` (counter `0`) into a DEX (`dex\n035\x00`) containing `com.ajccbc.drm.core.LicenseManager`.
3. Parse `LicenseManager` in the decrypted DEX:
   - `checkToken(token)` splits on `-` into 5 parts (`SEC`, `p1`, `p2`, `p3`, `p4` as hex ints) and checks:
     - `p1 ^ 0xcafe == 0x9350` (`59AE`)
     - `p2 + 0x1337 == 0x864c` (`7315`)
     - `p3 ^ p1 == 0xdf81` (`862F`)
     - `(p4 + p2) ^ 0x55aa == 0x902d` (`5272`)
   - `activate(token)` derives `SHA-256(token)[:16]` and decrypts the 64-byte `CIPHERTEXT` field using `AES/ECB/PKCS5Padding`.

```python
import hashlib
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from elftools.elf.elffile import ELFFile

with open("lib/x86_64/libdrmguard.so", "rb") as f:
    ro = ELFFile(f).get_section_by_name(".rodata")
    r_addr, r_data = ro["sh_addr"], ro.data()

nonce = r_data[0x32C0 - r_addr : 0x32C0 - r_addr + 12]
s1 = r_data[0x32E0 - r_addr : 0x32E0 - r_addr + 32]
s2 = r_data[0x3300 - r_addr : 0x3300 - r_addr + 32]

key, eax = bytearray(32), 0x6A09E667
for i in range(32):
    eax = (eax * 0x19660D) & 0xFFFFFFFF
    ecx = (eax + 0x3C6EF35F) & 0xFFFFFFFF
    eax = s2[i] ^ (ecx & 0xFF)
    cl = s1[i] ^ ((i * 0x1F) & 0xFF)
    key[i] = ((cl ^ (eax & 0xFF)) + 0x3B) & 0xFF

dex = (
    Cipher(algorithms.ChaCha20(bytes(key), b"\x00" * 4 + nonce), mode=None)
    .decryptor()
    .update(open("assets/stage2.bin", "rb").read())
)

# CIPHERTEXT payload in LicenseManager.<clinit> (64 bytes at 0x514)
ct = dex[0x514:0x554]

p1 = 0xCAFE ^ 0x9350
p2 = 0x864C - 0x1337
p3 = 0xDF81 ^ p1
p4 = (0x902D ^ 0x55AA) - p2
token = f"SEC-{p1:X}-{p2:X}-{p3:X}-{p4:X}"

aes_key = hashlib.sha256(token.encode()).digest()[:16]
pt = Cipher(algorithms.AES(aes_key), modes.ECB()).decryptor().update(ct)
unpadder = padding.PKCS7(128).unpadder()
print((unpadder.update(pt) + unpadder.finalize()).decode())
```

## Flag

`AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}`

</details>

## NETWORKING

<details>
<summary>beacon-in-the-dark</summary>

![beacon-in-the-dark](NETWORKING/beacon-in-the-dark/Screenshot%202026-12-19%20101516.png)

# beacon-in-the-dark

## Steps

1. Search printable strings in `sensor_stream.pcapng` (`AJC` / `TOKEN`) -> found `BMSP` UDP/9200 packets containing `OVERRIDE TOKEN:\nAJC` chunks.
2. Parse `sensor_stream.pcapng` (libpcap `0xd4c3b2a1` format) and filter `BMSP` payloads (`10.42.1.88:9200 -> 10.42.1.15:9200`).
3. Decode `BMSP` header (`>4sHHBB`: magic `BMSP`, `0x1337`, `seq`, `type`, `len`), filter `type == 3`, sort by `seq` (100–152), and join chunks.

```python
import struct

data = open("sensor_stream.pcapng", "rb").read()
pos, chunks = 24, {}
while pos + 16 <= len(data):
    _, _, caplen, _ = struct.unpack_from("<IIII", data, pos)
    pkt = data[pos + 16 : pos + 16 + caplen]
    pos += 16 + caplen
    if len(pkt) > 52 and pkt[42:46] == b"BMSP":
        _, _, seq, mtype, mlen = struct.unpack_from(">4sHHBB", pkt, 42)
        if mtype == 3:
            chunks[seq] = pkt[52 : 52 + mlen]

print(b"".join(chunks[s] for s in sorted(chunks)).decode())
```

## Flag

`AJCCBC{un3ncrypt3d_s3ns0r_chunk_str34m-69513bd5ab12f45abee69696c162b6e9}`

</details>

<details>
<summary>silent-wire</summary>

![silent-wire](NETWORKING/silent-wire/Screenshot%202026-12-19%20103148.png)

# silent-wire

## Steps

1. Decrypt `traffic.pcapng` in `tshark` using `sslkeys.log` (`-o tls.keylog_file:sslkeys.log`) -> found gRPC/HTTP2 traffic on TCP stream `5` (`10.100.4.152:54322 -> 198.51.100.45:443`, `telemetry.crowdsentinel-cloud.com`).
2. Inspect HTTP/2 stream `7` (`/CrowdSentinel.TelemetryService/SyncTelemetryStream`): server sends `cat /var/lib/secret/flag.txt`, client replies in 4 gRPC protobuf frames (`08 68` task ID, `10 <idx>`, `18 04`, `22 <len> <zlib_chunk>`, `2d <fixed32>`).
3. Extract `http2.data.data` for those 4 client frames, strip the 5-byte gRPC prefix and trailing field 5 (`2d <4 bytes>`), join field 4 chunks, and `zlib.decompress`.

```python
import subprocess, zlib

out = subprocess.check_output([
    "tshark", "-r", "traffic.pcapng", "-o", "tls.keylog_file:sslkeys.log",
    "-Y", "tcp.stream == 5 && http2.streamid == 7 && ip.src == 10.100.4.152 && http2.data.data",
    "-T", "fields", "-e", "http2.data.data",
], text=True)

chunks = []
for line in out.strip().splitlines()[1:]:
    pb = bytes.fromhex(line.strip())[5:]
    chunks.append(pb[8 : 8 + pb[7]])

print(zlib.decompress(b"".join(chunks)).decode())
```

## Flag

`AJCCBC{grpc_pr0t0buf_http2_d1ss3ct-6d88331d45745e55d439f183cf09bcf7}`

</details>

## REVERSE-ENGINEERING

<details>
<summary>bastion_sentinel</summary>

![bastion_sentinel](REVERSE-ENGINEERING/bastion_sentinel/Screenshot%202026-12-19%20124055.png)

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

</details>

<details>
<summary>hyperion_aegis</summary>

![hyperion_aegis](REVERSE-ENGINEERING/hyperion_aegis/Screenshot%202026-12-19%20124618.png)

# hyperion_aegis

## Steps

1. Inspect `hyperion_sentinel` (`main` at `0x11a0`): after checking `strlen(argv[1]) == 32` and anti-debug (`/proc/self/status` `TracerPid` + `ptrace`), it decrypts a `0x690`-byte JIT buffer from `.rodata` (`0x34a0`) with an LCG-like byte XOR (`state = state * 37 + 0xd + i`, starting at `0x5a`), verifies its FNV-1a hash (`0xd57ff0d0`), and executes it.
2. Disassemble the decrypted JIT code: it evaluates 8 Mixed Boolean-Arithmetic (MBA) equations over the 8 little-endian `uint32` words of the 32-byte key (`(a | b) + (a & b) == a + b` and `(a ^ b) + ((a & b) << 1) == a + b`), forming an invertible 8x8 linear system mod `2^32`. Solving it yields `HYP3R10N_AEGIS_J1T_MBA_SOLVER_99`.
3. `main` hashes the 32-byte key with SHA-256 and uses it with nonce `HYP3R10N_AEG` and counter `1` in ChaCha20 to decrypt the 65-byte payload at `.rodata` (`0x3440`).

```python
import hashlib, struct
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_R10

with open("hyperion_sentinel", "rb") as f:
    ro = ELFFile(f).get_section_by_name(".rodata")
    ro_addr, ro_data = ro["sh_addr"], ro.data()

enc = ro_data[0x34A0 - ro_addr : 0x34A0 - ro_addr + 0x690]
jit, eax = bytearray(0x690), 0x5A
for i in range(0x690):
    jit[i] = enc[i] ^ (eax & 0xFF)
    eax = (eax * 37 + 0xD + i) & 0xFFFFFFFF

md = Cs(CS_ARCH_X86, CS_MODE_64)
blocks, start = [], 0x000D
for insn in md.disasm(bytes(jit), 0x0):
    if insn.mnemonic == "cmp" and insn.op_str.startswith("r10d, "):
        blocks.append((start, insn.address, int(insn.op_str.split(", ")[1], 16)))
        start = insn.address + insn.size + 6

def eval_block(bs, be, words):
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(0x100000, 0x1000)
    mu.mem_map(0x200000, 0x1000)
    mu.mem_write(0x100000, bytes(jit))
    mu.mem_write(0x200000, struct.pack("<8I", *words))
    mu.reg_write(UC_X86_REG_RDI, 0x200000)
    mu.reg_write(UC_X86_REG_R10, 0)
    mu.emu_start(0x100000 + bs, 0x100000 + be)
    return mu.reg_read(UC_X86_REG_R10) & 0xFFFFFFFF

MOD = 1 << 32
aug = [[eval_block(bs, be, [int(i == j) for j in range(8)]) for i in range(8)] + [t] for bs, be, t in blocks]
for col in range(8):
    piv = next(r for r in range(col, 8) if aug[r][col] % 2 == 1)
    aug[col], aug[piv] = aug[piv], aug[col]
    inv = pow(aug[col][col], -1, MOD)
    aug[col] = [(x * inv) % MOD for x in aug[col]]
    for r in range(8):
        if r != col and aug[r][col]:
            f = aug[r][col]
            aug[r] = [(aug[r][c] - f * aug[col][c]) % MOD for c in range(9)]

key = struct.pack("<8I", *(aug[i][8] for i in range(8)))
print("Key:", key.decode())

def rotl32(v, c): return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))
def qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl32(x[b] ^ x[c], 7)

def chacha20_block(k, ctr, nonce):
    st = list(struct.unpack("<4I8I1I3I", b"expand 32-byte k" + k + struct.pack("<I", ctr) + nonce))
    w = st[:]
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & 0xFFFFFFFF for i in range(16)])

ct = ro_data[0x3440 - ro_addr : 0x34A0 - ro_addr].rstrip(b"\x00")
dk = hashlib.sha256(key).digest()
ks = chacha20_block(dk, 1, b"HYP3R10N_AEG") + chacha20_block(dk, 2, b"HYP3R10N_AEG")
print(bytes(c ^ k for c, k in zip(ct, ks)).decode())
```

## Flag

`AJCCBC{hyp3r10n_j1t_c0nstr41nts-cb7ea159e72dfa9a535bd140f02bffe6}`

</details>

<details>
<summary>spectre_core</summary>

![spectre_core](REVERSE-ENGINEERING/spectre_core/Screenshot%202026-12-19%20123833.png)

# spectre-core

## Steps

1. Identify the artifacts: `spectre_runner` is a stripped x86-64 PIE ELF (strings: `SpectreVM Execution Engine v2.4`, `Unknown opcode 0x%02X at IP=%u`) and `firmware.spc` is its bytecode image. Running it prompts for an `activation token` and answers `Access Denied`.
2. Parse the `.spc` container from the loader in `spectre_runner` (`main` @ `0x1160`): 16-byte header `<IHHII` (magic `SPC\x01`, version, instruction count `0x234` = 564, entry IP, reserved), followed by `count * 8` bytes of instructions. The loader checks `0x10 + count*8 == file size`.
3. Recover the ISA from the interpreter loop (`0x1500`). Each instruction is `<BBBBI` (`op`, `dst`, `src`, `flag`, `imm32`), with 8 x 32-bit registers `r0-r7`, one equality flag, and `src > 7` meaning "use `imm32`":

   | op | mnemonic | op | mnemonic |
   |----|----------|----|----------|
   | `0x07` | HALT | `0x81` | ROR |
   | `0x13` | NOP | `0x92` | SUB |
   | `0x2e` | MUL | `0xa4` | JMP |
   | `0x37` | MOV imm | `0xb9` | JE (jump if flag set) |
   | `0x4b` | XOR | `0xcc` | JNE (jump if flag clear) |
   | `0x5a` | MOV reg | `0xd8` | CMP (sets flag on equal) |
   | `0x6d` | ROL | `0xe5` | GETC |
   | `0x7e` | ADD | `0xf2` | PUTC |

4. Disassemble `firmware.spc`:
   - `0-27` print the prompt, `28-47` read 8 bytes as two little-endian dwords into `r0`/`r1` (`GETC` + `ROL 8/16/24` + `ADD`), and `48-49` save a copy in `r6`/`r7`.
   - `50-169` run **8 Feistel rounds** with round keys `1337c0de, 5f3759df, deadbeef, cafebabe, 8badf00d, feedface, 0d15ea5e, baadf00d`. Each round is `(L, R) -> (R, L ^ F(R, K))` where `F(R, K) = ((R ^ K) * 0x9e3779b9) ^ rol(R, 13)`.
   - `170-173` require the final `r0 == 0xbd387d27` and `r1 == 0xd6b6d3c9`, otherwise jump to the "Access Denied" branch.
   - `240-514` decrypt the flag: seed `s = 0x5a5a5a5a ^ r6 ^ r7`, then for each of 16 dwords `s = F(s, K[i % 8])` and print `CT[i] ^ s` as 4 little-endian bytes. The seed depends on the original input, so the right token is required to decrypt correctly.
5. Invert the Feistel network from the compared constants. Each round is trivially reversible: `R = L'` and `L = R' ^ F(L', K)`, applied with the keys in reverse order. This gives `r0 = 0x43335053`, `r1 = 0x21335254`, i.e. the token `SP3CTR3!`.
6. Use the token to derive the seed and decrypt the 16 ciphertext dwords (or just feed it to the runner: `printf 'SP3CTR3!' | ./spectre_runner firmware.spc`).

```python
import struct
M = 0xFFFFFFFF
rol = lambda x, n: ((x << n) | (x >> (32 - n))) & M
G = 0x9E3779B9
KEYS = [0x1337C0DE, 0x5F3759DF, 0xDEADBEEF, 0xCAFEBABE,
        0x8BADF00D, 0xFEEDFACE, 0x0D15EA5E, 0xBAADF00D]
F = lambda r, k: ((((r ^ k) * G) & M) ^ rol(r, 13)) & M

# invert the 8-round Feistel network to recover the token
L, R = 0xBD387D27, 0xD6B6D3C9
for k in reversed(KEYS):
    L, R = R ^ F(L, k), L
print(struct.pack("<II", L, R))          # b'SP3CTR3!'

# decrypt the flag blob (instrs 240-514)
CT = [0xc526cce1,0x5d60da49,0x513bc177,0xfd572968,0x525b0793,0x8c431ca4,0x46d3c4d4,0x4f53037f,
      0x30c1e21e,0xc82d944f,0x5da74716,0x12435f72,0xaec49f46,0x4491b30b,0x9e71298c,0xf97bcb14]
s, out = 0x5A5A5A5A ^ L ^ R, b""
for i, c in enumerate(CT):
    s = F(s, KEYS[i % 8])
    out += struct.pack("<I", c ^ s)
print(out.decode())
```

## Flag

`AJCCBC{sp3ctr3_vm_d1s4ss3mbl3r-239e49647dcbff55196a86bd59272d1b}`

</details>

## STEGANOGRAPHY

<details>
<summary>chimera-gate</summary>

badge_verification.png is a zip 
```
unzip badge_verification.png -d out
```
after that i read exfil_report.txt
```
================================================================================
AETHEL COGNITIVE SYSTEMS // PROJECT CHIMERA
INCIDENT TRIAGE & EXFILTRATION ARTIFACT REPORT
CLASSIFICATION: TOP SECRET // NOFORN // STRICT ORCON
OPERATOR TAG: INTERNAL-ANOMALY-NODE-09
RECORDED TIMESTAMP: 2026-10-18T23:14:09.124Z
GATEWAY PROXY TARGET: documentation-partner-portal.aws-ext-sync.net
================================================================================

[1. INCIDENT BRIEF]
During an off-boarding access audit for engineer Dr. Elena Rostova (EMP-94021-ALPHA),
perimeter Data Loss Prevention (DLP) alerts triggered on an outbound HTTP POST request.
The enterprise proxy gateway policy strictly inspects and drops compressed archives
(.zip, .7z, .tar.gz, .rar) and compiled binaries (.exe, .elf, .so).

However, benign image formats (.png, .jpg) destined for designated documentation CDN endpoints
are whitelisted after verifying image magic bytes and basic dimensions.

[2. EVASION TECHNIQUE: TRAILER POLYGLOT]
The subject concatenated a full PKWARE ZIP container directly onto the trailing boundary
of an authentic employee security badge graphic (badge_verification.png).
Conforming PNG decoders terminate chunk parsing immediately upon encountering the
IEND chunk (00 00 00 00 49 45 4E 44 AE 42 60 82), silently ignoring any trailing payload.
Conversely, ZIP archive processors parse backwards starting from the End of Central Directory
(EOCD) record (50 4B 05 06), resolving internal file offsets seamlessly despite prepended image bytes.

[3. CARVED SECRET / RECOVERED FLAG]
Critical Incident Token / Capture Flag:
AJCCBC{p0lygl0t_tr41l3r-331c8cea864a8b3fd46202c4b4137a15}

[4. INVENTORY OF SMUGGLED DATA RECORDS]
- File: weights_head_layer_manifest.json (Integrity: VERIFIED)
- Checksum: 8a73b4d189f30e9d40b4a4cb5c61314ef68e82fbebe9c3d4a25e17f225ad76f9
- Exfiltrated Records: 2,400 privileged neural embedding tokens
- Source Workstation IP: 10.240.14.88
- Gateway Egress Tap: PROXY-CLUSTER-WEST-02 [INGRESS PORT 8080]

[5. REMEDIATION RECOMMENDATION]
Implement deep container size-to-dimension ratio checks and enforce strict IEND EOF truncation
on all egress image gateways to neutralize appended polyglot vectors.
================================================================================

```

</details>

<details>
<summary>covert-pixel-dispatcher</summary>

![covert-pixel-dispatcher](STEGANOGRAPHY/covert-pixel-dispatcher/Screenshot%202026-12-19%20112151.png)

# covert-pixel-dispatcher

## Steps

1. Read `incident_intel.txt` -> stager seeds Python `random.Random` with the CRC32 of the 13-byte `IHDR` chunk data from `profile_avatar.png`.
2. Shuffle row-major `(x, y)` pixel coordinates with the seeded PRNG, then extract the LSB from channel `(x + y) % 3`.
3. Read the 4-byte big-endian length prefix `L` and `zlib`-decompress the next `L` bytes to get the C2 JSON containing `operator_flag`.

```python
import json, random, struct, zlib
from PIL import Image

data = open("profile_avatar.png", "rb").read()
idx = data.index(b"IHDR")
seed = zlib.crc32(data[idx + 4 : idx + 17])

img = Image.open("profile_avatar.png").convert("RGB")
w, h = img.size
px = img.load()

coords = [(x, y) for y in range(h) for x in range(w)]
random.Random(seed).shuffle(coords)

bits = [px[x, y][(x + y) % 3] & 1 for x, y in coords]
to_bytes = lambda b: bytes(int("".join(map(str, b[i : i + 8])), 2) for i in range(0, len(b), 8))

(length,) = struct.unpack(">I", to_bytes(bits[:32]))
payload = zlib.decompress(to_bytes(bits[32 : 32 + length * 8]))
print(json.loads(payload)["operator_flag"])
```

## Flag

`AJCCBC{prng_p1x3l_m4tr1x-aa502a8afd103b526bf8d3f8a8a8f663}`

</details>

<details>
<summary>silent-resonance</summary>

![silent-resonance](STEGANOGRAPHY/silent-resonance/Screenshot%202026-12-19%20111238.png)

# silent-resonance

## Steps

1. Read `sensor_telemetry.log` -> ultrasonic 2-FSK signal from `+2.000s` to `+24.080s` (`48 kHz` mono PCM) in `18.5–20.5 kHz`.
2. FFT on `auditorium_ambient.wav` (`2.00s`–`24.08s`) -> carriers at `19,000 Hz` (`0`) and `20,000 Hz` (`1`), `20 ms` symbol period (`960` samples, `50 baud`).
3. Demodulate `1,104` bits MSB-first -> `0xAA 0x55` preamble + `0x0086` (134-byte) payload containing the flag.

```python
import wave, numpy as np

with wave.open("auditorium_ambient.wav", "rb") as w:
    x = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(np.float64)

fs, N = 48000, 960
sig = x[2 * fs : int(24.08 * fs)]
t = np.arange(N) / fs
c19, c20 = np.exp(-2j * np.pi * 19000 * t), np.exp(-2j * np.pi * 20000 * t)

bits = [1 if abs(np.dot(sig[i:i+N], c20)) > abs(np.dot(sig[i:i+N], c19)) else 0 for i in range(0, len(sig), N)]
data = bytes(sum(bits[j+k] << (7 - k) for k in range(8)) for j in range(0, len(bits), 8))
print(data[4:].decode())
```

## Flag

`AJCCBC{ultr4s0n1c_c0v3rt_str34m-7b946b9a3e02bc26d15e3d8e51b28257}`

</details>

## WEB

<details>
<summary>find-me-more</summary>

# find-me-more

## Steps

1. Curl `http://3.1.224.56:10050/backup/credentials.txt` -> got `wp_admin` password `Spr1ng2019!Austin`.
2. Extract `site-backup.zip` with `Spr1ng2019!Austin` -> yields `README-restore.txt` and `wp-config.php.bak` (both decoy/rotated, no flag).


## `backup.sql`

```sql
-- Systems Chronicle portal dump (SANITIZED SAMPLE - not production data)
CREATE TABLE users (id INT, username VARCHAR(64), role VARCHAR(32), pw_hash VARCHAR(128));
INSERT INTO users VALUES (1,'rbraden','admin','$2y$10$Qx9dEXAMPLEonlyNOThashREAL00000000000000000000000');
INSERT INTO users VALUES (2,'svcbackup','service','$2y$10$Zz0fEXAMPLEonlyNOThashREAL11111111111111111111111');
-- dump truncated for size; full archive in site-backup.zip
```

</details>
