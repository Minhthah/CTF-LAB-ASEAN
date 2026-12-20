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
