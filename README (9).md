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
