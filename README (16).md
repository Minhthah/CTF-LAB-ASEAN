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
