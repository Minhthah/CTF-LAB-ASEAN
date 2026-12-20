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
