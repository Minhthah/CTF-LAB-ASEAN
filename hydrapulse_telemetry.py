"""
HydraPulse Industrial Telemetry Stream Cipher
Reverse-engineered from RTU-WATER-PUMP-07 firmware (Substation 4).

Malware Analysis Note:
HydraPulse uses a custom 64-bit Linear Congruential Generator (LCG)
to generate a continuous keystream for telemetry payload encryption:
    X_{n+1} = (a * X_n + c) mod 2^64

Modulus m is fixed at 2^64.
Parameters 'a' and 'c' were stored in burned-in hardware registers / eFUSE
and could not be retrieved directly from the static firmware dump.
"""


class HydraPulseCipher:
    MODULUS = 1 << 64

    def __init__(self, a: int, c: int, state: int):
        """
        Initialize the HydraPulse cipher state.
        
        :param a: 64-bit multiplier
        :param c: 64-bit increment
        :param state: Initial 64-bit state
        """
        self.a = a % self.MODULUS
        self.c = c % self.MODULUS
        self.state = state % self.MODULUS

    def step(self) -> int:
        """
        Advance LCG state: X_{n+1} = (a * X_n + c) mod 2^64
        Returns the new 64-bit state integer.
        """
        self.state = (self.a * self.state + self.c) % self.MODULUS
        return self.state

    def keystream(self, num_bytes: int) -> bytes:
        """
        Generate num_bytes of keystream by concatenating 64-bit state outputs (little-endian).
        """
        buf = bytearray()
        while len(buf) < num_bytes:
            next_val = self.step()
            buf.extend(next_val.to_bytes(8, byteorder="little"))
        return bytes(buf[:num_bytes])

    def encrypt(self, data: bytes) -> bytes:
        """
        Encrypt or decrypt data by XORing with keystream.
        """
        ks = self.keystream(len(data))
        return bytes(b ^ k for b, k in zip(data, ks))

    decrypt = encrypt
