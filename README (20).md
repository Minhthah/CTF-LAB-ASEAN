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
