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
