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
