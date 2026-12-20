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
