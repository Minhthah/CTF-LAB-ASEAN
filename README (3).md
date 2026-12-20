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
