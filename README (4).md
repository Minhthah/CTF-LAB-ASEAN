# sticky-fingers

## Steps

1. Check `Windows\INF\setupapi.dev.log` and `Windows\System32\config\SYSTEM` (`MountedDevices`) -> SanDisk Ultra Fit USB (`4C530001280424103173&0`) mounted as `E:\`.
2. Inspect ShellBags (`Local Settings\Software\Microsoft\Windows\Shell\BagMRU`) in `Users\jdoe\AppData\Local\Microsoft\Windows\UsrClass.dat` -> `E:\` -> `Confidential_Payroll` -> `Executive_Comp` -> `TOKEN-<hex>`.
3. Hex-decode the `TOKEN-` suffix.

```python
import re

data = open("Users/jdoe/AppData/Local/Microsoft/Windows/UsrClass.dat", "rb").read()
m = re.search(rb"T\x00O\x00K\x00E\x00N\x00-\x00((?:[0-9a-f]\x00)+)", data)
token = bytes.fromhex(m.group(1).decode("utf-16le")).decode()
print(f"AJCCBC{{{token}}}")
```

## Flag

`AJCCBC{usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778}`
