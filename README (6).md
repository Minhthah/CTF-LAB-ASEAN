# deep-link-dropper

## Steps

1. Decompile the APK in Ghidra -> `Stage2Activity.handleDeepLink()` only calls `unlockVault()` when the intent URI is `cyberauth://stage2/unlock?auth_token=CYBER-MASTER-2026&action=decrypt`.
2. Read `Stage2Activity.unlockVault()` -> key = first 16 bytes of `SHA-256("<auth_token>:AJCCBC_SEC_VAULT_2026")`, so `SHA-256("CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026")[:16]`.
3. Extract `assets/vault.enc` from the APK (`unzip app.apk assets/vault.enc`) -> first 16 bytes are the IV, the rest is `AES/CBC/PKCS5Padding` ciphertext.
4. Decrypt offline (no need to run the app) -> JSON whose `telemetry.access_token` is the flag.

```python
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

key = hashlib.sha256(b"CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026").digest()[:16]
data = open("vault.enc", "rb").read()
iv, ct = data[:16], data[16:]

pt = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
pt = pt.update(ct) + pt.finalize()

u = padding.PKCS7(128).unpadder()
print((u.update(pt) + u.finalize()).decode())
```

## Ghidra code

`Stage2Activity.handleDeepLink`

```c
void handleDeepLink(Stage2Activity this)

{
  boolean bVar1;
  Intent ref;
  Uri pUVar2;
  String pSVar3;
  String pSVar4;
  String pSVar5;
  undefined puVar6;
  
  ref = this.getIntent();
  pSVar5 = "Stage2Activity";
  if ((ref != null) && (pUVar2 = ref.getData(), pUVar2 != null)) {
    pUVar2 = ref.getData();
    pSVar3 = pUVar2.getScheme();
    puVar6 = "cyberauth";
    bVar1 = puVar6.equals(pSVar3);
    if (bVar1) {
      pSVar3 = pUVar2.getHost();
      puVar6 = "stage2";
      bVar1 = puVar6.equals(pSVar3);
      if (bVar1) {
        pSVar3 = pUVar2.getPath();
        puVar6 = "/unlock";
        bVar1 = puVar6.equals(pSVar3);
        if (bVar1) {
          pSVar3 = pUVar2.getQueryParameter("auth_token");
          pSVar4 = pUVar2.getQueryParameter("action");
          puVar6 = "CYBER-MASTER-2026";
          bVar1 = puVar6.equals(pSVar3);
          if ((bVar1) && (puVar6 = "decrypt", bVar1 = puVar6.equals(pSVar4), bVar1)) {
            Log_i(pSVar5,"Authentication token valid. Unlocking telemetry vault...");
            this.unlockVault(pSVar3);
          }
          else {
            Log_e(pSVar5,"Authentication rejected. Invalid credentials or action.");
          }
          return;
        }
      }
    }
    Log_w(pSVar5,"Invalid deep link path or scheme");
    return;
  }
  Log_w(pSVar5,"No deep link data provided");
  return;
}
```

`Stage2Activity.unlockVault`

```c
void unlockVault(Stage2Activity this,String p1)

{
  String pSVar1;
  MessageDigest ref;
  byte[] pbVar2;
  AssetManager ref_00;
  InputStream ref_01;
  int iVar3;
  byte[] pbVar4;
  Cipher ref_02;
  StringBuilder pSVar5;
  AlgorithmParameterSpec ref_03;
  byte[] pbVar6;
  Key ref_04;
  
  pSVar5 = new StringBuilder();
  pSVar5.append(p1);
  pSVar5.append(":");
  pSVar5.append("AJCCBC_SEC_VAULT_2026");
  pSVar1 = pSVar5.toString();
  ref = MessageDigest_getInstance("SHA-256");
  pbVar2 = pSVar1.getBytes(StandardCharsets_UTF_8);
  pbVar2 = ref.digest(pbVar2);
  pbVar2 = Arrays_copyOfRange(pbVar2,0,0x10);
  ref_00 = this.getAssets();
  ref_01 = ref_00.open("vault.enc");
  iVar3 = ref_01.available();
  pbVar6 = new byte[iVar3];
  ref_01.read(pbVar6);
  ref_01.close();
  pbVar4 = Arrays_copyOfRange(pbVar6,0,0x10);
  pbVar6 = Arrays_copyOfRange(pbVar6,0x10,pbVar6.length);
  ref_02 = Cipher_getInstance("AES/CBC/PKCS5Padding");
  ref_04 = new Key(pbVar2,"AES");
  ref_03 = new AlgorithmParameterSpec(pbVar4);
  ref_02.init(2,ref_04,ref_03);
  pbVar2 = ref_02.doFinal(pbVar6);
  pSVar1 = new String(pbVar2,StandardCharsets_UTF_8);
  pSVar5 = new StringBuilder();
  pSVar5.append("Stage-2 telemetry payload decrypted: ");
  pSVar5.append(pSVar1);
  pSVar1 = pSVar5.toString();
  Log_i("Stage2Activity",pSVar1);
  return;
}
```

`Stage2Activity.onCreate`

```c
void onCreate(Stage2Activity this,Bundle p1)

{
  super.onCreate(p1);
  this.handleDeepLink();
  return;
}
```

## Flag

`AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}`
