# Lab certificates

These are **lab-only** client certificates and private keys for the N1/N2/F3/F6/N5 PoCs. They are not
production credentials.

- `ca.crt` — lab CA to bind to the cert-auth vserver.
- `n1_c600` — 600-byte SAN UPN (N1 poison).
- `n2_c120` — control certificate (N1 trip).
- `n2_c260_root` — 260-byte UPN, no domain suffix (N2).
- `n2_c260_root_domain` — 260-byte UPN with `@lab.example` (N2).
- `f3_w16_cn_slash` — CN `root/ignored-by-parser` (F3).
- `f3_w17_cn_slash2` — CN `admin/O=evil` (F3).
- `f6_u02_upn_nul` — SAN UPN `root\0@lab.example` (F6).
- `n5_ou_slash` — OU `eng/OU=Domain Admins` (N5).
- `f2_nosan` — CA-signed client cert with **no SAN and no CN** (F2).

The CA expires **2027-10-04**; the leaves expire **2028-10-18**. Regenerate/replace them before then.
