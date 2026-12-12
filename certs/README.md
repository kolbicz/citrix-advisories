# Lab certificates

These are **lab-only** client certificates and private keys for the N1/N2 PoCs. They are not production
credentials.

- `ca.crt` — lab CA to bind to the cert-auth vserver.
- `n1_c600` — 600-byte SAN UPN (N1 poison).
- `n2_c120` — control certificate (N1 trip).
- `n2_c260_root` — 260-byte UPN, no domain suffix (N2).
- `n2_c260_root_domain` — 260-byte UPN with `@lab.example` (N2).

The CA expires **2027-10-04**; the leaves expire **2028-10-18**. Regenerate/replace them before then.
