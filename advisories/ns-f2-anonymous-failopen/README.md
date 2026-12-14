# NS-2026-F2 — Certificate username-extraction failure fails open to `anonymous`

> **Impact:** A CA-signed certificate with no usable CN/SAN does not fail authentication; the
> session is bound to **`Anonymous`**. Impact depends on whether `anonymous` is authorized.
>
> **Requirements:** client-certificate authentication with a username extraction mode; a CA-signed
> certificate whose username cannot be extracted. No target credential is required.
>
> **Confirmed:** 73.66 logs “failing safe to anonymous” and binds `Anonymous`. Rated **4.3** because
> no privileged access for `Anonymous` was demonstrated.

**Status:** **UNPATCHED** — confirmed on NetScaler **14.1-73.66.nc** (2026-12-13)  
**Affected:** Certificate authentication with `certAction -userNameField Subject:CN` or
`SubjectAltName:PrincipalName`, where the client certificate has no extractable username  
**Reported:** 2026-10-07  
**Public:** 2026-12-13  
**Severity:** 4.3 Medium — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`  
**CWE:** CWE-636, CWE-287  
**CVE:** none assigned

## Summary

A valid, CA-signed client certificate with no extractable username field is accepted instead of
failing authentication. The service logs:

```text
Extraction from certificate failed, failing safe to anonymous
marking authv2 session for user: <Anonymous>
```

The `certAction` therefore binds the unidentifiable principal **`anonymous`** rather than closing
the login.

Impact depends on the authorization configuration: if the `anonymous` user is authorized, an
unidentifiable certificate can receive that authorization. If `anonymous` is denied, the issue is
limited to a misleading successful login/session.

## Preconditions

- Client-certificate authentication is enabled with a username extraction mode.
- The attacker has a CA-signed certificate trusted by the vserver.
- The certificate has no usable CN/SAN username, or the extraction fails.

## PoC

The lab certificate:

```text
certs/f2_nosan.pem / certs/f2_nosan.key
```

It is CA-signed, has `clientAuth` EKU, and contains **no SAN and no CN**.

Run:

```bash
python3 .\poc\netscaler_cert_auth.py \
  --target 192.168.2.152 \
  --cert .\certs\f2_nosan.pem \
  --key .\certs\f2_nosan.key
```

Expected with the vulnerable behavior:

```text
Status=success
Result=more-info
```

On NetScaler, the log shows:

```text
Extraction from certificate failed, failing safe to anonymous
marking authv2 session for user: <Anonymous>
```

## Retest — 2026-12-13

Against `certlab_aaa` at `192.168.2.152` on **14.1-73.66.nc**, the no-SAN/no-CN certificate
authenticated and the gateway logged `Anonymous`. The same behavior was previously reported on
73.41.

## Impact

Authentication succeeds for an unidentifiable principal. Any policy or audit logic keyed on the
authenticated username is bypassed or weakened, and an `anonymous` session may inherit default
authorization.

This is not a default unauthenticated bypass: it requires a CA-signed client certificate and
server-side `anonymous` authorization to have meaningful impact.

## Remediation

- Fail authentication when username extraction fails.
- Never map extraction failure to `anonymous` or another wildcard principal.
- If an anonymous fallback is intentional, require it to be explicitly configured and separately
  authorized.
