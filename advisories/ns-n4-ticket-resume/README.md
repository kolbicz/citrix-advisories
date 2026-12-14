# NS-2026-N4 — TLS session-ticket resumption bypasses `clientCert Mandatory`

> **Impact:** A certless TLS session ticket obtained from a lenient vserver can be resumed on a
> **`clientCert Mandatory`** vserver. Against a published SSL web vserver, the backend returned
> **HTTP 200** without a client certificate. Against Citrix Gateway, the TLS client-cert step was
> skipped but AAA still redirected to logon.
>
> **Requirements:** `sessionTicket ENABLED` and either a **shared ticket key** between the lenient
> and mandatory vservers, or a ticket obtained before the same profile was hardened. The default
> 73.66 profile has session tickets **DISABLED**.
>
> **Confirmed:** cross-profile and pre-hardening single-profile tickets reached the backend; **7.4**
> is the conditional ceiling. N4b's practical exposure is narrower (~5.3).

**Status:** **UNPATCHED** as of NetScaler **14.1-73.66.nc**; requires session tickets enabled on a shared ticket key, or a pre-hardening ticket  
**Affected:** NetScaler ADC/Gateway SSL vservers with session tickets enabled and a shared
`sessionTicketKeyData` (or the default profile, **if session tickets were enabled on it**), where one
vserver allows clients without a certificate and another requires `clientCert Mandatory`  
**Reported:** 2026-10-07  
**Public:** 2026-12-12  
**Severity:** 7.4 High — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`  
**CWE:** CWE-287, CWE-295  
**CVE:** none known / not mapped

## Summary

NetScaler scopes the TLS session-ticket key to the **SSL profile**, not to the vserver's client-auth
policy. If two vservers share the same ticket key — through two custom profiles with identical
`sessionTicketKeyData`, or through the default profile **if session tickets were enabled on it** — a
ticket issued by a vserver **without** client authentication can be resumed on a vserver that
requires `Client Cert Required: Mandatory`.

The resumed TLS handshake does not send a `CertificateRequest` or a client certificate. The target
vserver accepts the resumed session and the request reaches the backend.

This is **not** a default-configuration issue: the default 73.66 profile has `Session Ticket: DISABLED`.
It is a configuration-dependent mTLS bypass.

## Preconditions

- TLS session tickets are **ENABLED** on the SSL profile.
- The issuing vserver and the target vserver share the **same ticket key**.
- The issuing vserver allows a connection **without** a client certificate.
- The target vserver has `Client Auth: ENABLED` and `Client Cert Required: Mandatory`.

A single custom SSL profile normally carries one client-auth policy, so the practical case is:

- the **default SSL profile**, **if session tickets were enabled on it**, with per-vserver
  `clientAuth` differences, or
- **two profiles with identical `sessionTicketKeyData`** and different client-auth settings.

The default profile case has **not** been demonstrated; the lab showed the two-profile shared-key
case and the N4b pre-hardening case.

## PoC

Lab layout:

```text
lenient   192.168.2.153:443   Client Auth: DISABLED    profile n4_lenient
mandatory 192.168.2.174:443   Client Auth: MANDATORY   profile n4_mandatory
```

Create two profiles with the same ticket key:

```text
add ssl profile n4_lenient   -sessionTicket ENABLED -sessionTicketKeyRefresh DISABLED -tls13 DISABLED
add ssl profile n4_mandatory -sessionTicket ENABLED -sessionTicketKeyRefresh DISABLED -tls13 DISABLED

set ssl profile n4_mandatory -clientAuth ENABLED -clientCert Mandatory
```

Set the **same 64-byte** `sessionTicketKeyData` on both. The CLI prompts for the data:

```text
set ssl profile n4_lenient   -sessionTicketKeyData
set ssl profile n4_mandatory -sessionTicketKeyData
```

Bind the profiles:

```text
set ssl vserver <lenient-vserver>   -sslProfile n4_lenient
set ssl vserver <mandatory-vserver> -sslProfile n4_mandatory
```

Run the PoC from the repository root:

```powershell
.\poc\n4-ticket-resume.ps1 `
  -LenientHost 192.168.2.153 `
  -MandatoryHost 192.168.2.174
```

The script:

1. opens a TLS 1.2 session to the lenient vserver and saves the ticket;
2. reuses that ticket against the mandatory vserver **without a client certificate**;
3. sends `GET /` and prints the result.

## Expected result

On the vulnerable shared-key configuration:

```text
Reused, SSLv3, Cipher is AES256-SHA
Session-ID: A73B414C...
HTTP/1.0 200 OK
```

On the fixed/expected behavior, the mandatory vserver should force a full handshake and reject the
connection without a client certificate.

## Retest — 2026-12-13

NetScaler **14.1-73.66.nc**, two profiles with identical `sessionTicketKeyData`:

- lenient `192.168.2.153:443` — `sessionTicket ENABLED`, client auth disabled
- mandatory `192.168.2.174:443` — `sessionTicket ENABLED`, `clientCert Mandatory`

The PoC reported:

```text
reused=True http200=True
HTTP/1.0 200 OK
```

No client certificate was supplied. The same ticket was also accepted by the Gateway vserver
`certlab_gw` at the TLS layer (`Reused`), but its HTTP response was a `302` to the logon page, so no
authenticated Gateway session was created.

The default `ns_default_ssl_profile_frontend` still has:

```text
Session Ticket: DISABLED
```

so this remains configuration-dependent.

## N4b — pre-hardening single-profile ticket

A second variant does not require two profiles with the same key:

1. Start with `certlab_saml` (`192.168.2.153`) using `n4_lenient`:
   ```text
   Session Ticket: ENABLED
   Client Auth: DISABLED
   ```
2. Obtain a certless TLS 1.2 ticket.
3. Set the same profile to:
   ```text
   Client Auth: ENABLED
   Client Cert Required: Mandatory
   ```
4. A fresh certless handshake now fails.
5. The **old ticket still resumes**:
   ```text
   CONNECTED
   Protocol : TLSv1.2
   Reused, SSLv3, Cipher is AES256-SHA
   Session-ID: 6B31A5F9...
   ```

`SSLv3` in `Reused, SSLv3` is the cipher's minimum protocol label printed by `s_client`, not the
negotiated protocol; the session is TLS 1.2.

The ticket remains usable for its configured lifetime (300 seconds in this lab). N4b does **not**
carry the full 7.4 unconditionally: it shares N4's impact vector but requires a pre-hardening ticket,
so its practical exposure is about **5.3**. It is not separately scored.

**Open question:** if a resumed session receives a fresh `NewSessionTicket`, the attacker may be able
to keep resuming indefinitely. That was **not tested**; the lab evidence covers one 300-second
ticket only.

The profile was restored to `Client Auth: DISABLED` after the test.

## Scope

- **Published SSL web vserver:** confirmed — the backend returned `HTTP/1.0 200 OK` with no client
  certificate.
- **Citrix Gateway VPN vserver:** TLS client-certificate enforcement was bypassed, but the application
  still redirected to `/logon/LogonPoint/tmindex.html`; no authenticated Gateway session was created
  in the lab test.
- **Default 73.66:** session tickets are disabled, so the default configuration is not affected.
- **TLS 1.3:** not tested; the lab profiles had `tls13 DISABLED`, and all resumption evidence is
  TLS 1.2.
- **HA:** HA does not automatically enable session tickets; the setting must be enabled administratively.

## Remediation

- Disable session tickets on vservers that require client certificates, or
- use a **different ticket key per client-auth policy**, and
- do not share a ticket key between vservers with different client-auth policies.

The shared key itself is expected profile behavior; the missing re-validation of
`clientCert Mandatory` on resumption is the security issue.
