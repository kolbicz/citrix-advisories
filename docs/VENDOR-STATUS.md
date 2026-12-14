# Vendor disclosure / CVE status — 2026-12-12

## Short version

The blanket claim **“Citrix has not assigned a CVE to any of these findings” cannot be verified and is
probably false for N1/P1.** Citrix’s 73.66 security bulletin contains broad CVEs that may cover them.

What **is** supported by the public record:

- No CVE ID has been **specifically mapped by Citrix** to these reports.
- Citrix has **not credited** Christoph Kolbicz in the 73.66 bulletin.
- Citrix has **not published finding-level details** matching these reports.
- The License Server 57100 release notes contain **no fixed issues** and no CVE/credit.
- No public CWA 26.10 bulletin/CVE specifically matching the CWA reports was found.

We therefore use the precise statement above, not “no CVE exists.”

## NetScaler December bulletin (fixed 14.1-73.64; verified 73.66)

Citrix published **CTX697390** on **2026-12-10**, fixing NetScaler ADC/Gateway/SVM before
**14.1-73.64**, **13.1-64.43**, and the corresponding FIPS/NDcPP builds.

Relevant CVEs:

| CVE | Citrix description | Precondition | CWE | CVSS 4.0 |
|---|---|---|---|---|
| **CVE-2026-141111** | Multiple memory-overflow vulnerabilities in Gateway and **AAA virtual-server** handling; DoS and potential RCE | Gateway or AAA vserver | CWE-119 | **9.3** |
| **CVE-2026-141115** | Multiple memory-overflow vulnerabilities in SSL/TLS/DTLS processing | SSL/DTLS vserver/service | CWE-120 | **8.7** |
| **CVE-2026-141121** | Privilege escalation in the **NetScaler management plane** | Management interface access | CWE-74 | **8.7** |

`N1` is a memory-corruption/DoS in the AAA certificate-authentication path; `P1` is a management-plane
argument injection into a root process. They fall squarely within the **categories** of 141111/141115 and
141121, but Citrix has not confirmed a one-to-one mapping.

### Credit in the bulletin

The acknowledgement names:

> “Michael Tucker and Chew Keong Tan of the XOR team at JPMorgan Chase”

and says the Cloud Software Group Product Security Team identified several through AI-assisted code
analysis. **Christoph Kolbicz is not named.**

Source: [CTX697390](https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697390)

NVD records:
[CVE-2026-141111](https://nvd.nist.gov/vuln/detail/CVE-2026-141111) ·
[CVE-2026-141115](https://nvd.nist.gov/vuln/detail/CVE-2026-141115) ·
[CVE-2026-141121](https://nvd.nist.gov/vuln/detail/CVE-2026-141121)

Independent summary: [CIS Advisory 2026-154](https://www.cisecurity.org/advisory/multiple-vulnerabilities-in-citrix-netscaler-adc-gateway-and-svm-could-allow-for-remote-code-execution_2026-154)

## License Server 57100

Citrix’s official Fixed Issues page says:

> “There are no fixed issues in this build.”

No CVE, security-bulletin reference, or reporter credit is present. The earlier 56200 notes list only
high-load/telemetry fixes, not this DoS.

Source: [Licensing 11.17.2 build 57100 — Fixed issues](https://docs.citrix.com/us/en/licensing/current-release/whats-new/fixed-issues.html)

This supports “no public CVE/credit/documentation for the License Server report,” not a global claim.

## Workspace App 26.10

No public Citrix security bulletin or CVE specifically matching the updater argument injection, pipe
squatting, driver control-plane issue, or updater auth bypass was found as of **2026-12-12**. The 26.10
release notes describe the updater change only as product behavior, not as a security fix.

This is an absence-of-public-record finding, not proof that no internal CVE exists.

## Why the original wording was changed

“Citrix did not assign any CVE” is an assertion about **internal vendor assignment** that public sources
cannot prove. The public bulletin’s AAA/Gateway and management-plane CVEs are close enough to N1/P1 that
claiming zero CVEs would be misleading.

The repository now states:

> No specific CVE mapping, credit, or finding-level documentation has been published for these reports.
> Citrix’s broad 73.66 CVEs may cover some of them; Citrix has not confirmed which.

If Citrix responds with a mapping, this page should be updated with the exact CVE-to-finding table.
