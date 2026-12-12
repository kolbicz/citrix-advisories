# Security policy

This repository contains **minimal PoCs for fixed issues**. It is for authorized lab testing and regression
verification, not production use.

- N1 intentionally crashes a vulnerable packet engine.
- P1 sends a management-plane argument-injection payload.
- The CWA updater PoC injects into a Citrix-signed process and disables machine-wide auto-updates.
- The private keys and certificates under `certs/` are lab-only material, not production credentials.

Do not run these against systems you do not own or have explicit written permission to test.

For a new Citrix vulnerability, use Citrix's security channels. For a problem with this repository, use
GitHub's private vulnerability reporting or open a non-sensitive issue.
