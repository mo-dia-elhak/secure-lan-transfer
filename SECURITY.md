# Security Policy

Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.

## Reporting a Vulnerability
Please report security issues **privately** by email to **dia.elhak@engineer.com** with the
subject line `[SECURITY] SecureLAN Transfer`. Do not open public GitHub issues for
vulnerabilities.

Include: affected version, a description and impact, reproduction steps or proof of concept,
and any suggested fix. Encrypted reports are welcome; ask for a key in a first message.

## Our Commitment
- Acknowledgement within **3 business days**.
- Initial assessment within **10 business days**, with a remediation plan for confirmed issues.
- Coordinated disclosure: please allow up to **90 days** for a fix before public disclosure.
- Reporters acting in good faith are credited in release notes, if they wish.

## Scope
In scope: authentication, encryption/handshake, framing and parsing, file handling and path
handling, audit-log integrity, license validation bypass, denial of service of the server.
Out of scope: attacks requiring prior root access to the server, social engineering, physical
attacks, and issues in unsupported or modified builds.

## Supported Versions
The latest 1.x release receives security fixes.

## Security Design Summary
- AES-256-GCM per frame; key from PBKDF2-HMAC-SHA256 (120,000 iterations) over the shared
  password and per-connection random salts; counter nonces prevent replay and reordering.
- SHA-256 verification of every transferred file; corrupted files are discarded.
- IP lockout after 5 failed logins (60 s); strict username and filename sanitisation.
- Tamper-evident audit log (hash chain, optional HMAC key via `audit.hmac.key`).
- Ed25519-signed licenses; the private signing key is never shipped.
- Disabling encryption (`security.encryption.enabled=false`) sends data in clear text and is only
  appropriate on trusted, isolated networks.
