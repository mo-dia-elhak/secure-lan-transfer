# SecureLAN Transfer

**Enterprise LAN File & Instant Alert System - encrypted, offline-first, zero cloud.**

![Java 17+](https://img.shields.io/badge/Java-17%2B-orange)
![Build](https://img.shields.io/badge/build-Maven-blue)
![Encryption](https://img.shields.io/badge/encryption-AES--256--GCM-green)
![Cloud](https://img.shields.io/badge/cloud-none-lightgrey)
![License](https://img.shields.io/badge/license-Commercial%20%28source--available%29-red)

Move files of any size between computers on your own network at full LAN speed, and push instant
alerts to every connected workstation - with **no internet, no cloud account, and no data leaving
your building.** Built for accounting, law and engineering offices, clinics, universities and
computer labs.

## Why Teams Buy It
| | |
|---|---|
| **100% on-premise privacy** | Every byte stays inside your LAN. No telemetry, no accounts, no cloud. |
| **Encrypted in transit** | AES-256-GCM on every frame, replay-protected, keys derived with PBKDF2. |
| **Zero-corruption guarantee** | SHA-256 checksum verified on arrival; damaged files are discarded and reported. |
| **Handles huge files** | Streams in 64 KB chunks - multi-gigabyte files, constant memory. |
| **Compliance-ready audit trail** | Tamper-evident `audit.log`: who, from where, what, size, hash, result. |
| **Zero-config discovery** | Clients find servers automatically, or connect with `host:port`. |
| **Instant alerts** | Broadcast a message to every connected client in one command. |
| **One JAR** | Java 17+, no other dependencies, no installer. |

## Architecture
```
 +------------------+   UDP beacon (name, port, edition)   +------------------+
 |  Client (CLI)    | <----------------------------------- |  Server          |
 |  /send /msg      |                                      |  TransferServer  |
 |  /discover       |   TCP  AES-256-GCM framed protocol   |  ClientSession   |
 |  TransferClient  | <==================================> |  per-client pool |
 +------------------+   AUTH | MSG | FILE_META | CHUNK |   +---------+--------+
                              FILE_END | ACK | ERR                   |
                                                    +----------------+----------------+
                                                    |                |                |
                                              received/<user>/  audit.log      LicenseManager
                                              (SHA-256 checked) (hash-chained) (Ed25519 offline)
```

## Quick Start
Requires **Java 17+** and **Maven 3.8+**.
```bash
mvn clean package            # builds target/secure-lan-transfer.jar

# 1. Server: set a password (min. 8 chars) then start
export SLAN_SERVER_PASSWORD='use-a-long-passphrase'     # Windows PowerShell: $env:SLAN_SERVER_PASSWORD='...'
java -jar target/secure-lan-transfer.jar --server

# 2. Client: auto-discover, or connect directly
export SLAN_PASSWORD='use-a-long-passphrase'
java -jar target/secure-lan-transfer.jar --client                    # discovers servers
java -jar target/secure-lan-transfer.jar --client 192.168.1.20:9750 --user alice
```
Client commands: `/send <path>`  `/msg <text>`  `/discover`  `/status`  `/help`  `/quit`.
Server console: `/broadcast <text>`  `/clients`  `/status`  `/quit`.

Other tools:
```bash
java -jar secure-lan-transfer.jar --discover                # list servers on the LAN
java -jar secure-lan-transfer.jar --verify-audit [audit.log] # detect tampering
```
Received files are stored in `received/<username>/`; name collisions become `name (1).ext`.

## Configuration (`config.properties`)
Every key can be overridden by an environment variable `SLAN_<KEY>` (dots become underscores).

| Key | Default | Description |
|---|---|---|
| `server.password` | *(required)* | Shared secret, min. 8 characters. Prefer env `SLAN_SERVER_PASSWORD`. |
| `server.port` | `9750` | TCP port. |
| `server.bind` | `0.0.0.0` | Interface to listen on. |
| `server.name` | `SecureLAN-Server` | Name shown in discovery. |
| `server.storage.dir` | `received` | Where files are saved. |
| `server.max.connections` | `128` | Maximum parallel sessions. |
| `server.idle.timeout.ms` | `300000` | Idle clients are disconnected after this time. |
| `security.encryption.enabled` | `true` | `false` = clear text (trusted networks only). |
| `audit.log.file` | `audit.log` | Audit trail path. |
| `audit.hmac.key` | *(empty)* | Optional secret that seals the audit chain (recommended). |
| `license.file` | `license.key` | License key file (or env `SLAN_LICENSE_KEY`). |
| `discovery.port` | `9751` | UDP discovery port. |
| `client.username` | OS user | Default client username. |

Firewall: allow TCP `9750` and UDP `9751` on the server.

## Trial vs. Pro
| Feature | TRIAL (free evaluation) | PRO (single site) | ENTERPRISE (multi-site) |
|---|:---:|:---:|:---:|
| AES-256-GCM encryption & SHA-256 verification | Yes | Yes | Yes |
| Audit log & tamper check | Yes | Yes | Yes |
| LAN auto-discovery & broadcast alerts | Yes | Yes | Yes |
| Max file size | **25 MB** | Unlimited | Unlimited |
| Concurrent clients | **3** | Unlimited | Unlimited |
| Commercial / production use | No | Yes (1 site) | Yes (multiple sites) |
| Support | - | Email, 12 months | Priority |

## Licensing & Purchase
1. Email **dia.elhak@engineer.com** with your organization name and number of sites.
2. You receive a license key (`SLAN-PRO-...` or `SLAN-ENT-...`) and your License ID.
3. Save the key as `license.key` next to the JAR (or set `SLAN_LICENSE_KEY`) and restart the server.
   The startup log confirms `Edition : PRO (SLAN-PRO-XXXX-XXXX-XXXX ...)`.

Keys are verified fully offline with Ed25519 signatures. Terms: [LICENSE.md](LICENSE.md),
[COMMERCIAL-EULA.md](COMMERCIAL-EULA.md). Security reports: [SECURITY.md](SECURITY.md).

## For the Author: Issuing Licenses
```bash
# once: create your signing key pair, copy the PUBLIC key into the build, keep the PRIVATE key offline
java -jar secure-lan-transfer.jar --gen-keypair --out ./keys
cp keys/license-public.key src/main/resources/license-public.key && mvn clean package

# per customer
java -jar secure-lan-transfer.jar --gen-license --private-key ./keys/license-private.key \
     --customer "Example Clinic" --tier PRO [--expires 2027-12-31]
```
Each issued license is appended to `issued-licenses.csv` (git-ignored). Never commit the private key.

## Project Layout
`Main` (CLI) - `config/AppConfig` - `security/{CryptoUtils,LicenseManager}` -
`network/{Protocol,LanDiscovery}` - `server/{TransferServer,ClientSession,AuditLogger}` -
`client/TransferClient` - `admin/LicenseGenerator`.

---
Copyright (c) 2026 Arrar Mohammed Dia Elhak (dia.elhak@engineer.com). All Rights Reserved.
https://github.com/mo-dia-elhak/secure-lan-transfer
