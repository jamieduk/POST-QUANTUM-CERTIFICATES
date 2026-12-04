# Post-Quantum Certificate Manager By J~Net 2027
jnetai.com

https://github.com/jamieduk/POST-QUANTUM-CERTIFICATES

<img width="852" height="558" alt="Screenshot From 2026-12-04 04-46-06" src="https://github.com/user-attachments/assets/28fb05f1-4f2f-4543-8fc5-07653aa345cf" />

A small, self-contained Python 3 project for generating and verifying
post-quantum (PQC) certificates. It uses the NIST-standardized **ML-DSA**
(FIPS 204) signature scheme from `cryptography>=48`, with **SLH-DSA**
(FIPS 205) support enabled automatically when the installed library build
exposes it.

The project is intentionally non-destructive: it never modifies the operating
system trust store or existing certificates. It can **back up** legacy
certificates first, then create a separate PQC PKI alongside them.

---

## 1. Supported algorithms

| Algorithm | Public key | Private seed | Signature |
|-----------|-----------:|-------------:|----------:|
| ML-DSA-44 | 1312 bytes | 32 bytes | 2420 bytes |
| ML-DSA-65 | 1952 bytes | 32 bytes | 3309 bytes |
| ML-DSA-87 | 2592 bytes | 32 bytes | 4627 bytes |

For comparison, an Ed25519 public key is 32 bytes and a signature is 64 bytes,
so PQC keys and signatures are dramatically larger. Plan for larger
certificates, handshakes, and storage.

Run `pqc-certs algorithms` to see what the current build supports.

---

## 2. Installation

```bash
cd POST-QUANTUM-CERTIFICATES

python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -e ".[dev]"
```

This installs the `pqc-certs` command and `pytest` for the test suite.

> `cryptography>=48.0.0` is required for ML-DSA. Older builds (including many
> distribution packages) do not expose the `mldsa` module.

---

## 3. Quick start (command line)

```bash
# 1. Create a root CA (valid 10 years)
pqc-certs init-ca --store pki --cn "PQC Root CA" --org "Example"

# 2. Create an intermediate CA signed by the root
pqc-certs init-intermediate --store pki --cn "PQC Intermediate CA"

# 3. Issue a leaf certificate
pqc-certs issue-cert --store pki --cn "service.internal"

# 4. Verify the chain (leaf -> intermediate -> root)
pqc-certs verify --store pki --cert pki/leaf/service.internal.cert.json

# 5. Inspect a certificate or key (sizes, algorithm, validity)
pqc-certs inspect --cert pki/leaf/service.internal.cert.json
pqc-certs inspect --key pki/root/root.key.pem

# 6. List everything in the store
pqc-certs list --store pki

# 7. Revoke a serial number
pqc-certs revoke --store pki --serial <SERIAL> --reason "key compromised"
```

Protect private keys with a passphrase by adding `--encrypt` to commands that
create keys. Access encrypted issuer keys with `--encrypted`.

---

## 4. Interactive menu

```bash
python3 menu.py
```

Menu options:

1. Show environment and supported algorithms
2. **Backup current / legacy certificates**
3. **Restore a backed-up certificate**
4. Initialize Root CA
5. Initialize Intermediate CA
6. **Generate new post-quantum certificate (leaf)**
7. Verify a certificate and its chain
8. Inspect a certificate or key
9. List certificates in the store
10. Revoke a certificate
11. Change active PKI store
0. Exit

---

## 5. Backing up existing (legacy) certificates

Before switching anything, snapshot the current certificate material:

```bash
# Auto-detect common locations and back them up into ./Backup
pqc-certs backup --auto-detect --dest Backup

# Or choose specific files/directories
pqc-certs backup --source /etc/ssl/certs --source ~/.pki/nssdb --dest Backup
```

The backup is a ZIP archive containing the copied files plus a `manifest.json`
that records each file's original absolute path. Symlinks are skipped to avoid
duplication and loops.

Restore:

```bash
# Restore beneath a directory (safe, no root required)
pqc-certs restore --archive Backup/cert-backup-YYYYmmdd-HHMMSS.zip --target restored

# Restore to the original absolute paths (may require sudo)
sudo pqc-certs restore --archive Backup/cert-backup-YYYYmmdd-HHMMSS.zip --in-place --overwrite
```

The menu exposes the same operations and lists detected location statuses.

---

## 6. Certificate format

`cryptography` does not currently build full X.509 structures signed with raw
PQC keys across all parsers, so this project uses a portable JSON bundle:
  
```json
{
  "format": "pqc-certificate",
  "format_version": 1,
  "tbs": {
    "version": 1,
    "serial": "A1B2...",
    "subject": {"CN": "service.internal"},
    "issuer": {"CN": "PQC Intermediate CA"},
    "not_before": "2026-12-04T00:00:00+00:00",
    "not_after": "2027-12-04T00:00:00+00:00",
    "public_key_algorithm": "ML-DSA-65",
    "public_key_b64": "...",
    "public_key_sha256": "...",
    "is_ca": false,
    "path_length": null,
    "key_usage": ["digitalSignature"],
    "extensions": {}
  },
  "signature": {
    "algorithm": "ML-DSA-65",
    "value_b64": "...",
    "bytes_len": 3309
  }
}
```

The issuer signs the **canonical JSON** encoding of `tbs` (sorted keys, compact
separators). This mirrors an X.509 signed TBSCertificate while remaining easy
to audit. Store layout:

```
pki/
  root/root.cert.json
  root/root.key.pem
  root/root.pub.pem
  intermediate/intermediate.cert.json
  intermediate/intermediate.key.pem
  leaf/<name>.cert.json
  leaf/<name>.key.pem
  revoked.json
```

---

## 7. How this differs from legacy certificate workflows

Classical certificates (RSA/ECDSA/Ed25519) usually live in ASN.1/DER X.509
files handled by OpenSSL and the OS trust store. PQC changes several things:

1. **Larger artifacts.** ML-DSA-65 signatures are ~3.3 KB versus 64 bytes for
   Ed25519. Certificate chains, TLS handshakes, and storage grow accordingly.
2. **New algorithms in the PKI.** Issuers, verifiers, and TLS libraries must
   understand ML-DSA/SLH-DSA. An existing OS trust store cannot validate these
   signatures until it is updated.
3. **Not a drop-in swap for system certs.** This tool creates a *parallel* PQC
   PKI. It does not overwrite `/etc/ssl/certs` or inject into NSS/Windows
   stores. Use `backup` first and keep classical certificates in place during
   migration.
4. **Hybrid / dual-running period.** Most organizations run classical and PQC
   certificates side by side (or hybrid schemes) until every relying party
   supports PQC.
5. **JSON prototype format.** Because strict ASN.1/X.509 support for raw PQC
   keys is still maturing, this project uses a signed JSON certificate bundle
   for prototyping and verification pipelines. Production deployments should
   move to standards-based X.509 v3 certificates once the tooling supports the
   required signature algorithms.
6. **Algorithm agility.** ML-DSA-44/65/87 trade security margin for size. Pick
   the smallest level that meets policy (65 is a common default).
7. **Revocation.** This project keeps a simple `revoked.json` serial list.
   Production PKI should use CRLs or OCSP with PQC signatures.

### Using a generated PQC certificate

Unlike installing an X.509 file into the system store, using this certificate
means applications must be PQC-aware. To verify a certificate or payload:

```python
from pqc_certs.certs import load_certificate, PkiStore

store = PkiStore("pki")
cert = load_certificate("pki/leaf/service.internal.cert.json")
result = store.verify_certificate(cert)
print(result.valid, result.errors)
```

A service that wants to prove ownership signs with the matching private key
(`pki/leaf/<name>.key.pem`); the verifier checks the signature with the public
key embedded in the certificate. During migration, keep the classical
certificate active and distribute the PQC certificate/trust anchor in parallel.

---

## 8. Project layout

```
POST-QUANTUM-CERTIFICATES/
├── pyproject.toml
├── README.md
├── menu.py                  # interactive launcher
├── src/pqc_certs/
│   ├── __init__.py
│   ├── errors.py            # custom exception classes
│   ├── keys.py              # keygen, PEM/DER/raw I/O, size inspection
│   ├── certs.py             # certificates, chains, CA store, revocation
│   ├── backup.py            # legacy certificate backup/restore
│   ├── cli.py               # argparse subcommands
│   └── menu.py              # menu implementation
└── tests/test_pqc_certs.py
```

---

## 9. Tests

```bash
.venv/bin/python -m pytest -q
```

Coverage includes valid chains, tampered payloads/signatures, expired
certificates, mismatched keys, revocation, key round-trips, encrypted keys,
backup/restore, and an end-to-end CLI run.

---

## 10. Security notes

- Never commit private keys. Keys are written with normal file permissions;
  restrict access (`chmod 600`) or use `--encrypt`.
- Passphrases are read with `getpass`, never written or logged.
- This is a prototyping toolkit, not a certified production CA. Review
  policies, hardware key protection, and standards compliance before real
  deployment.
