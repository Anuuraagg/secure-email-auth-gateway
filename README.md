# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

An end-to-end **Secure Email Authentication Gateway** implementing **SPF (RFC 7208)**, **DKIM with RSA-2048 SHA-256 (RFC 6376)**, **DMARC Staged Policy & Alignment (RFC 7489)**, a **CLI utility**, and a **FastAPI Web Header Analyzer** to detect and stop email spoofing and phishing.

---

## Project Structure

```text
email_auth_gateway/
├── configs/
│   ├── dns_zone_monitoring.yaml    # Stage 1 DNS records: DMARC p=none (monitoring + RUA/RUF)
│   └── dns_zone_enforced.yaml      # Stage 2 DNS records: DMARC p=reject (strict alignment)
├── keys/
│   ├── mail2026_private.pem        # Generated 2048-bit RSA PKCS#8 signing key
│   └── mail2026_public.pem         # Generated 2048-bit RSA SubjectPublicKeyInfo public key
├── samples/
│   ├── 01_legitimate_signed.eml    # Legitimate outgoing email signed with DKIM from authorized SPF IP
│   ├── 02_spoofed_spf_fail.eml     # Unauthorized IP spoofing From: ceo@securecorp.example
│   ├── 03_tampered_body_dkim.eml   # Mid-transit body tampering (DKIM bh= hash mismatch)
│   ├── 04_unaligned_phish.eml      # Lookalike attack passing third-party SPF/DKIM, failing DMARC alignment
│   └── 05_external_headers.txt     # Headers-only SOC sample with Received & Authentication-Results
├── reports/
│   ├── gateway_audit.md            # Generated deployment & rollout audit report
│   ├── verification_results.json   # Machine-readable verification telemetry
│   └── dmarc_aggregate_report.xml  # RFC 7489 DMARC RUA aggregate XML report
├── src/
│   ├── config.py                   # Pydantic v2 models & workspace paths
│   ├── crypto_dkim.py              # RSA-2048 keygen, PKCS#8/SPKI ASN.1 DER, RFC 6376 sign/verify
│   ├── dns_resolver.py             # Declarative DNS resolver & BIND9 zone exporter
│   ├── spf.py                      # RFC 7208 SPF evaluator (ip4/ip6/a/mx/include/redirect, 10-lookup cap)
│   ├── dmarc.py                    # RFC 7489 DMARC alignment/enforcement & RUA XML generator
│   ├── header_parser.py            # RFC 5322 header parser, Received IP trace, anomaly checks
│   ├── gateway.py                  # Unified gateway pipeline, setup & audit runner
│   ├── web.py                      # FastAPI REST API + interactive HTML Header Analyzer UI
│   └── cli.py                      # CLI tool (setup, keygen, sign, analyze, serve)
├── tests/
│   └── test_gateway.py             # Unit & FastAPI/CLI integration tests
├── requirements.txt
└── README.md
```

---

## Defense-in-Depth Architecture

1. **SPF (Sender Policy Framework — `src/spf.py`)**:
   - Publishes authorized IPv4/IPv6 CIDR ranges and `include:` chains (`v=spf1 ip4:198.51.100.10 ip4:198.51.100.64/28 ip6:2001:db8:10::/48 include:_spf.cloudmailer.example -all`).
   - Enforces the RFC 7208 **10-DNS-lookup limit** and circular reference protection.
2. **DKIM (DomainKeys Identified Mail — `src/crypto_dkim.py`)**:
   - Generates a **2048-bit RSA** keypair in standard PKCS#8 / X.509 SPKI PEM format and exports the `v=DKIM1; k=rsa; t=s; p=...` DNS TXT record.
   - Signs outgoing emails using `rsa-sha256` and `relaxed/relaxed` canonicalization; detects any header or body tampering via `bh=` and `b=` verification.
3. **DMARC (Domain-based Message Authentication, Reporting & Conformance — `src/dmarc.py`)**:
   - **Phase 1 (Monitoring)**: `v=DMARC1; p=none; sp=none; adkim=r; aspf=r; pct=100; rua=mailto:dmarc-rua@securecorp.example` — collects `dmarc_aggregate_report.xml` telemetry without disrupting legitimate mail.
   - **Phase 2 (Enforced)**: `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100` — enforces strict DKIM and SPF domain alignment and drops spoofed or unaligned phishing mail.
4. **Raw Email & Header Analyzer (`src/web.py`, `src/cli.py`)**:
   - Accepts full raw `.eml` messages **or** headers-only captures, extracts originating `Received` IPs, parses upstream `Authentication-Results`, flags display-name / multi-`From` spoofing anomalies, and computes an RFC 8601 `Authentication-Results` stamp plus phishing risk score.

---

## Quickstart

### 1. Install Dependencies
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Initialize Keys, DNS Zones, Samples & Audit Reports
```bash
python -m src.cli setup
```

### 3. Run the Test Suite
```bash
pytest -v
```

### 4. Analyze Raw Emails or Headers via CLI
```bash
python -m src.cli analyze --file samples/01_legitimate_signed.eml
python -m src.cli analyze --file samples/04_unaligned_phish.eml --stage monitoring
python -m src.cli analyze --file samples/04_unaligned_phish.eml --stage enforced
```

### 5. Launch the Web-Based Header Analyzer
```bash
python -m src.cli serve --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser for the interactive dashboard, or `http://127.0.0.1:8000/docs` for OpenAPI/Swagger documentation.
