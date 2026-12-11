# Secure Email Authentication Gateway — Deployment & Verification Audit

- **Domain**: `securecorp.example`
- **DKIM Selector & Key**: `mail2026` (RSA-2048, SHA-256)
- **Generated At**: `2026-12-10T12:02:55.505573+00:00`

## 1. Published DNS Authentication Records

- **SPF**: `v=spf1 ip4:198.51.100.10 ip4:198.51.100.64/28 ip6:2001:db8:10::/48 include:_spf.cloudmailer.example -all`
- **DMARC (Monitoring Phase)**: `v=DMARC1; p=none; sp=none; adkim=r; aspf=r; pct=100; fo=1; rua=mailto:dmarc-rua@securecorp.example; ruf=mailto:dmarc-ruf@securecorp.example`
- **DMARC (Enforced Phase)**: `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; fo=1; rua=mailto:dmarc-rua@securecorp.example; ruf=mailto:dmarc-ruf@securecorp.example`

### BIND9 Zone Export (Enforced Stage)

```zone
; BIND Zone Export for securecorp.example (stage: enforced)
$ORIGIN securecorp.example.
$TTL 300

@               300 IN A     198.51.100.10
@               300 IN AAAA  2001:db8:10::10
@               300 IN MX    10 mx1.securecorp.example.
_dmarc          300 IN TXT   "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; fo=1; rua=mailto:dmarc-rua@securecorp.example; ruf=mailto:dmarc-ruf@securecorp.example"
mail2026._domainkey 300 IN TXT   "v=DKIM1; k=rsa; t=s; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7+6xK44agHvqmNrQOrJXA6sXH9phBXvoZKyHV8hqL75BeX+uEyjqFaN8/tQoVdd2lfh9EO/NIrm9G0qfnPLHbsGAD2KiXJI5KIMiUhG2fwFnJGfYg18EbincKjy0gtmHVZdEIC4Nx92UCeT13t7RuXaAagdhNIFuHLs0MJKsblZTaE6HkZGoOfIgvh2B" "nn75kUgRp0tBVD0GMmER+4HmEHvVZ6c4TpsvvYgm725WjdP83j3b6XujvnpcXPtaQDmYPO/fhWxYc6A0yxECL/1PELwQkgf3yGVYsLkQvjYDSk1M/8R/PdywCZjGsXXHU+UomlQ/KrISl1YgWKH/a7rwkQIDAQAB"
@               300 IN TXT   "v=spf1 ip4:198.51.100.10 ip4:198.51.100.64/28 ip6:2001:db8:10::/48 include:_spf.cloudmailer.example -all"
```

## 2. Staged Rollout Verification (`p=none` Monitoring vs `p=reject` Enforced)

| Scenario | SPF | DKIM | DMARC | Monitoring (`p=none`) Action | Enforced (`p=reject`) Action | Risk Score |
|---|---|---|---|---|---|---|
| `legitimate_signed` | `pass` | `pass` | `pass` | `ACCEPT` (`dis=none`) | `ACCEPT` (`dis=none`) | **0/100** |
| `spoofed_spf_fail` | `fail` | `none` | `fail` | `ACCEPT` (`dis=none`) | `REJECT` (`dis=reject`) | **85/100** |
| `tampered_body_dkim` | `fail` | `fail` | `fail` | `REJECT` (`dis=none`) | `REJECT` (`dis=reject`) | **100/100** |
| `unaligned_phish` | `pass` | `pass` | `fail` | `ACCEPT` (`dis=none`) | `REJECT` (`dis=reject`) | **35/100** |
| `external_headers_only` | `pass` | `neutral` | `pass` | `ACCEPT` (`dis=none`) | `ACCEPT` (`dis=none`) | **5/100** |

## 3. Defense-in-Depth Protocol Interplay

1. **SPF (Path Authorization)**: Blocks unauthorized IP `203.0.113.99` in `02_spoofed_spf_fail.eml`, while permitting authorized relays (`198.51.100.10`, `198.51.100.64/28`, `2001:db8:10::/48`, and `include:_spf.cloudmailer.example`).
2. **DKIM (Cryptographic Integrity)**: Detects mid-transit wire-account tampering in `03_tampered_body_dkim.eml` via SHA-256 body hash (`bh=`) mismatch and RSA-2048 signature verification (`b=`).
3. **DMARC (Identifier Alignment + Enforcement)**: Stops lookalike phishing in `04_unaligned_phish.eml` where the attacker passed SPF and DKIM for `promo-mailer.example` while forging `From: support@securecorp.example`. During monitoring (`p=none`), violations are logged to `dmarc_aggregate_report.xml`; once alignment is confirmed, switching to `p=reject; adkim=s; aspf=s` drops spoofed mail at the gateway.
