"""Local declarative DNS resolver and BIND zone exporter for SPF/DKIM/DMARC."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import yaml

from src.config import (
    DEFAULT_DOMAIN,
    DEFAULT_SELECTOR,
    DNSZoneConfig,
    DNSZoneDomainConfig,
    ENFORCED_ZONE_PATH,
    MONITORING_ZONE_PATH,
    MXRecord,
)


def normalize_fqdn(name: str) -> str:
    """Normalize a DNS name to lowercase without trailing dot."""
    return name.strip().rstrip(".").lower()


class LocalDNSResolver:
    """In-memory DNS resolver backed by declarative YAML zone files."""

    def __init__(self, zone: DNSZoneConfig) -> None:
        self.zone = zone
        self._txt_index: dict[str, list[str]] = {}
        self._a_index: dict[str, list[str]] = {}
        self._aaaa_index: dict[str, list[str]] = {}
        self._mx_index: dict[str, list[MXRecord]] = {}
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        self._txt_index.clear()
        self._a_index.clear()
        self._aaaa_index.clear()
        self._mx_index.clear()

        for domain, cfg in self.zone.domains.items():
            norm_domain = normalize_fqdn(domain)
            if cfg.a_records:
                self._a_index[norm_domain] = list(cfg.a_records)
            if cfg.aaaa_records:
                self._aaaa_index[norm_domain] = list(cfg.aaaa_records)
            if cfg.mx_records:
                self._mx_index[norm_domain] = sorted(cfg.mx_records, key=lambda m: m.preference)
            for fqdn, records in cfg.txt_records.items():
                self._txt_index[normalize_fqdn(fqdn)] = list(records)

    @classmethod
    def from_yaml(cls, path: Path) -> "LocalDNSResolver":
        """Load a DNS zone configuration from YAML."""
        with path.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        return cls(DNSZoneConfig(**raw))

    def to_yaml(self, path: Path) -> None:
        """Persist the current DNS zone configuration to YAML."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(self.zone.model_dump(mode="json"), fh, sort_keys=False, width=120)

    def resolve_txt(self, fqdn: str) -> list[str]:
        """Return TXT records for an exact FQDN."""
        return list(self._txt_index.get(normalize_fqdn(fqdn), []))

    def resolve_a(self, fqdn: str) -> list[str]:
        """Return IPv4 A records for an FQDN."""
        return list(self._a_index.get(normalize_fqdn(fqdn), []))

    def resolve_aaaa(self, fqdn: str) -> list[str]:
        """Return IPv6 AAAA records for an FQDN."""
        return list(self._aaaa_index.get(normalize_fqdn(fqdn), []))

    def resolve_mx(self, fqdn: str) -> list[MXRecord]:
        """Return MX records ordered by preference."""
        return list(self._mx_index.get(normalize_fqdn(fqdn), []))

    def upsert_dkim_txt(self, domain: str, selector: str, dkim_record: str) -> str:
        """Publish or update `<selector>._domainkey.<domain>` TXT record."""
        norm_domain = normalize_fqdn(domain)
        fqdn = f"{normalize_fqdn(selector)}._domainkey.{norm_domain}"
        domain_cfg = self.zone.domains.setdefault(norm_domain, DNSZoneDomainConfig())
        domain_cfg.txt_records[fqdn] = [dkim_record]
        self._rebuild_index()
        return fqdn

    def set_dmarc_record(self, domain: str, dmarc_record: str) -> str:
        """Publish or update `_dmarc.<domain>` TXT record."""
        norm_domain = normalize_fqdn(domain)
        fqdn = f"_dmarc.{norm_domain}"
        domain_cfg = self.zone.domains.setdefault(norm_domain, DNSZoneDomainConfig())
        domain_cfg.txt_records[fqdn] = [dmarc_record]
        self._rebuild_index()
        return fqdn

    def set_spf_record(self, domain: str, spf_record: str) -> str:
        """Publish or update the SPF TXT record for a domain, preserving non-SPF TXT records."""
        norm_domain = normalize_fqdn(domain)
        domain_cfg = self.zone.domains.setdefault(norm_domain, DNSZoneDomainConfig())
        existing = [r for r in domain_cfg.txt_records.get(norm_domain, []) if not r.lower().startswith("v=spf1")]
        domain_cfg.txt_records[norm_domain] = [spf_record, *existing]
        self._rebuild_index()
        return norm_domain

    def export_bind_zone(self, domain: str = DEFAULT_DOMAIN) -> str:
        """Render standard BIND9 DNS zone file lines for a domain."""
        norm_domain = normalize_fqdn(domain)
        cfg = self.zone.domains.get(norm_domain)
        if cfg is None:
            return f"; No records configured for {norm_domain}\n"

        lines: list[str] = [
            f"; BIND Zone Export for {norm_domain} (stage: {self.zone.stage})",
            f"$ORIGIN {norm_domain}.",
            "$TTL 300",
            "",
        ]
        for ip in cfg.a_records:
            lines.append(f"@               300 IN A     {ip}")
        for ip6 in cfg.aaaa_records:
            lines.append(f"@               300 IN AAAA  {ip6}")
        for mx in cfg.mx_records:
            lines.append(f"@               300 IN MX    {mx.preference} {normalize_fqdn(mx.exchange)}.")
        for fqdn, records in sorted(cfg.txt_records.items()):
            owner = "@" if fqdn == norm_domain else fqdn.removesuffix(f".{norm_domain}")
            for txt in records:
                chunks = _split_txt_chunks(txt, 255)
                formatted = " ".join(f'"{chunk}"' for chunk in chunks)
                lines.append(f"{owner:<15} 300 IN TXT   {formatted}")
        return "\n".join(lines) + "\n"


def _split_txt_chunks(value: str, max_len: int = 255) -> Iterable[str]:
    """Split long DNS TXT strings (e.g. 2048-bit DKIM keys) into <=255-byte quoted segments."""
    if len(value) <= max_len:
        return [value]
    return [value[i : i + max_len] for i in range(0, len(value), max_len)]


def build_default_zones(dkim_public_b64: str) -> tuple[DNSZoneConfig, DNSZoneConfig]:
    """Build baseline monitoring (`p=none`) and enforced (`p=reject`) DNS zones."""
    dkim_fqdn = f"{DEFAULT_SELECTOR}._domainkey.{DEFAULT_DOMAIN}"
    dkim_txt = f"v=DKIM1; k=rsa; t=s; p={dkim_public_b64}"

    shared_domains = {
        DEFAULT_DOMAIN: DNSZoneDomainConfig(
            a_records=["198.51.100.10"],
            aaaa_records=["2001:db8:10::10"],
            mx_records=[MXRecord(preference=10, exchange=f"mx1.{DEFAULT_DOMAIN}")],
            txt_records={
                DEFAULT_DOMAIN: [
                    "v=spf1 ip4:198.51.100.10 ip4:198.51.100.64/28 ip6:2001:db8:10::/48 include:_spf.cloudmailer.example -all"
                ],
                dkim_fqdn: [dkim_txt],
                f"_dmarc.{DEFAULT_DOMAIN}": [
                    "v=DMARC1; p=none; sp=none; adkim=r; aspf=r; pct=100; fo=1; "
                    f"rua=mailto:dmarc-rua@{DEFAULT_DOMAIN}; ruf=mailto:dmarc-ruf@{DEFAULT_DOMAIN}"
                ],
            },
        ),
        f"mx1.{DEFAULT_DOMAIN}": DNSZoneDomainConfig(
            a_records=["198.51.100.10"],
            aaaa_records=["2001:db8:10::10"],
        ),
        "_spf.cloudmailer.example": DNSZoneDomainConfig(
            txt_records={
                "_spf.cloudmailer.example": ["v=spf1 ip4:198.51.100.128/28 -all"],
            }
        ),
        # Third-party legitimate sender (used for unaligned phishing / spoofing tests)
        "promo-mailer.example": DNSZoneDomainConfig(
            a_records=["203.0.113.55"],
            mx_records=[MXRecord(preference=10, exchange="mx.promo-mailer.example")],
            txt_records={
                "promo-mailer.example": ["v=spf1 ip4:203.0.113.55 -all"],
                "s1._domainkey.promo-mailer.example": [dkim_txt],
                "_dmarc.promo-mailer.example": ["v=DMARC1; p=reject; adkim=s; aspf=s; pct=100"],
            },
        ),
        # Subdomain of primary domain to test relaxed vs strict alignment
        f"billing.{DEFAULT_DOMAIN}": DNSZoneDomainConfig(
            a_records=["198.51.100.20"],
            txt_records={
                f"billing.{DEFAULT_DOMAIN}": ["v=spf1 ip4:198.51.100.20 -all"],
                f"bill2026._domainkey.billing.{DEFAULT_DOMAIN}": [dkim_txt],
            },
        ),
    }

    monitoring_zone = DNSZoneConfig(
        stage="monitoring",
        description="Initial DMARC p=none monitoring phase for collecting RUA/RUF alignment telemetry.",
        domains=shared_domains,
    )

    enforced_domains = {
        name: cfg.model_copy(deep=True) for name, cfg in shared_domains.items()
    }
    enforced_domains[DEFAULT_DOMAIN].txt_records[f"_dmarc.{DEFAULT_DOMAIN}"] = [
        "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; fo=1; "
        f"rua=mailto:dmarc-rua@{DEFAULT_DOMAIN}; ruf=mailto:dmarc-ruf@{DEFAULT_DOMAIN}"
    ]

    enforced_zone = DNSZoneConfig(
        stage="enforced",
        description="Enforced DMARC p=reject phase with strict DKIM and SPF alignment after validation.",
        domains=enforced_domains,
    )
    return monitoring_zone, enforced_zone


def load_resolver(stage: str = "enforced") -> LocalDNSResolver:
    """Load either the monitoring or enforced DNS zone from disk."""
    path = MONITORING_ZONE_PATH if stage == "monitoring" else ENFORCED_ZONE_PATH
    return LocalDNSResolver.from_yaml(path)
