"""Configuration models and workspace paths for the Email Authentication Gateway."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIGS_DIR = BASE_DIR / "configs"
KEYS_DIR = BASE_DIR / "keys"
SAMPLES_DIR = BASE_DIR / "samples"
REPORTS_DIR = BASE_DIR / "reports"

DEFAULT_DOMAIN = "securecorp.example"
DEFAULT_SELECTOR = "mail2026"
DEFAULT_AUTHORIZED_IP = "198.51.100.10"
DEFAULT_SPOOF_IP = "203.0.113.99"

MONITORING_ZONE_PATH = CONFIGS_DIR / "dns_zone_monitoring.yaml"
ENFORCED_ZONE_PATH = CONFIGS_DIR / "dns_zone_enforced.yaml"


class MXRecord(BaseModel):
    """DNS MX record representation."""

    preference: int = Field(ge=0, le=65535)
    exchange: str


class DNSZoneDomainConfig(BaseModel):
    """Authoritative DNS records for a single domain."""

    a_records: list[str] = Field(default_factory=list)
    aaaa_records: list[str] = Field(default_factory=list)
    mx_records: list[MXRecord] = Field(default_factory=list)
    txt_records: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Map from DNS FQDN (lowercase, no trailing dot) to TXT record strings.",
    )


class DNSZoneConfig(BaseModel):
    """Complete declarative DNS zone used by the authentication gateway."""

    stage: Literal["monitoring", "enforced", "custom"] = "enforced"
    description: str = ""
    domains: dict[str, DNSZoneDomainConfig] = Field(default_factory=dict)


class GatewayPolicySettings(BaseModel):
    """Runtime policy settings for the authentication gateway."""

    primary_domain: str = DEFAULT_DOMAIN
    dkim_selector: str = DEFAULT_SELECTOR
    dmarc_stage: Literal["monitoring", "enforced"] = "enforced"
    quarantine_score_threshold: int = 45
    reject_score_threshold: int = 75
