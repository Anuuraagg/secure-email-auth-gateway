"""Unified Secure Email Authentication Gateway pipeline, scenario runner, and audit generator."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from src.config import (
    DEFAULT_AUTHORIZED_IP,
    DEFAULT_DOMAIN,
    DEFAULT_SELECTOR,
    DEFAULT_SPOOF_IP,
    ENFORCED_ZONE_PATH,
    KEYS_DIR,
    MONITORING_ZONE_PATH,
    REPORTS_DIR,
    SAMPLES_DIR,
)
from src.crypto_dkim import (
    DKIMResult,
    ensure_dkim_keypair,
    load_private_key_pem,
    sign_email,
    verify_dkim,
)
from src.dmarc import DMARCResult, evaluate_dmarc, generate_dmarc_rua_xml, parse_dmarc_record
from src.dns_resolver import LocalDNSResolver, build_default_zones, normalize_fqdn
from src.header_parser import ParsedEmailHeaders, parse_email_headers, summarize_upstream_auth
from src.spf import SPFResult, evaluate_spf


class GatewayAnalysisResult(BaseModel):
    """Complete authentication, alignment, risk, and disposition verdict for a message."""

    stage: str
    effective_client_ip: str = ""
    effective_mail_from: str = ""
    effective_mail_from_domain: str = ""
    headers: ParsedEmailHeaders
    spf: SPFResult
    dkim: DKIMResult
    dmarc: DMARCResult
    upstream_auth_summary: dict[str, dict[str, str]] = Field(default_factory=dict)
    authentication_results_header: str = ""
    gateway_action: Literal["ACCEPT", "QUARANTINE", "REJECT"] = "ACCEPT"
    risk_score: int = Field(default=0, ge=0, le=100)
    recommendations: list[str] = Field(default_factory=list)


def _extract_domain(addr: str) -> str:
    if "@" not in addr:
        return normalize_fqdn(addr)
    return normalize_fqdn(addr.rsplit("@", 1)[1].strip("<> "))


def _compute_risk_and_action(
    headers: ParsedEmailHeaders,
    spf: SPFResult,
    dkim: DKIMResult,
    dmarc: DMARCResult,
) -> tuple[int, Literal["ACCEPT", "QUARANTINE", "REJECT"], list[str]]:
    score = 0
    recs: list[str] = []

    if spf.status == "fail":
        score += 35
        recs.append("SPF hard-fail (-all): sender IP is explicitly unauthorized for the Return-Path domain.")
    elif spf.status == "softfail":
        score += 20
        recs.append("SPF softfail (~all): sender IP is not listed; consider tightening to -all after audit.")
    elif spf.status in ("none", "neutral"):
        score += 15
        recs.append("SPF did not pass (none/neutral): publish or verify authorized sending IPs.")
    elif spf.status == "permerror":
        score += 20
        recs.append("SPF permerror: inspect DNS TXT syntax and 10-lookup limit.")

    if dkim.status == "fail":
        score += 40
        recs.append("DKIM cryptographic verification failed: body or signed headers were tampered or key is invalid.")
    elif dkim.status == "none":
        score += 15
        recs.append("Message lacks a DKIM-Signature header.")
    elif dkim.status == "neutral":
        score += 5
        recs.append("Headers-only input: DKIM header signature verified, supply full body to verify bh=.")

    if dmarc.status == "fail":
        score += 35
        if dmarc.applied_disposition == "reject":
            recs.append("DMARC policy enforced (p=reject): reject unaligned/unauthenticated message.")
        elif dmarc.applied_disposition == "quarantine":
            recs.append("DMARC policy enforced (p=quarantine): route message to quarantine/junk folder.")
        else:
            recs.append(
                "DMARC failed alignment while policy is in monitoring mode (p=none): "
                "investigate RUA/RUF reports before moving to p=quarantine/p=reject."
            )
    elif dmarc.status == "none":
        score += 10
        recs.append("No DMARC record published for sender domain; attackers can spoof the From header.")

    if headers.anomalies:
        score += min(25, 10 * len(headers.anomalies))
        recs.extend(headers.anomalies)

    score = max(0, min(100, score))

    # Gateway disposition honors DMARC applied disposition first, then anomaly/crypto safeguards
    if dmarc.status == "fail" and dmarc.applied_disposition == "reject":
        action: Literal["ACCEPT", "QUARANTINE", "REJECT"] = "REJECT"
    elif dmarc.status == "fail" and dmarc.applied_disposition == "quarantine":
        action = "QUARANTINE"
    elif dkim.status == "fail" and spf.status == "fail":
        action = "REJECT" if score >= 75 else "QUARANTINE"
    elif any("Multiple From headers" in a for a in headers.anomalies):
        action = "REJECT"
    elif score >= 75 and dmarc.effective_policy != "none":
        action = "REJECT"
    elif score >= 45 and dmarc.effective_policy != "none":
        action = "QUARANTINE"
    else:
        action = "ACCEPT"

    if not recs:
        recs.append("All authentication checks and identifier alignment passed; safe to deliver.")

    return score, action, recs


def analyze_email(
    raw_email: str,
    resolver: LocalDNSResolver,
    client_ip: str | None = None,
    mail_from: str | None = None,
    gateway_authserv_id: str = f"mx-gw.{DEFAULT_DOMAIN}",
) -> GatewayAnalysisResult:
    """Run full SPF, DKIM, DMARC, and header anomaly inspection on a raw email or headers."""
    headers = parse_email_headers(raw_email)
    eff_ip = (client_ip or headers.inferred_client_ip or "").strip()
    eff_mail_from = (mail_from or headers.return_path or (headers.from_addresses[0] if headers.from_addresses else "")).strip()
    eff_mail_from_domain = _extract_domain(eff_mail_from)

    if eff_ip and eff_mail_from_domain:
        spf_res = evaluate_spf(eff_ip, eff_mail_from_domain, resolver)
    else:
        spf_res = SPFResult(
            status="none",
            domain=eff_mail_from_domain,
            client_ip=eff_ip,
            explanation=(
                "SPF evaluation skipped locally: provide Client IP or include a Received header with sender IP."
            ),
        )

    dkim_res = verify_dkim(raw_email, resolver)
    dmarc_res = evaluate_dmarc(
        from_domain=headers.from_domain,
        spf_result=spf_res,
        dkim_result=dkim_res,
        resolver=resolver,
        sample_seed=headers.message_id or raw_email[:128],
    )

    upstream_summary = summarize_upstream_auth(headers)
    risk_score, action, recommendations = _compute_risk_and_action(headers, spf_res, dkim_res, dmarc_res)

    dkim_domains = ", ".join(dkim_res.passing_domains) if dkim_res.passing_domains else "none"
    auth_header = (
        f"Authentication-Results: {gateway_authserv_id}; "
        f"spf={spf_res.status} smtp.mailfrom={eff_mail_from or 'unknown'} smtp.client-ip={eff_ip or 'unknown'}; "
        f"dkim={dkim_res.status} header.d={dkim_domains}; "
        f"dmarc={dmarc_res.status} (p={dmarc_res.effective_policy} dis={dmarc_res.applied_disposition}) "
        f"header.from={headers.from_domain or 'unknown'}"
    )

    return GatewayAnalysisResult(
        stage=resolver.zone.stage,
        effective_client_ip=eff_ip,
        effective_mail_from=eff_mail_from,
        effective_mail_from_domain=eff_mail_from_domain,
        headers=headers,
        spf=spf_res,
        dkim=dkim_res,
        dmarc=dmarc_res,
        upstream_auth_summary=upstream_summary,
        authentication_results_header=auth_header,
        gateway_action=action,
        risk_score=risk_score,
        recommendations=recommendations,
    )


def _create_sample_emails(private_pem_path: Path, samples_dir: Path) -> dict[str, Path]:
    """Create and save realistic legitimate, spoofed, tampered, and headers-only sample files."""
    samples_dir.mkdir(parents=True, exist_ok=True)
    priv_key = load_private_key_pem(private_pem_path.read_text(encoding="utf-8"))

    # 1. Legitimate signed outgoing email
    legit_unsigned = (
        f"From: Security Operations <security@{DEFAULT_DOMAIN}>\r\n"
        f"To: Alice <alice@partner.example>\r\n"
        f"Subject: Quarterly Security Patch Window\r\n"
        f"Date: Wed, 09 Dec 2026 10:00:00 +0000\r\n"
        f"Message-ID: <sec-20261209-01@{DEFAULT_DOMAIN}>\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"Hello Alice,\r\n"
        f"Please note our scheduled maintenance window is Saturday 02:00 UTC.\r\n"
        f"Regards,\r\n"
        f"SecureCorp SecOps\r\n"
    )
    legit_signed = (
        f"Return-Path: <bounce@{DEFAULT_DOMAIN}>\r\n"
        f"Received: from mail1.{DEFAULT_DOMAIN} (mail1.{DEFAULT_DOMAIN} [{DEFAULT_AUTHORIZED_IP}])\r\n"
        f"\tby mx-gw.{DEFAULT_DOMAIN} with ESMTPS; Wed, 09 Dec 2026 10:00:02 +0000\r\n"
        + sign_email(
            legit_unsigned,
            domain=DEFAULT_DOMAIN,
            selector=DEFAULT_SELECTOR,
            private_key=priv_key,
            timestamp=1765274400,
        )
    )

    # 2. Direct Spoof / SPF Hard-Fail + No DKIM
    spoof_spf_fail = (
        f"Return-Path: <ceo@{DEFAULT_DOMAIN}>\r\n"
        f"Received: from unknown-vps.attacker.example ([{DEFAULT_SPOOF_IP}])\r\n"
        f"\tby mx-gw.{DEFAULT_DOMAIN} with ESMTP; Wed, 09 Dec 2026 10:15:00 +0000\r\n"
        f"From: Chief Executive <ceo@{DEFAULT_DOMAIN}>\r\n"
        f"To: Finance Team <finance@{DEFAULT_DOMAIN}>\r\n"
        f"Subject: URGENT Wire Transfer Needed Today\r\n"
        f"Date: Wed, 09 Dec 2026 10:15:00 +0000\r\n"
        f"Message-ID: <spoof-02@attacker.example>\r\n"
        f"\r\n"
        f"Please process an urgent wire transfer of $48,500 to our new vendor account immediately.\r\n"
    )

    # 3. DKIM Body Tampering in Transit
    tampered_signed = sign_email(
        (
            f"From: Billing Desk <billing@{DEFAULT_DOMAIN}>\r\n"
            f"To: Vendor AP <ap@supplier.example>\r\n"
            f"Subject: Updated Invoice Settlement Details\r\n"
            f"Date: Wed, 09 Dec 2026 10:30:00 +0000\r\n"
            f"Message-ID: <inv-20261209-03@{DEFAULT_DOMAIN}>\r\n"
            f"\r\n"
            f"Please remit payment to SecureCorp Account #1000-2000-3000.\r\n"
        ),
        domain=DEFAULT_DOMAIN,
        selector=DEFAULT_SELECTOR,
        private_key=priv_key,
        timestamp=1765276200,
    )
    tampered_email = (
        f"Return-Path: <billing@{DEFAULT_DOMAIN}>\r\n"
        f"Received: from relay.compromised.example ([{DEFAULT_SPOOF_IP}])\r\n"
        f"\tby mx-gw.{DEFAULT_DOMAIN} with ESMTP; Wed, 09 Dec 2026 10:31:00 +0000\r\n"
        + tampered_signed.replace("1000-2000-3000", "9999-8888-ATTACKER")
    )

    # 4. Unaligned Phishing (Attacker passes SPF + DKIM for promo-mailer.example, spoofs From: securecorp.example)
    unaligned_inner = sign_email(
        (
            f"From: SecureCorp IT Helpdesk <support@{DEFAULT_DOMAIN}>\r\n"
            f"To: Employee <user@{DEFAULT_DOMAIN}>\r\n"
            f"Subject: Mandatory Password Reset Required\r\n"
            f"Date: Wed, 09 Dec 2026 10:45:00 +0000\r\n"
            f"Message-ID: <phish-04@promo-mailer.example>\r\n"
            f"\r\n"
            f"Your corporate password expires in 2 hours. Click https://login.promo-mailer.example/reset\r\n"
        ),
        domain="promo-mailer.example",
        selector="s1",
        private_key=priv_key,
        timestamp=1765277100,
    )
    unaligned_phish = (
        "Return-Path: <bounce@promo-mailer.example>\r\n"
        "Received: from mail.promo-mailer.example ([203.0.113.55])\r\n"
        f"\tby mx-gw.{DEFAULT_DOMAIN} with ESMTPS; Wed, 09 Dec 2026 10:45:05 +0000\r\n"
        + unaligned_inner
    )

    # 5. Headers-Only SOC Capture (with real DKIM-Signature + Authentication-Results + Received chain)
    headers_only_dkim = sign_email(
        (
            f"From: Security Operations <security@{DEFAULT_DOMAIN}>\r\n"
            f"To: SOC Analyst <soc-analyst@{DEFAULT_DOMAIN}>\r\n"
            f"Subject: Daily Threat Intelligence Digest\r\n"
            f"Date: Wed, 09 Dec 2026 11:00:00 +0000\r\n"
            f"Message-ID: <digest-05@{DEFAULT_DOMAIN}>\r\n"
            f"\r\n"
            f"Daily IOC summary attached.\r\n"
        ),
        domain=DEFAULT_DOMAIN,
        selector=DEFAULT_SELECTOR,
        private_key=priv_key,
        timestamp=1765278000,
    ).split("\r\n\r\n", 1)[0]
    headers_only_sample = (
        f"Delivered-To: soc-analyst@{DEFAULT_DOMAIN}\r\n"
        f"Received: by mx-internal.{DEFAULT_DOMAIN} with SMTP id abc123; Wed, 09 Dec 2026 11:00:05 +0000\r\n"
        f"Authentication-Results: mx-gw.{DEFAULT_DOMAIN};\r\n"
        f"\tspf=pass (sender IP is {DEFAULT_AUTHORIZED_IP}) smtp.mailfrom=bounce@{DEFAULT_DOMAIN};\r\n"
        f"\tdkim=pass header.d={DEFAULT_DOMAIN} header.s={DEFAULT_SELECTOR};\r\n"
        f"\tdmarc=pass (p=reject sp=reject) header.from={DEFAULT_DOMAIN}\r\n"
        f"Received-SPF: pass ({DEFAULT_DOMAIN}: domain of bounce@{DEFAULT_DOMAIN} designates {DEFAULT_AUTHORIZED_IP} as permitted sender)\r\n"
        f"Return-Path: <bounce@{DEFAULT_DOMAIN}>\r\n"
        f"Received: from mail1.{DEFAULT_DOMAIN} ([{DEFAULT_AUTHORIZED_IP}])\r\n"
        f"\tby mx-gw.{DEFAULT_DOMAIN} with ESMTPS; Wed, 09 Dec 2026 11:00:02 +0000\r\n"
        + headers_only_dkim
        + "\r\n"
    )

    files = {
        "legitimate_signed": samples_dir / "01_legitimate_signed.eml",
        "spoofed_spf_fail": samples_dir / "02_spoofed_spf_fail.eml",
        "tampered_body_dkim": samples_dir / "03_tampered_body_dkim.eml",
        "unaligned_phish": samples_dir / "04_unaligned_phish.eml",
        "external_headers_only": samples_dir / "05_external_headers.txt",
    }
    for key, path in files.items():
        content = {
            "legitimate_signed": legit_signed,
            "spoofed_spf_fail": spoof_spf_fail,
            "tampered_body_dkim": tampered_email,
            "unaligned_phish": unaligned_phish,
            "external_headers_only": headers_only_sample,
        }[key]
        with path.open("w", encoding="utf-8", newline="") as fh:
            fh.write(content)
    return files


def setup_gateway(force_keygen: bool = False) -> dict[str, Any]:
    """Initialize keys, DNS zones (monitoring & enforced), sample emails, and audit reports."""
    priv_path, pub_path, priv_key, dkim_p_b64 = ensure_dkim_keypair(
        KEYS_DIR, DEFAULT_SELECTOR, bits=2048, force=force_keygen
    )

    monitoring_zone, enforced_zone = build_default_zones(dkim_p_b64)
    monitoring_resolver = LocalDNSResolver(monitoring_zone)
    enforced_resolver = LocalDNSResolver(enforced_zone)
    monitoring_resolver.to_yaml(MONITORING_ZONE_PATH)
    enforced_resolver.to_yaml(ENFORCED_ZONE_PATH)

    sample_files = _create_sample_emails(priv_path, SAMPLES_DIR)

    scenario_results: dict[str, dict[str, Any]] = {"monitoring": {}, "enforced": {}}
    rua_records: list[dict[str, str | int]] = []

    for name, path in sample_files.items():
        with path.open("r", encoding="utf-8", newline="") as fh:
            raw_text = fh.read()
        mon_res = analyze_email(raw_text, monitoring_resolver)
        enf_res = analyze_email(raw_text, enforced_resolver)

        scenario_results["monitoring"][name] = {
            "file": str(path.name),
            "spf": mon_res.spf.status,
            "dkim": mon_res.dkim.status,
            "dmarc": mon_res.dmarc.status,
            "disposition": mon_res.dmarc.applied_disposition,
            "gateway_action": mon_res.gateway_action,
            "risk_score": mon_res.risk_score,
        }
        scenario_results["enforced"][name] = {
            "file": str(path.name),
            "spf": enf_res.spf.status,
            "dkim": enf_res.dkim.status,
            "dmarc": enf_res.dmarc.status,
            "disposition": enf_res.dmarc.applied_disposition,
            "gateway_action": enf_res.gateway_action,
            "risk_score": enf_res.risk_score,
        }

        if name != "external_headers_only":
            rua_records.append(
                {
                    "source_ip": mon_res.effective_client_ip or "0.0.0.0",
                    "count": 1,
                    "disposition": mon_res.dmarc.applied_disposition,
                    "dmarc_dkim": "pass" if mon_res.dmarc.dkim_aligned else "fail",
                    "dmarc_spf": "pass" if mon_res.dmarc.spf_aligned else "fail",
                    "header_from": mon_res.headers.from_domain or DEFAULT_DOMAIN,
                    "envelope_from": mon_res.effective_mail_from_domain or DEFAULT_DOMAIN,
                    "dkim_domain": (
                        mon_res.dkim.signatures[0].domain
                        if mon_res.dkim.signatures
                        else DEFAULT_DOMAIN
                    ),
                    "dkim_selector": (
                        mon_res.dkim.signatures[0].selector
                        if mon_res.dkim.signatures
                        else ""
                    ),
                    "dkim_raw": mon_res.dkim.status,
                    "spf_domain": mon_res.effective_mail_from_domain or DEFAULT_DOMAIN,
                    "spf_raw": mon_res.spf.status,
                }
            )

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    mon_dmarc_txt = monitoring_resolver.resolve_txt(f"_dmarc.{DEFAULT_DOMAIN}")[0]
    rua_xml = generate_dmarc_rua_xml(
        org_name="SecureCorp Mail Gateway",
        report_id="20261209-monitoring-001",
        domain=DEFAULT_DOMAIN,
        policy=parse_dmarc_record(mon_dmarc_txt),
        records=rua_records,
    )
    rua_path = REPORTS_DIR / "dmarc_aggregate_report.xml"
    rua_path.write_text(rua_xml, encoding="utf-8")

    summary_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domain": DEFAULT_DOMAIN,
        "dkim_selector": DEFAULT_SELECTOR,
        "dkim_key_bits": priv_key.key_bits,
        "dkim_dns_fqdn": f"{DEFAULT_SELECTOR}._domainkey.{DEFAULT_DOMAIN}",
        "spf_record": enforced_resolver.resolve_txt(DEFAULT_DOMAIN)[0],
        "dmarc_monitoring_record": monitoring_resolver.resolve_txt(f"_dmarc.{DEFAULT_DOMAIN}")[0],
        "dmarc_enforced_record": enforced_resolver.resolve_txt(f"_dmarc.{DEFAULT_DOMAIN}")[0],
        "scenarios": scenario_results,
    }
    json_path = REPORTS_DIR / "verification_results.json"
    json_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    audit_md = _render_audit_markdown(
        summary_payload=summary_payload,
        bind_zone=enforced_resolver.export_bind_zone(DEFAULT_DOMAIN),
    )
    audit_path = REPORTS_DIR / "gateway_audit.md"
    audit_path.write_text(audit_md, encoding="utf-8")

    return {
        "private_key": str(priv_path),
        "public_key": str(pub_path),
        "monitoring_zone": str(MONITORING_ZONE_PATH),
        "enforced_zone": str(ENFORCED_ZONE_PATH),
        "rua_report": str(rua_path),
        "verification_json": str(json_path),
        "audit_md": str(audit_path),
        "scenarios": scenario_results,
    }


def _render_audit_markdown(summary_payload: dict[str, Any], bind_zone: str) -> str:
    mon = summary_payload["scenarios"]["monitoring"]
    enf = summary_payload["scenarios"]["enforced"]

    lines = [
        "# Secure Email Authentication Gateway — Deployment & Verification Audit",
        "",
        f"- **Domain**: `{summary_payload['domain']}`",
        f"- **DKIM Selector & Key**: `{summary_payload['dkim_selector']}` (RSA-{summary_payload['dkim_key_bits']}, SHA-256)",
        f"- **Generated At**: `{summary_payload['generated_at']}`",
        "",
        "## 1. Published DNS Authentication Records",
        "",
        f"- **SPF**: `{summary_payload['spf_record']}`",
        f"- **DMARC (Monitoring Phase)**: `{summary_payload['dmarc_monitoring_record']}`",
        f"- **DMARC (Enforced Phase)**: `{summary_payload['dmarc_enforced_record']}`",
        "",
        "### BIND9 Zone Export (Enforced Stage)",
        "",
        "```zone",
        bind_zone.strip(),
        "```",
        "",
        "## 2. Staged Rollout Verification (`p=none` Monitoring vs `p=reject` Enforced)",
        "",
        "| Scenario | SPF | DKIM | DMARC | Monitoring (`p=none`) Action | Enforced (`p=reject`) Action | Risk Score |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in mon:
        m = mon[name]
        e = enf[name]
        lines.append(
            f"| `{name}` | `{e['spf']}` | `{e['dkim']}` | `{e['dmarc']}` | "
            f"`{m['gateway_action']}` (`dis={m['disposition']}`) | "
            f"`{e['gateway_action']}` (`dis={e['disposition']}`) | **{e['risk_score']}/100** |"
        )

    lines.extend(
        [
            "",
            "## 3. Defense-in-Depth Protocol Interplay",
            "",
            "1. **SPF (Path Authorization)**: Blocks unauthorized IP `203.0.113.99` in `02_spoofed_spf_fail.eml`, "
            "while permitting authorized relays (`198.51.100.10`, `198.51.100.64/28`, `2001:db8:10::/48`, and `include:_spf.cloudmailer.example`).",
            "2. **DKIM (Cryptographic Integrity)**: Detects mid-transit wire-account tampering in `03_tampered_body_dkim.eml` "
            "via SHA-256 body hash (`bh=`) mismatch and RSA-2048 signature verification (`b=`).",
            "3. **DMARC (Identifier Alignment + Enforcement)**: Stops lookalike phishing in `04_unaligned_phish.eml` where "
            "the attacker passed SPF and DKIM for `promo-mailer.example` while forging `From: support@securecorp.example`. "
            "During monitoring (`p=none`), violations are logged to `dmarc_aggregate_report.xml`; once alignment is confirmed, "
            "switching to `p=reject; adkim=s; aspf=s` drops spoofed mail at the gateway.",
            "",
        ]
    )
    return "\n".join(lines)
