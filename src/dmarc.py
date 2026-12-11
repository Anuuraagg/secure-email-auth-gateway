"""RFC 7489 DMARC policy evaluator, alignment checker, and RUA XML generator."""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

from src.crypto_dkim import DKIMResult, parse_tag_list
from src.dns_resolver import LocalDNSResolver, normalize_fqdn
from src.spf import SPFResult

DMARCStatus = Literal["pass", "fail", "none", "permerror"]
DMARCPolicy = Literal["none", "quarantine", "reject"]
AlignmentMode = Literal["r", "s"]

# Common multi-label public suffixes for accurate organizational domain extraction
_TWO_LABEL_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.in", "org.in", "ac.in", "gov.in",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "com.sg", "com.mx",
}


class DMARCPolicyRecord(BaseModel):
    """Parsed `_dmarc.<domain>` DNS TXT record."""

    version: str = "DMARC1"
    p: DMARCPolicy = "none"
    sp: DMARCPolicy | None = None
    adkim: AlignmentMode = "r"
    aspf: AlignmentMode = "r"
    pct: int = Field(default=100, ge=0, le=100)
    fo: str = "0"
    rua: list[str] = Field(default_factory=list)
    ruf: list[str] = Field(default_factory=list)
    raw_record: str = ""


class DMARCResult(BaseModel):
    """Structured result of an RFC 7489 DMARC evaluation."""

    status: DMARCStatus = "none"
    from_domain: str = ""
    organizational_domain: str = ""
    policy_domain: str = ""
    policy_record: DMARCPolicyRecord | None = None
    spf_aligned: bool = False
    spf_alignment_detail: str = ""
    dkim_aligned: bool = False
    dkim_alignment_detail: str = ""
    effective_policy: DMARCPolicy = "none"
    applied_disposition: DMARCPolicy = "none"
    pct_sampled_in: bool = True
    explanation: str = ""


def get_organizational_domain(domain: str) -> str:
    """Return the RFC 7489 organizational domain for relaxed identifier alignment."""
    norm = normalize_fqdn(domain)
    labels = [lbl for lbl in norm.split(".") if lbl]
    if len(labels) <= 2:
        return norm
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_LABEL_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def domains_align(from_domain: str, auth_domain: str, mode: AlignmentMode) -> bool:
    """Check whether `auth_domain` aligns with `from_domain` under strict (`s`) or relaxed (`r`) mode."""
    f_norm = normalize_fqdn(from_domain)
    a_norm = normalize_fqdn(auth_domain)
    if not f_norm or not a_norm:
        return False
    if mode == "s":
        return f_norm == a_norm
    return get_organizational_domain(f_norm) == get_organizational_domain(a_norm)


def parse_dmarc_record(raw_txt: str) -> DMARCPolicyRecord:
    """Parse a DMARC TXT record string into a structured policy model."""
    tags = parse_tag_list(raw_txt)
    if tags.get("v") != "DMARC1":
        raise ValueError("DMARC record must start with v=DMARC1")

    p_raw = tags.get("p", "").lower()
    if p_raw not in ("none", "quarantine", "reject"):
        raise ValueError(f"Invalid DMARC p= policy '{p_raw}'")

    sp_raw = tags.get("sp", "").lower()
    sp_val: DMARCPolicy | None = sp_raw if sp_raw in ("none", "quarantine", "reject") else None

    adkim_raw = tags.get("adkim", "r").lower()
    adkim: AlignmentMode = "s" if adkim_raw == "s" else "r"

    aspf_raw = tags.get("aspf", "r").lower()
    aspf: AlignmentMode = "s" if aspf_raw == "s" else "r"

    pct_val = 100
    if "pct" in tags:
        try:
            pct_val = max(0, min(100, int(tags["pct"])))
        except ValueError as exc:
            raise ValueError(f"Invalid DMARC pct= value '{tags['pct']}'") from exc

    rua_list = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf_list = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]

    return DMARCPolicyRecord(
        p=p_raw,  # type: ignore[arg-type]
        sp=sp_val,
        adkim=adkim,
        aspf=aspf,
        pct=pct_val,
        fo=tags.get("fo", "0"),
        rua=rua_list,
        ruf=ruf_list,
        raw_record=raw_txt,
    )


def _deterministic_pct_sample(seed_text: str, pct: int) -> bool:
    if pct >= 100:
        return True
    if pct <= 0:
        return False
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:2], "big") % 100
    return bucket < pct


def evaluate_dmarc(
    from_domain: str,
    spf_result: SPFResult,
    dkim_result: DKIMResult,
    resolver: LocalDNSResolver,
    sample_seed: str = "",
) -> DMARCResult:
    """Evaluate DMARC policy and SPF/DKIM alignment per RFC 7489."""
    norm_from = normalize_fqdn(from_domain)
    if not norm_from:
        return DMARCResult(
            status="permerror",
            explanation="Missing or unparseable RFC 5322 From domain.",
        )

    org_domain = get_organizational_domain(norm_from)
    policy_domain = norm_from
    txt_records = resolver.resolve_txt(f"_dmarc.{norm_from}")
    dmarc_txts = [r for r in txt_records if r.upper().startswith("V=DMARC1")]

    if not dmarc_txts and org_domain != norm_from:
        policy_domain = org_domain
        txt_records = resolver.resolve_txt(f"_dmarc.{org_domain}")
        dmarc_txts = [r for r in txt_records if r.upper().startswith("V=DMARC1")]

    if not dmarc_txts:
        return DMARCResult(
            status="none",
            from_domain=norm_from,
            organizational_domain=org_domain,
            explanation=f"No DMARC record published at _dmarc.{norm_from} (or _dmarc.{org_domain}).",
        )

    if len(dmarc_txts) > 1:
        return DMARCResult(
            status="permerror",
            from_domain=norm_from,
            organizational_domain=org_domain,
            policy_domain=policy_domain,
            explanation=f"Multiple DMARC records found at _dmarc.{policy_domain}.",
        )

    try:
        policy = parse_dmarc_record(dmarc_txts[0])
    except ValueError as exc:
        return DMARCResult(
            status="permerror",
            from_domain=norm_from,
            organizational_domain=org_domain,
            policy_domain=policy_domain,
            explanation=f"Malformed DMARC record at _dmarc.{policy_domain}: {exc}",
        )

    is_subdomain = norm_from != org_domain
    effective_policy: DMARCPolicy = policy.sp if (is_subdomain and policy.sp is not None) else policy.p

    # 1. SPF Alignment
    spf_aligned = False
    if spf_result.status == "pass" and spf_result.domain:
        spf_aligned = domains_align(norm_from, spf_result.domain, policy.aspf)
        if spf_aligned:
            spf_detail = (
                f"ALIGNED ({'strict' if policy.aspf == 's' else 'relaxed'}): "
                f"SPF domain '{spf_result.domain}' passed and aligns with From '{norm_from}'."
            )
        else:
            spf_detail = (
                f"UNALIGNED ({'strict' if policy.aspf == 's' else 'relaxed'}): "
                f"SPF passed for '{spf_result.domain}', which does not align with From '{norm_from}'."
            )
    else:
        spf_detail = f"FAILED ALIGNMENT: SPF status is '{spf_result.status}' (requires 'pass' + aligned domain)."

    # 2. DKIM Alignment
    dkim_aligned = False
    aligned_dkim_domains = [
        d for d in dkim_result.passing_domains if domains_align(norm_from, d, policy.adkim)
    ]
    if aligned_dkim_domains:
        dkim_aligned = True
        dkim_detail = (
            f"ALIGNED ({'strict' if policy.adkim == 's' else 'relaxed'}): "
            f"DKIM verified for aligned domain(s) {', '.join(aligned_dkim_domains)}."
        )
    elif dkim_result.passing_domains:
        dkim_detail = (
            f"UNALIGNED ({'strict' if policy.adkim == 's' else 'relaxed'}): "
            f"DKIM passed for {', '.join(dkim_result.passing_domains)}, "
            f"which does not align with From '{norm_from}'."
        )
    else:
        dkim_detail = f"FAILED ALIGNMENT: DKIM status is '{dkim_result.status}' (requires verified signature + aligned d=)."

    if spf_aligned or dkim_aligned:
        return DMARCResult(
            status="pass",
            from_domain=norm_from,
            organizational_domain=org_domain,
            policy_domain=policy_domain,
            policy_record=policy,
            spf_aligned=spf_aligned,
            spf_alignment_detail=spf_detail,
            dkim_aligned=dkim_aligned,
            dkim_alignment_detail=dkim_detail,
            effective_policy=effective_policy,
            applied_disposition="none",
            pct_sampled_in=True,
            explanation="DMARC passed: at least one authentication mechanism (SPF or DKIM) passed with identifier alignment.",
        )

    sampled_in = _deterministic_pct_sample(sample_seed or f"{norm_from}:{spf_result.client_ip}", policy.pct)
    applied: DMARCPolicy = effective_policy if sampled_in else "none"
    if applied == "none":
        msg = (
            f"DMARC failed alignment (monitoring p={effective_policy}, pct={policy.pct}%): "
            "logged for RUA/RUF telemetry without blocking delivery."
        )
    else:
        msg = f"DMARC failed alignment: enforcing p={applied} disposition against unauthenticated/unaligned sender."

    return DMARCResult(
        status="fail",
        from_domain=norm_from,
        organizational_domain=org_domain,
        policy_domain=policy_domain,
        policy_record=policy,
        spf_aligned=False,
        spf_alignment_detail=spf_detail,
        dkim_aligned=False,
        dkim_alignment_detail=dkim_detail,
        effective_policy=effective_policy,
        applied_disposition=applied,
        pct_sampled_in=sampled_in,
        explanation=msg,
    )


def generate_dmarc_rua_xml(
    org_name: str,
    report_id: str,
    domain: str,
    policy: DMARCPolicyRecord,
    records: list[dict[str, str | int]],
) -> str:
    """Generate an RFC 7489 DMARC aggregate report (RUA) XML document."""
    root = ET.Element("feedback")
    meta = ET.SubElement(root, "report_metadata")
    ET.SubElement(meta, "org_name").text = org_name
    ET.SubElement(meta, "email").text = f"postmaster@{domain}"
    ET.SubElement(meta, "report_id").text = report_id
    now_ts = int(datetime.now(timezone.utc).timestamp())
    dr = ET.SubElement(meta, "date_range")
    ET.SubElement(dr, "begin").text = str(now_ts - 86400)
    ET.SubElement(dr, "end").text = str(now_ts)

    pol_el = ET.SubElement(root, "policy_published")
    ET.SubElement(pol_el, "domain").text = domain
    ET.SubElement(pol_el, "adkim").text = policy.adkim
    ET.SubElement(pol_el, "aspf").text = policy.aspf
    ET.SubElement(pol_el, "p").text = policy.p
    ET.SubElement(pol_el, "sp").text = policy.sp or policy.p
    ET.SubElement(pol_el, "pct").text = str(policy.pct)

    for rec in records:
        rec_el = ET.SubElement(root, "record")
        row = ET.SubElement(rec_el, "row")
        ET.SubElement(row, "source_ip").text = str(rec["source_ip"])
        ET.SubElement(row, "count").text = str(rec.get("count", 1))
        pe = ET.SubElement(row, "policy_evaluated")
        ET.SubElement(pe, "disposition").text = str(rec["disposition"])
        ET.SubElement(pe, "dkim").text = str(rec["dmarc_dkim"])
        ET.SubElement(pe, "spf").text = str(rec["dmarc_spf"])

        ids = ET.SubElement(rec_el, "identifiers")
        ET.SubElement(ids, "header_from").text = str(rec["header_from"])
        if rec.get("envelope_from"):
            ET.SubElement(ids, "envelope_from").text = str(rec["envelope_from"])

        auth_res = ET.SubElement(rec_el, "auth_results")
        if rec.get("dkim_domain"):
            dk = ET.SubElement(auth_res, "dkim")
            ET.SubElement(dk, "domain").text = str(rec["dkim_domain"])
            ET.SubElement(dk, "result").text = str(rec.get("dkim_raw", "none"))
            if rec.get("dkim_selector"):
                ET.SubElement(dk, "selector").text = str(rec["dkim_selector"])
        sp = ET.SubElement(auth_res, "spf")
        ET.SubElement(sp, "domain").text = str(rec.get("spf_domain", rec.get("envelope_from", domain)))
        ET.SubElement(sp, "result").text = str(rec.get("spf_raw", "none"))

    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
