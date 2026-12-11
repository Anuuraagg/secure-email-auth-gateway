"""RFC 5322 email header parser, Received hop extractor, and Authentication-Results parser."""

from __future__ import annotations

import ipaddress
import re
from email.utils import getaddresses
from typing import Any

from pydantic import BaseModel, Field

from src.crypto_dkim import split_raw_email
from src.dns_resolver import normalize_fqdn


class ReceivedHop(BaseModel):
    """Parsed `Received:` header hop."""

    hop_index: int
    from_host: str | None = None
    by_host: str | None = None
    client_ip: str | None = None
    raw: str


class UpstreamAuthMethod(BaseModel):
    """Single method result extracted from an `Authentication-Results` header."""

    method: str
    result: str
    details: dict[str, str] = Field(default_factory=dict)


class ParsedEmailHeaders(BaseModel):
    """Structured security summary of raw RFC 5322 email headers."""

    from_addresses: list[str] = Field(default_factory=list)
    from_display_names: list[str] = Field(default_factory=list)
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    subject: str = ""
    to: str = ""
    date: str = ""
    message_id: str = ""
    body_present: bool = False
    header_count: int = 0
    received_hops: list[ReceivedHop] = Field(default_factory=list)
    inferred_client_ip: str | None = None
    upstream_auth_results: list[UpstreamAuthMethod] = Field(default_factory=list)
    received_spf_headers: list[str] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)


_IP_BRACKET_RE = re.compile(
    r"\[(?:IPv6:)?([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\]"
)
_BARE_IPV4_RE = re.compile(r"\b([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b")


def _extract_email_domain(addr: str) -> str:
    if "@" not in addr:
        return ""
    return normalize_fqdn(addr.rsplit("@", 1)[1].strip("<> "))


def _is_valid_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified)
    except ValueError:
        return False


def _is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def _unfold_value(raw_header_line: str) -> str:
    _, _, val = raw_header_line.partition(":")
    return re.sub(r"\r?\n[ \t]+", " ", val).strip()


def _parse_received_hop(idx: int, raw_line: str) -> ReceivedHop:
    val = _unfold_value(raw_line)
    from_match = re.search(r"\bfrom\s+([^\s(]+)", val, re.IGNORECASE)
    by_match = re.search(r"\bby\s+([^\s(]+)", val, re.IGNORECASE)

    candidate_ip: str | None = None
    for m in _IP_BRACKET_RE.finditer(val):
        cand = m.group(1)
        if _is_valid_ip(cand):
            candidate_ip = cand
            break
    if candidate_ip is None:
        for m in _BARE_IPV4_RE.finditer(val):
            cand = m.group(1)
            if _is_valid_ip(cand):
                candidate_ip = cand
                break

    return ReceivedHop(
        hop_index=idx,
        from_host=from_match.group(1) if from_match else None,
        by_host=by_match.group(1) if by_match else None,
        client_ip=candidate_ip,
        raw=val,
    )


def _parse_auth_results_header(raw_line: str) -> list[UpstreamAuthMethod]:
    val = _unfold_value(raw_line)
    if ";" not in val:
        return []
    parts = [p.strip() for p in val.split(";")[1:] if p.strip()]
    parsed: list[UpstreamAuthMethod] = []
    for part in parts:
        tokens = part.split()
        if not tokens or "=" not in tokens[0]:
            continue
        method, result = tokens[0].split("=", 1)
        details: dict[str, str] = {}
        for tok in tokens[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                details[k.strip()] = v.strip()
        parsed.append(
            UpstreamAuthMethod(
                method=method.strip().lower(),
                result=result.strip().lower(),
                details=details,
            )
        )
    return parsed


def parse_email_headers(raw_email: str) -> ParsedEmailHeaders:
    """Parse raw RFC 5322 email headers into structured authentication metadata."""
    headers, _, body_present = split_raw_email(raw_email)

    header_map: dict[str, list[str]] = {}
    for name, raw_line in headers:
        header_map.setdefault(name.lower(), []).append(raw_line)

    from_raw_vals = [_unfold_value(h) for h in header_map.get("from", [])]
    parsed_from = getaddresses(from_raw_vals)
    from_addrs = [addr for _, addr in parsed_from if addr]
    from_names = [disp for disp, addr in parsed_from if disp and addr]
    from_domains = [_extract_email_domain(a) for a in from_addrs if _extract_email_domain(a)]
    primary_from_domain = from_domains[0] if from_domains else ""

    rp_vals = [_unfold_value(h) for h in header_map.get("return-path", [])]
    rp_parsed = getaddresses(rp_vals)
    return_path = rp_parsed[0][1] if rp_parsed and rp_parsed[0][1] else (rp_vals[0].strip("<> ") if rp_vals else "")
    rp_domain = _extract_email_domain(return_path)

    rt_vals = [_unfold_value(h) for h in header_map.get("reply-to", [])]
    rt_parsed = getaddresses(rt_vals)
    reply_to = rt_parsed[0][1] if rt_parsed and rt_parsed[0][1] else ""
    reply_to_domain = _extract_email_domain(reply_to)

    received_hops = [
        _parse_received_hop(idx + 1, line)
        for idx, line in enumerate(header_map.get("received", []))
    ]
    # Earliest external IP is typically at the bottom-most Received hop
    inferred_ip: str | None = None
    for hop in reversed(received_hops):
        if hop.client_ip and _is_valid_public_ip(hop.client_ip):
            inferred_ip = hop.client_ip
            break
    if inferred_ip is None:
        for hop in reversed(received_hops):
            if hop.client_ip:
                inferred_ip = hop.client_ip
                break

    upstream_auth: list[UpstreamAuthMethod] = []
    for line in header_map.get("authentication-results", []):
        upstream_auth.extend(_parse_auth_results_header(line))

    received_spf = [_unfold_value(h) for h in header_map.get("received-spf", [])]

    anomalies: list[str] = []
    if len(header_map.get("from", [])) > 1 or len(from_addrs) > 1:
        anomalies.append(
            f"Multiple From headers/addresses detected ({', '.join(from_addrs)}): potential RFC 5322 spoofing vector."
        )
    if not primary_from_domain:
        anomalies.append("Missing or unparseable From: header domain.")
    if reply_to_domain and primary_from_domain and reply_to_domain != primary_from_domain:
        anomalies.append(
            f"Reply-To domain '{reply_to_domain}' differs from From domain '{primary_from_domain}'."
        )
    for disp, addr in parsed_from:
        if "@" in disp and _extract_email_domain(disp) != _extract_email_domain(addr):
            anomalies.append(
                f"Display-name spoofing indicator: display name '{disp}' embeds a different domain than '{addr}'."
            )

    def _first_val(key: str) -> str:
        vals = header_map.get(key, [])
        return _unfold_value(vals[0]) if vals else ""

    return ParsedEmailHeaders(
        from_addresses=from_addrs,
        from_display_names=from_names,
        from_domain=primary_from_domain,
        return_path=return_path,
        return_path_domain=rp_domain,
        reply_to=reply_to,
        reply_to_domain=reply_to_domain,
        subject=_first_val("subject"),
        to=_first_val("to"),
        date=_first_val("date"),
        message_id=_first_val("message-id"),
        body_present=body_present,
        header_count=len(headers),
        received_hops=received_hops,
        inferred_client_ip=inferred_ip,
        upstream_auth_results=upstream_auth,
        received_spf_headers=received_spf,
        anomalies=anomalies,
    )


def summarize_upstream_auth(parsed: ParsedEmailHeaders) -> dict[str, Any]:
    """Summarize upstream `Authentication-Results` verdicts by protocol."""
    summary: dict[str, dict[str, str]] = {}
    for item in parsed.upstream_auth_results:
        summary[item.method] = {"result": item.result, **item.details}
    return summary
