"""RFC 7208 Sender Policy Framework (SPF) evaluator."""

from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, Field

from src.dns_resolver import LocalDNSResolver, normalize_fqdn

SPFStatus = Literal["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"]

_QUALIFIER_MAP: dict[str, SPFStatus] = {
    "+": "pass",
    "-": "fail",
    "~": "softfail",
    "?": "neutral",
}

MAX_DNS_LOOKUPS = 10


class SPFResult(BaseModel):
    """Structured result of an RFC 7208 SPF evaluation."""

    status: SPFStatus = "none"
    domain: str = ""
    client_ip: str = ""
    spf_record: str | None = None
    matched_mechanism: str | None = None
    dns_lookups_used: int = 0
    trace: list[str] = Field(default_factory=list)
    explanation: str = ""


def _parse_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return None


def _match_ip_cidr(
    client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    candidate_ip: str,
    prefix_len: int | None,
) -> bool:
    addr = _parse_ip(candidate_ip)
    if addr is None or addr.version != client_ip.version:
        return False
    max_prefix = 32 if addr.version == 4 else 128
    plen = max_prefix if prefix_len is None else prefix_len
    if plen < 0 or plen > max_prefix:
        return False
    net = ipaddress.ip_network(f"{addr}/{plen}", strict=False)
    return client_ip in net


def _split_domain_and_cidr(spec: str, default_domain: str) -> tuple[str, int | None, int | None]:
    """Parse `[:domain][/v4len[/v6len]]` suffix for `a` and `mx` mechanisms."""
    domain = default_domain
    v4_len: int | None = None
    v6_len: int | None = None

    rest = spec
    if rest.startswith(":"):
        rest = rest[1:]
        if "/" in rest:
            dom_part, cidr_part = rest.split("/", 1)
            domain = normalize_fqdn(dom_part) or default_domain
        else:
            domain = normalize_fqdn(rest) or default_domain
            cidr_part = ""
    elif rest.startswith("/"):
        cidr_part = rest[1:]
    else:
        cidr_part = ""

    if cidr_part:
        parts = cidr_part.split("/")
        if parts[0]:
            v4_len = int(parts[0])
        if len(parts) > 1 and parts[1]:
            v6_len = int(parts[1])
    return domain, v4_len, v6_len


def evaluate_spf(
    client_ip: str,
    domain: str,
    resolver: LocalDNSResolver,
) -> SPFResult:
    """Evaluate SPF authorization for `(client_ip, domain)` per RFC 7208."""
    norm_domain = normalize_fqdn(domain)
    parsed_ip = _parse_ip(client_ip)
    if not norm_domain:
        return SPFResult(
            status="none",
            domain=norm_domain,
            client_ip=client_ip,
            explanation="Empty sender domain; cannot evaluate SPF.",
        )
    if parsed_ip is None:
        return SPFResult(
            status="permerror",
            domain=norm_domain,
            client_ip=client_ip,
            explanation=f"Invalid client IP address '{client_ip}'.",
        )

    state = {"lookups": 0}
    trace: list[str] = []
    visited: set[str] = set()

    status, matched, top_record, msg = _eval_domain(
        target_domain=norm_domain,
        client_ip=parsed_ip,
        resolver=resolver,
        state=state,
        trace=trace,
        visited=visited,
    )
    return SPFResult(
        status=status,
        domain=norm_domain,
        client_ip=str(parsed_ip),
        spf_record=top_record,
        matched_mechanism=matched,
        dns_lookups_used=state["lookups"],
        trace=trace,
        explanation=msg,
    )


def _eval_domain(
    target_domain: str,
    client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    resolver: LocalDNSResolver,
    state: dict[str, int],
    trace: list[str],
    visited: set[str],
) -> tuple[SPFStatus, str | None, str | None, str]:
    if target_domain in visited:
        trace.append(f"[PERMERROR] Circular SPF reference detected at {target_domain}")
        return "permerror", None, None, f"Circular SPF include/redirect loop for {target_domain}."
    visited.add(target_domain)

    txt_records = resolver.resolve_txt(target_domain)
    spf_records = [r for r in txt_records if r.lower() == "v=spf1" or r.lower().startswith("v=spf1 ")]
    if not spf_records:
        trace.append(f"[NONE] {target_domain}: no v=spf1 TXT record found")
        return "none", None, None, f"No SPF record published for {target_domain}."
    if len(spf_records) > 1:
        trace.append(f"[PERMERROR] {target_domain}: multiple v=spf1 records published ({len(spf_records)})")
        return "permerror", None, spf_records[0], f"Multiple v=spf1 TXT records found for {target_domain}."

    spf_record = spf_records[0]
    trace.append(f"[DNS] {target_domain} -> \"{spf_record}\"")
    tokens = spf_record.split()[1:]
    redirect_target: str | None = None

    for token in tokens:
        lower_tok = token.lower()
        if lower_tok.startswith("redirect="):
            redirect_target = normalize_fqdn(token.split("=", 1)[1])
            continue
        if lower_tok.startswith("exp="):
            continue

        qualifier = "+"
        mech_body = token
        if token[0] in _QUALIFIER_MAP:
            qualifier = token[0]
            mech_body = token[1:]

        expected_status = _QUALIFIER_MAP[qualifier]
        mech_lower = mech_body.lower()

        if mech_lower == "all":
            trace.append(f"[MATCH] {target_domain}: '{token}' -> {expected_status}")
            return (
                expected_status,
                token,
                spf_record,
                f"Matched '{token}' in {target_domain} SPF record ({expected_status}).",
            )

        if mech_lower.startswith("ip4:"):
            cidr = mech_body[4:]
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                return "permerror", token, spf_record, f"Invalid ip4 CIDR syntax '{token}' in {target_domain}."
            if net.version == 4 and client_ip.version == 4 and client_ip in net:
                trace.append(f"[MATCH] {target_domain}: '{token}' covers {client_ip} -> {expected_status}")
                return (
                    expected_status,
                    token,
                    spf_record,
                    f"Client IP {client_ip} matched '{token}' in {target_domain}.",
                )
            continue

        if mech_lower.startswith("ip6:"):
            cidr = mech_body[4:]
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                return "permerror", token, spf_record, f"Invalid ip6 CIDR syntax '{token}' in {target_domain}."
            if net.version == 6 and client_ip.version == 6 and client_ip in net:
                trace.append(f"[MATCH] {target_domain}: '{token}' covers {client_ip} -> {expected_status}")
                return (
                    expected_status,
                    token,
                    spf_record,
                    f"Client IP {client_ip} matched '{token}' in {target_domain}.",
                )
            continue

        if mech_lower == "a" or mech_lower.startswith("a:") or mech_lower.startswith("a/"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return "permerror", token, spf_record, "SPF DNS lookup limit (10) exceeded."
            try:
                lookup_dom, v4_len, v6_len = _split_domain_and_cidr(mech_body[1:], target_domain)
            except ValueError:
                return "permerror", token, spf_record, f"Malformed 'a' CIDR in '{token}'."
            ips = resolver.resolve_a(lookup_dom) if client_ip.version == 4 else resolver.resolve_aaaa(lookup_dom)
            plen = v4_len if client_ip.version == 4 else v6_len
            if any(_match_ip_cidr(client_ip, candidate, plen) for candidate in ips):
                trace.append(f"[MATCH] {target_domain}: '{token}' ({lookup_dom}) -> {expected_status}")
                return (
                    expected_status,
                    token,
                    spf_record,
                    f"Client IP {client_ip} matched '{token}' ({lookup_dom}).",
                )
            continue

        if mech_lower == "mx" or mech_lower.startswith("mx:") or mech_lower.startswith("mx/"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return "permerror", token, spf_record, "SPF DNS lookup limit (10) exceeded."
            try:
                lookup_dom, v4_len, v6_len = _split_domain_and_cidr(mech_body[2:], target_domain)
            except ValueError:
                return "permerror", token, spf_record, f"Malformed 'mx' CIDR in '{token}'."
            mx_hosts = resolver.resolve_mx(lookup_dom)
            plen = v4_len if client_ip.version == 4 else v6_len
            for mx in mx_hosts:
                exch = normalize_fqdn(mx.exchange)
                ips = resolver.resolve_a(exch) if client_ip.version == 4 else resolver.resolve_aaaa(exch)
                if any(_match_ip_cidr(client_ip, candidate, plen) for candidate in ips):
                    trace.append(f"[MATCH] {target_domain}: '{token}' ({exch}) -> {expected_status}")
                    return (
                        expected_status,
                        token,
                        spf_record,
                        f"Client IP {client_ip} matched MX '{exch}' via '{token}'.",
                    )
            continue

        if mech_lower.startswith("include:"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return "permerror", token, spf_record, "SPF DNS lookup limit (10) exceeded."
            inc_domain = normalize_fqdn(mech_body[8:])
            if not inc_domain:
                return "permerror", token, spf_record, f"Empty domain in '{token}'."
            inc_status, inc_matched, _, inc_msg = _eval_domain(
                target_domain=inc_domain,
                client_ip=client_ip,
                resolver=resolver,
                state=state,
                trace=trace,
                visited=set(visited),
            )
            if inc_status == "pass":
                trace.append(f"[MATCH] {target_domain}: '{token}' returned pass -> {expected_status}")
                return (
                    expected_status,
                    f"{token} ({inc_matched})",
                    spf_record,
                    f"Matched via include '{inc_domain}': {inc_msg}",
                )
            if inc_status == "permerror":
                return "permerror", token, spf_record, inc_msg
            if inc_status == "temperror":
                return "temperror", token, spf_record, inc_msg
            continue

        if mech_lower.startswith("exists:"):
            state["lookups"] += 1
            if state["lookups"] > MAX_DNS_LOOKUPS:
                return "permerror", token, spf_record, "SPF DNS lookup limit (10) exceeded."
            exists_dom = normalize_fqdn(mech_body[7:])
            if resolver.resolve_a(exists_dom):
                trace.append(f"[MATCH] {target_domain}: '{token}' exists -> {expected_status}")
                return (
                    expected_status,
                    token,
                    spf_record,
                    f"Matched 'exists:{exists_dom}' ({expected_status}).",
                )
            continue

        return "permerror", token, spf_record, f"Unknown SPF mechanism '{token}' in {target_domain}."

    if redirect_target:
        state["lookups"] += 1
        if state["lookups"] > MAX_DNS_LOOKUPS:
            return "permerror", f"redirect={redirect_target}", spf_record, "SPF DNS lookup limit (10) exceeded."
        trace.append(f"[REDIRECT] {target_domain} -> {redirect_target}")
        r_status, r_matched, _, r_msg = _eval_domain(
            target_domain=redirect_target,
            client_ip=client_ip,
            resolver=resolver,
            state=state,
            trace=trace,
            visited=set(visited),
        )
        return r_status, r_matched, spf_record, r_msg

    trace.append(f"[DEFAULT] {target_domain}: no mechanism matched -> neutral")
    return "neutral", None, spf_record, f"No SPF mechanism matched in {target_domain}; defaulting to neutral."
