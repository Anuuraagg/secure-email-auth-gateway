"""Unit and integration tests for the Secure Email Authentication Gateway."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from src.cli import main as cli_main
from src.config import DEFAULT_AUTHORIZED_IP, DEFAULT_DOMAIN, DEFAULT_SELECTOR, DEFAULT_SPOOF_IP, DNSZoneConfig, DNSZoneDomainConfig
from src.crypto_dkim import (
    generate_rsa_keypair,
    load_private_key_pem,
    load_public_key_from_dkim_p,
    private_key_to_pem,
    public_key_to_dkim_p,
    rsa_sign_sha256,
    rsa_verify_sha256,
    sign_email,
    verify_dkim,
)
from src.dmarc import domains_align, evaluate_dmarc, generate_dmarc_rua_xml, get_organizational_domain, parse_dmarc_record
from src.dns_resolver import LocalDNSResolver, build_default_zones
from src.gateway import analyze_email, setup_gateway
from src.header_parser import parse_email_headers
from src.spf import evaluate_spf
from src.web import (
    AnalyzeRequest,
    SignTestEmailRequest,
    api_analyze,
    api_sign_test_email,
    app,
    get_dns_records,
    health,
    index,
    list_samples,
)


@pytest.fixture(scope="module")
def rsa_keys():
    priv = generate_rsa_keypair(bits=2048)
    p_b64 = public_key_to_dkim_p(priv.public_key())
    return priv, p_b64


@pytest.fixture(scope="module")
def zones(rsa_keys):
    _, p_b64 = rsa_keys
    mon, enf = build_default_zones(p_b64)
    return LocalDNSResolver(mon), LocalDNSResolver(enf)


def test_rsa_pem_spki_roundtrip_and_signing(rsa_keys) -> None:
    priv, p_b64 = rsa_keys
    assert priv.key_bits == 2048

    pem = private_key_to_pem(priv)
    reloaded_priv = load_private_key_pem(pem)
    assert reloaded_priv.n == priv.n
    assert reloaded_priv.d == priv.d

    pub = load_public_key_from_dkim_p(p_b64)
    assert pub.n == priv.n
    assert pub.e == 65537

    msg = b"dkim-canonicalized-payload"
    sig = rsa_sign_sha256(msg, reloaded_priv)
    assert rsa_verify_sha256(msg, sig, pub) is True
    assert rsa_verify_sha256(msg + b"x", sig, pub) is False


def test_dkim_sign_verify_and_tamper_detection(rsa_keys, zones) -> None:
    priv, _ = rsa_keys
    _, enf_resolver = zones

    raw = (
        f"From: Alice <alice@{DEFAULT_DOMAIN}>\r\n"
        f"To: Bob <bob@partner.example>\r\n"
        f"Subject: Contract Approval\r\n"
        f"Date: Wed, 09 Dec 2026 12:00:00 +0000\r\n"
        f"\r\n"
        f"Approved amount: $1,250.00\r\n"
    )
    signed = sign_email(raw, domain=DEFAULT_DOMAIN, selector=DEFAULT_SELECTOR, private_key=priv, timestamp=1765281600)
    res_ok = verify_dkim(signed, enf_resolver, now_ts=1765281610)
    assert res_ok.status == "pass"
    assert res_ok.passing_domains == [DEFAULT_DOMAIN]
    assert res_ok.signatures[0].body_hash_verified is True
    assert res_ok.signatures[0].signature_verified is True

    # Body tampering breaks bh=
    tampered_body = signed.replace("$1,250.00", "$99,250.00")
    res_bad_body = verify_dkim(tampered_body, enf_resolver)
    assert res_bad_body.status == "fail"
    assert res_bad_body.signatures[0].body_hash_verified is False

    # Header tampering breaks RSA signature b=
    tampered_subject = signed.replace("Contract Approval", "Urgent Wire Change")
    res_bad_hdr = verify_dkim(tampered_subject, enf_resolver)
    assert res_bad_hdr.status == "fail"
    assert res_bad_hdr.signatures[0].signature_verified is False

    # Headers-only input verifies header signature but marks body hash unverified -> neutral
    headers_only = signed.split("\r\n\r\n", 1)[0] + "\r\n"
    res_hdr_only = verify_dkim(headers_only, enf_resolver)
    assert res_hdr_only.status == "neutral"
    assert res_hdr_only.signatures[0].signature_verified is True
    assert res_hdr_only.signatures[0].body_hash_verified is None


def test_dkim_revoked_key_fails(rsa_keys) -> None:
    priv, _ = rsa_keys
    zone = DNSZoneConfig(
        domains={
            DEFAULT_DOMAIN: DNSZoneDomainConfig(
                txt_records={f"{DEFAULT_SELECTOR}._domainkey.{DEFAULT_DOMAIN}": ["v=DKIM1; k=rsa; p="]}
            )
        }
    )
    resolver = LocalDNSResolver(zone)
    raw = f"From: a@{DEFAULT_DOMAIN}\r\nSubject: Hi\r\n\r\nBody\r\n"
    signed = sign_email(raw, domain=DEFAULT_DOMAIN, selector=DEFAULT_SELECTOR, private_key=priv)
    res = verify_dkim(signed, resolver)
    assert res.status == "fail"
    assert "revoked" in res.summary.lower()


def test_spf_evaluation_mechanisms_and_lookup_limit(zones) -> None:
    _, enf_resolver = zones

    assert evaluate_spf(DEFAULT_AUTHORIZED_IP, DEFAULT_DOMAIN, enf_resolver).status == "pass"
    assert evaluate_spf("198.51.100.70", DEFAULT_DOMAIN, enf_resolver).status == "pass"  # /28 CIDR
    assert evaluate_spf("2001:db8:10::42", DEFAULT_DOMAIN, enf_resolver).status == "pass"  # IPv6
    assert evaluate_spf("198.51.100.132", DEFAULT_DOMAIN, enf_resolver).status == "pass"  # via include:
    assert evaluate_spf(DEFAULT_SPOOF_IP, DEFAULT_DOMAIN, enf_resolver).status == "fail"

    # Lookup limit (>10 lookups -> permerror)
    many_includes = " ".join(f"a:h{i}.example" for i in range(12))
    zone = DNSZoneConfig(
        domains={
            "noisy.example": DNSZoneDomainConfig(
                txt_records={"noisy.example": [f"v=spf1 {many_includes} -all"]}
            )
        }
    )
    res_limit = evaluate_spf("198.51.100.1", "noisy.example", LocalDNSResolver(zone))
    assert res_limit.status == "permerror"
    assert "limit" in res_limit.explanation.lower()


def test_dmarc_alignment_and_rollout_stages(rsa_keys, zones) -> None:
    priv, _ = rsa_keys
    mon_resolver, enf_resolver = zones

    assert get_organizational_domain(f"billing.{DEFAULT_DOMAIN}") == DEFAULT_DOMAIN
    assert get_organizational_domain("mail.company.co.uk") == "company.co.uk"
    assert domains_align(DEFAULT_DOMAIN, f"billing.{DEFAULT_DOMAIN}", "r") is True
    assert domains_align(DEFAULT_DOMAIN, f"billing.{DEFAULT_DOMAIN}", "s") is False

    # Unaligned phishing: attacker passes SPF + DKIM for promo-mailer.example, spoofs From: securecorp.example
    phish_signed = sign_email(
        (
            f"From: IT Helpdesk <support@{DEFAULT_DOMAIN}>\r\n"
            f"To: Employee <emp@{DEFAULT_DOMAIN}>\r\n"
            f"Subject: Password Reset\r\n"
            f"\r\n"
            f"Reset your password now.\r\n"
        ),
        domain="promo-mailer.example",
        selector="s1",
        private_key=priv,
    )
    phish_raw = (
        "Return-Path: <bounce@promo-mailer.example>\r\n"
        "Received: from mail.promo-mailer.example ([203.0.113.55])\r\n"
        + phish_signed
    )

    mon_result = analyze_email(phish_raw, mon_resolver)
    assert mon_result.spf.status == "pass"
    assert mon_result.dkim.status == "pass"
    assert mon_result.dmarc.status == "fail"
    assert mon_result.dmarc.applied_disposition == "none"
    assert mon_result.gateway_action == "ACCEPT"

    enf_result = analyze_email(phish_raw, enf_resolver)
    assert enf_result.dmarc.status == "fail"
    assert enf_result.dmarc.applied_disposition == "reject"
    assert enf_result.gateway_action == "REJECT"


def test_header_parser_anomalies_and_auth_results() -> None:
    raw = (
        "Authentication-Results: mx.partner.example; spf=pass smtp.mailfrom=bounce@partner.example; dkim=pass header.d=partner.example\r\n"
        "Received: from internal.partner.example ([10.0.0.5]) by mx.partner.example\r\n"
        "Received: from edge.partner.example ([198.51.100.25]) by internal.partner.example\r\n"
        "From: \"CEO <ceo@securecorp.example>\" <attacker@evil.example>\r\n"
        "Reply-To: collector@evil-drop.example\r\n"
        "Subject: Urgent\r\n"
    )
    parsed = parse_email_headers(raw)
    assert parsed.inferred_client_ip == "198.51.100.25"
    assert len(parsed.upstream_auth_results) == 2
    assert any("Display-name spoofing" in a for a in parsed.anomalies)
    assert any("Reply-To domain" in a for a in parsed.anomalies)


def test_setup_gateway_and_rua_xml() -> None:
    summary = setup_gateway(force_keygen=False)
    rua_path = Path(summary["rua_report"])
    assert rua_path.exists()
    root = ET.fromstring(rua_path.read_text(encoding="utf-8"))
    assert root.tag == "feedback"
    assert len(root.findall("record")) >= 4


def test_fastapi_endpoints_and_cli() -> None:
    setup_gateway(force_keygen=False)

    openapi = app.openapi()
    expected_routes = {
        "/",
        "/health",
        "/api/dns-records",
        "/api/samples",
        "/api/analyze",
        "/api/sign-test-email",
    }
    assert expected_routes.issubset(set(openapi["paths"].keys()))

    assert health()["status"] == "ok"
    html_resp = index()
    assert html_resp.status_code == 200
    assert "Secure Email Authentication Gateway" in html_resp.body.decode("utf-8")

    dns_data = get_dns_records(stage="enforced")
    assert "v=DMARC1; p=reject" in dns_data["bind_zone"]

    samples_data = list_samples()
    assert len(samples_data["samples"]) >= 5

    signed_payload = api_sign_test_email(SignTestEmailRequest(subject="API Sign Test"))
    signed_eml = signed_payload["signed_email"]

    result = api_analyze(AnalyzeRequest(raw_email=signed_eml, stage="enforced"))
    assert result.spf.status == "pass"
    assert result.dkim.status == "pass"
    assert result.dmarc.status == "pass"
    assert result.gateway_action == "ACCEPT"

    # CLI test
    rc = cli_main(["analyze", "--file", "samples/02_spoofed_spf_fail.eml", "--stage", "enforced", "--json"])
    assert rc == 0
