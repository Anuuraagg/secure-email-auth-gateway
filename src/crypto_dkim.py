"""Pure-Python RSA-2048 key management and RFC 6376 DKIM signing/verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from src.dns_resolver import LocalDNSResolver, normalize_fqdn

# RFC 8017 SHA-256 DigestInfo DER prefix
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
# OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
_RSA_ALGORITHM_IDENTIFIER = bytes.fromhex("300d06092a864886f70d0101010500")

def _sieve_primes(limit: int) -> tuple[int, ...]:
    is_prime = bytearray([1]) * (limit + 1)
    is_prime[0:2] = b"\x00\x00"
    for p in range(2, int(limit**0.5) + 1):
        if is_prime[p]:
            is_prime[p * p : limit + 1 : p] = b"\x00" * (((limit - p * p) // p) + 1)
    return tuple(i for i in range(3, limit + 1) if is_prime[i])


_SMALL_PRIMES = _sieve_primes(2000)


@dataclass(frozen=True)
class RSAPrivateKey:
    """RSA private key with CRT parameters."""

    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def key_bits(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.key_bits + 7) // 8

    def public_key(self) -> "RSAPublicKey":
        return RSAPublicKey(n=self.n, e=self.e)


@dataclass(frozen=True)
class RSAPublicKey:
    """RSA public key."""

    n: int
    e: int

    @property
    def key_bits(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.key_bits + 7) // 8


# ---------------------------------------------------------------------------
# Minimal ASN.1 DER encoding & decoding (PKCS#1, PKCS#8, X.509 SPKI)
# ---------------------------------------------------------------------------


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(payload)) + payload


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_octet_string(payload: bytes) -> bytes:
    return _der_tlv(0x04, payload)


def _der_bit_string(payload: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + payload)


def _read_der_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(data):
        raise ValueError("Truncated DER value")
    return tag, data[offset : offset + length], offset + length


def _parse_der_sequence(payload: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(payload):
        tag, val, pos = _read_der_tlv(payload, pos)
        items.append((tag, val))
    return items


def _wrap_pem(label: str, der_bytes: bytes) -> str:
    b64 = base64.b64encode(der_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _unwrap_pem(pem_text: str) -> tuple[str, bytes]:
    match = re.search(
        r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----",
        pem_text,
    )
    if not match:
        raise ValueError("Invalid PEM format")
    label = match.group(1)
    b64_clean = re.sub(r"\s+", "", match.group(2))
    return label, base64.b64decode(b64_clean)


def private_key_to_pem(key: RSAPrivateKey) -> str:
    """Encode an RSA private key as PKCS#8 PEM."""
    pkcs1_der = _der_seq(
        _der_int(0),
        _der_int(key.n),
        _der_int(key.e),
        _der_int(key.d),
        _der_int(key.p),
        _der_int(key.q),
        _der_int(key.dp),
        _der_int(key.dq),
        _der_int(key.qinv),
    )
    pkcs8_der = _der_seq(_der_int(0), _RSA_ALGORITHM_IDENTIFIER, _der_octet_string(pkcs1_der))
    return _wrap_pem("PRIVATE KEY", pkcs8_der)


def public_key_to_spki_der(pub: RSAPublicKey) -> bytes:
    """Encode an RSA public key as X.509 SubjectPublicKeyInfo DER bytes."""
    rsa_pub_der = _der_seq(_der_int(pub.n), _der_int(pub.e))
    return _der_seq(_RSA_ALGORITHM_IDENTIFIER, _der_bit_string(rsa_pub_der))


def public_key_to_pem(pub: RSAPublicKey) -> str:
    """Encode an RSA public key as SPKI PEM."""
    return _wrap_pem("PUBLIC KEY", public_key_to_spki_der(pub))


def public_key_to_dkim_p(pub: RSAPublicKey) -> str:
    """Return base64-encoded SPKI DER string for the DKIM DNS `p=` tag."""
    return base64.b64encode(public_key_to_spki_der(pub)).decode("ascii")


def load_private_key_pem(pem_text: str) -> RSAPrivateKey:
    """Parse a PKCS#8 or PKCS#1 RSA private key PEM."""
    label, der_bytes = _unwrap_pem(pem_text)
    tag, seq_payload, _ = _read_der_tlv(der_bytes, 0)
    if tag != 0x30:
        raise ValueError("Expected DER SEQUENCE for private key")
    items = _parse_der_sequence(seq_payload)

    if label == "PRIVATE KEY":
        if len(items) < 3 or items[2][0] != 0x04:
            raise ValueError("Invalid PKCS#8 PrivateKeyInfo structure")
        tag, pkcs1_payload, _ = _read_der_tlv(items[2][1], 0)
        if tag != 0x30:
            raise ValueError("Invalid inner PKCS#1 RSAPrivateKey")
        items = _parse_der_sequence(pkcs1_payload)
    elif label != "RSA PRIVATE KEY":
        raise ValueError(f"Unsupported private key PEM label: {label}")

    if len(items) < 9 or any(t != 0x02 for t, _ in items[:9]):
        raise ValueError("Invalid RSAPrivateKey integer fields")

    ints = [int.from_bytes(val, "big") for _, val in items[:9]]
    return RSAPrivateKey(
        n=ints[1],
        e=ints[2],
        d=ints[3],
        p=ints[4],
        q=ints[5],
        dp=ints[6],
        dq=ints[7],
        qinv=ints[8],
    )


def load_public_key_from_dkim_p(p_b64: str) -> RSAPublicKey:
    """Decode an RSA public key from a DKIM `p=` base64 SubjectPublicKeyInfo string."""
    clean_b64 = re.sub(r"\s+", "", p_b64)
    der_bytes = base64.b64decode(clean_b64, validate=True)
    tag, seq_payload, _ = _read_der_tlv(der_bytes, 0)
    if tag != 0x30:
        raise ValueError("Expected SPKI SEQUENCE")
    items = _parse_der_sequence(seq_payload)

    # Support both X.509 SPKI (AlgorithmIdentifier + BIT STRING) and raw PKCS#1 RSAPublicKey
    if len(items) == 2 and items[0][0] == 0x30 and items[1][0] == 0x03:
        bit_str = items[1][1]
        if not bit_str or bit_str[0] != 0:
            raise ValueError("Unsupported BIT STRING unused bits in SPKI")
        inner_tag, inner_payload, _ = _read_der_tlv(bit_str[1:], 0)
        if inner_tag != 0x30:
            raise ValueError("Expected RSAPublicKey SEQUENCE")
        pub_items = _parse_der_sequence(inner_payload)
    elif len(items) == 2 and items[0][0] == 0x02 and items[1][0] == 0x02:
        pub_items = items
    else:
        raise ValueError("Unrecognized public key DER layout")

    n = int.from_bytes(pub_items[0][1], "big")
    e = int.from_bytes(pub_items[1][1], "big")
    return RSAPublicKey(n=n, e=e)


# ---------------------------------------------------------------------------
# RSA-2048 Key Generation & PKCS#1 v1.5 SHA-256 Sign / Verify
# ---------------------------------------------------------------------------


def _is_probable_prime(candidate: int, rounds: int = 16) -> bool:
    if candidate < 2:
        return False
    for prime in _SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    d = candidate - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = pow(a, d, candidate)
        if x == 1 or x == candidate - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    top_mask = (1 << (bits - 1)) | (1 << (bits - 2)) | 1
    while True:
        candidate = secrets.randbits(bits) | top_mask
        if _is_probable_prime(candidate):
            return candidate


def generate_rsa_keypair(bits: int = 2048, e: int = 65537) -> RSAPrivateKey:
    """Generate an RSA private/public key pair using CSPRNG prime generation."""
    if bits < 1024 or bits % 2 != 0:
        raise ValueError("RSA key size must be an even bit length >= 1024")
    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(half)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, phi)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = pow(q, -1, p)
        return RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)


def ensure_dkim_keypair(
    keys_dir: Path,
    selector: str,
    bits: int = 2048,
    force: bool = False,
) -> tuple[Path, Path, RSAPrivateKey, str]:
    """Load existing DKIM keypair or generate and persist new PEM files."""
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / f"{selector}_private.pem"
    pub_path = keys_dir / f"{selector}_public.pem"

    if not force and priv_path.exists() and pub_path.exists():
        priv = load_private_key_pem(priv_path.read_text(encoding="utf-8"))
        return priv_path, pub_path, priv, public_key_to_dkim_p(priv.public_key())

    priv = generate_rsa_keypair(bits=bits)
    pub = priv.public_key()
    priv_path.write_text(private_key_to_pem(priv), encoding="utf-8")
    pub_path.write_text(public_key_to_pem(pub), encoding="utf-8")
    return priv_path, pub_path, priv, public_key_to_dkim_p(pub)


def _emsa_pkcs1_v15_sha256(message: bytes, em_len: int) -> bytes:
    digest = hashlib.sha256(message).digest()
    t = _SHA256_DIGEST_INFO_PREFIX + digest
    if em_len < len(t) + 11:
        raise ValueError("RSA modulus too short for SHA-256 PKCS#1 v1.5 signature")
    ps = b"\xff" * (em_len - len(t) - 3)
    return b"\x00\x01" + ps + b"\x00" + t


def rsa_sign_sha256(message: bytes, priv: RSAPrivateKey) -> bytes:
    """Compute RSASSA-PKCS1-v1_5 SHA-256 signature using CRT."""
    em = _emsa_pkcs1_v15_sha256(message, priv.byte_length)
    m = int.from_bytes(em, "big")
    m1 = pow(m, priv.dp, priv.p)
    m2 = pow(m, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    s = m2 + h * priv.q
    return s.to_bytes(priv.byte_length, "big")


def rsa_verify_sha256(message: bytes, signature: bytes, pub: RSAPublicKey) -> bool:
    """Verify an RSASSA-PKCS1-v1_5 SHA-256 signature in constant length comparison."""
    k = pub.byte_length
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= pub.n:
        return False
    m = pow(s, pub.e, pub.n)
    em_actual = m.to_bytes(k, "big")
    em_expected = _emsa_pkcs1_v15_sha256(message, k)
    return hmac.compare_digest(em_actual, em_expected)


# ---------------------------------------------------------------------------
# RFC 6376 DKIM Canonicalization, Signing & Verification
# ---------------------------------------------------------------------------


class DKIMSignatureDetail(BaseModel):
    """Parsed and verified details for a single DKIM-Signature header."""

    domain: str = ""
    selector: str = ""
    algorithm: str = ""
    canonicalization: str = "simple/simple"
    signed_headers: list[str] = Field(default_factory=list)
    body_hash_expected: str = ""
    body_hash_computed: str | None = None
    body_hash_verified: bool | None = None
    signature_verified: bool = False
    status: Literal["pass", "fail", "neutral", "temperror", "permerror"] = "fail"
    dns_record_found: bool = False
    key_bits: int | None = None
    timestamp: int | None = None
    expiration: int | None = None
    reason: str = ""
    raw_tags: dict[str, str] = Field(default_factory=dict)


class DKIMResult(BaseModel):
    """Overall DKIM authentication verdict across all signatures in an email."""

    status: Literal["pass", "fail", "neutral", "temperror", "permerror", "none"] = "none"
    passing_domains: list[str] = Field(default_factory=list)
    signatures: list[DKIMSignatureDetail] = Field(default_factory=list)
    summary: str = ""


def normalize_crlf(raw_text: str) -> str:
    """Convert LF, CRLF, or CRCRLF line endings consistently to CRLF (RFC 5322)."""
    return re.sub(r"\r+\n|\r", "\n", raw_text).replace("\n", "\r\n")


def split_raw_email(raw_text: str) -> tuple[list[tuple[str, str]], str, bool]:
    """Split a raw RFC 5322 email into unfolded-preserving raw header tuples, body, and body_present flag."""
    crlf_text = normalize_crlf(raw_text)
    if "\r\n\r\n" in crlf_text:
        header_block, body = crlf_text.split("\r\n\r\n", 1)
        body_present = True
    else:
        header_block = crlf_text.rstrip("\r\n")
        body = ""
        body_present = False

    headers: list[tuple[str, str]] = []
    for line in header_block.split("\r\n"):
        if not line:
            continue
        if line[0] in (" ", "\t") and headers:
            prev_name, prev_raw = headers[-1]
            headers[-1] = (prev_name, prev_raw + "\r\n" + line)
        elif ":" in line:
            name = line.split(":", 1)[0].strip()
            headers.append((name, line))
    return headers, body, body_present


def canonicalize_body(body: str, mode: Literal["simple", "relaxed"]) -> bytes:
    """Canonicalize an email body per RFC 6376 §3.4.3 (simple) or §3.4.4 (relaxed)."""
    crlf_body = normalize_crlf(body)
    if mode == "simple":
        if not crlf_body:
            return b"\r\n"
        lines = crlf_body.split("\r\n")
        while lines and lines[-1] == "":
            lines.pop()
        if not lines:
            return b"\r\n"
        return ("\r\n".join(lines) + "\r\n").encode("utf-8")

    # Relaxed body canonicalization
    if not crlf_body:
        return b""
    lines = crlf_body.split("\r\n")
    canon_lines = [re.sub(r"[ \t]+", " ", line.rstrip(" \t")) for line in lines]
    while canon_lines and canon_lines[-1] == "":
        canon_lines.pop()
    if not canon_lines:
        return b""
    return ("\r\n".join(canon_lines) + "\r\n").encode("utf-8")


def canonicalize_header(raw_header_line: str, mode: Literal["simple", "relaxed"]) -> bytes:
    """Canonicalize a single header field (without trailing CRLF) per RFC 6376 §3.4.1 / §3.4.2."""
    if mode == "simple":
        return raw_header_line.encode("utf-8")

    name, _, value = raw_header_line.partition(":")
    canon_name = name.strip().lower()
    unfolded = re.sub(r"\r\n([ \t])", r"\1", value)
    collapsed = re.sub(r"[ \t]+", " ", unfolded).strip(" \t")
    return f"{canon_name}:{collapsed}".encode("utf-8")


def parse_tag_list(tag_string: str) -> dict[str, str]:
    """Parse semicolon-delimited RFC 6376 tag=value list."""
    tags: dict[str, str] = {}
    for part in tag_string.split(";"):
        stripped = part.strip()
        if not stripped or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def _select_headers_for_signing(
    headers: list[tuple[str, str]],
    header_names: list[str],
) -> list[str]:
    """Select headers bottom-up per RFC 6376 §5.4 / §6.1.3."""
    used_indices: set[int] = set()
    selected: list[str] = []
    for target in header_names:
        target_lower = target.strip().lower()
        for idx in range(len(headers) - 1, -1, -1):
            if idx not in used_indices and headers[idx][0].lower() == target_lower:
                used_indices.add(idx)
                selected.append(headers[idx][1])
                break
    return selected


def sign_email(
    raw_email: str,
    domain: str,
    selector: str,
    private_key: RSAPrivateKey,
    canonicalization: str = "relaxed/relaxed",
    headers_to_sign: list[str] | None = None,
    timestamp: int | None = None,
) -> str:
    """Sign a raw RFC 5322 email by prepending a valid RFC 6376 DKIM-Signature header."""
    if "/" in canonicalization:
        h_mode_raw, b_mode_raw = canonicalization.split("/", 1)
    else:
        h_mode_raw, b_mode_raw = canonicalization, "simple"
    h_mode: Literal["simple", "relaxed"] = "relaxed" if h_mode_raw == "relaxed" else "simple"
    b_mode: Literal["simple", "relaxed"] = "relaxed" if b_mode_raw == "relaxed" else "simple"

    headers, body, body_present = split_raw_email(raw_email)
    if not body_present:
        body = ""

    default_sign_order = ["from", "to", "subject", "date", "message-id", "mime-version", "content-type"]
    candidate_names = headers_to_sign or default_sign_order
    present_lower = {name.lower() for name, _ in headers}
    signed_names = [h.lower() for h in candidate_names if h.lower() in present_lower]
    if "from" not in signed_names:
        signed_names.insert(0, "from")

    canon_body_bytes = canonicalize_body(body, b_mode)
    bh_b64 = base64.b64encode(hashlib.sha256(canon_body_bytes).digest()).decode("ascii")
    ts = int(timestamp if timestamp is not None else time.time())
    norm_domain = normalize_fqdn(domain)
    norm_selector = normalize_fqdn(selector)

    dkim_stub = (
        f"DKIM-Signature: v=1; a=rsa-sha256; c={h_mode}/{b_mode}; "
        f"d={norm_domain}; s={norm_selector}; t={ts}; "
        f"h={':'.join(signed_names)}; bh={bh_b64}; b="
    )

    selected_headers = _select_headers_for_signing(headers, signed_names)
    signing_input = b"".join(canonicalize_header(h, h_mode) + b"\r\n" for h in selected_headers)
    signing_input += canonicalize_header(dkim_stub, h_mode)

    sig_bytes = rsa_sign_sha256(signing_input, private_key)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    wrapped_sig = "\r\n\t".join(sig_b64[i : i + 64] for i in range(0, len(sig_b64), 64))
    full_dkim_header = f"{dkim_stub}{wrapped_sig}"

    crlf_raw = normalize_crlf(raw_email)
    return f"{full_dkim_header}\r\n{crlf_raw}"


def verify_dkim(
    raw_email: str,
    resolver: LocalDNSResolver,
    now_ts: int | None = None,
) -> DKIMResult:
    """Verify all DKIM-Signature headers in a raw email or header block against DNS."""
    headers, body, body_present = split_raw_email(raw_email)
    dkim_headers = [(idx, raw) for idx, (name, raw) in enumerate(headers) if name.lower() == "dkim-signature"]

    if not dkim_headers:
        return DKIMResult(
            status="none",
            summary="No DKIM-Signature header present in message.",
        )

    details: list[DKIMSignatureDetail] = []
    passing_domains: list[str] = []
    current_time = int(now_ts if now_ts is not None else time.time())

    for _, raw_sig_header in dkim_headers:
        _, _, tag_body = raw_sig_header.partition(":")
        tags = parse_tag_list(tag_body)
        domain = normalize_fqdn(tags.get("d", ""))
        selector = normalize_fqdn(tags.get("s", ""))
        algo = tags.get("a", "").lower()
        canon = tags.get("c", "simple/simple").lower()
        h_tag = tags.get("h", "")
        bh_tag = re.sub(r"\s+", "", tags.get("bh", ""))
        b_tag = re.sub(r"\s+", "", tags.get("b", ""))
        signed_list = [h.strip().lower() for h in h_tag.split(":") if h.strip()]

        t_val = int(tags["t"]) if tags.get("t", "").isdigit() else None
        x_val = int(tags["x"]) if tags.get("x", "").isdigit() else None

        detail = DKIMSignatureDetail(
            domain=domain,
            selector=selector,
            algorithm=algo,
            canonicalization=canon,
            signed_headers=signed_list,
            body_hash_expected=bh_tag,
            timestamp=t_val,
            expiration=x_val,
            raw_tags=tags,
        )

        # Basic RFC 6376 syntax validation
        if tags.get("v") != "1" or not domain or not selector or not signed_list or not bh_tag or not b_tag:
            detail.status = "permerror"
            detail.reason = "Missing or invalid required DKIM-Signature tags (v, d, s, h, bh, b)."
            details.append(detail)
            continue

        if "from" not in signed_list:
            detail.status = "permerror"
            detail.reason = "RFC 6376 requires the 'From' header to be covered in h=."
            details.append(detail)
            continue

        if algo != "rsa-sha256":
            detail.status = "permerror"
            detail.reason = f"Unsupported or insecure DKIM algorithm '{algo}' (expected rsa-sha256)."
            details.append(detail)
            continue

        if x_val is not None and current_time > x_val:
            detail.status = "fail"
            detail.reason = f"DKIM signature expired at Unix timestamp {x_val}."
            details.append(detail)
            continue

        # DNS Lookup: <selector>._domainkey.<domain>
        dns_fqdn = f"{selector}._domainkey.{domain}"
        txt_records = resolver.resolve_txt(dns_fqdn)
        dkim_records = [r for r in txt_records if "p=" in r]
        if not dkim_records:
            detail.status = "permerror"
            detail.reason = f"No DKIM public key TXT record found at {dns_fqdn}."
            details.append(detail)
            continue

        detail.dns_record_found = True
        key_tags = parse_tag_list(dkim_records[0])
        p_val = key_tags.get("p", "")
        if not p_val:
            detail.status = "fail"
            detail.reason = f"DKIM key at {dns_fqdn} is revoked (empty p= tag)."
            details.append(detail)
            continue

        try:
            pub_key = load_public_key_from_dkim_p(p_val)
        except Exception as exc:
            detail.status = "permerror"
            detail.reason = f"Invalid DKIM public key in DNS ({dns_fqdn}): {exc}"
            details.append(detail)
            continue

        detail.key_bits = pub_key.key_bits
        if pub_key.key_bits < 1024:
            detail.status = "fail"
            detail.reason = f"DKIM RSA key too weak ({pub_key.key_bits} bits < 1024)."
            details.append(detail)
            continue

        # Parse canonicalization modes
        h_mode_raw, _, b_mode_raw = canon.partition("/")
        h_mode: Literal["simple", "relaxed"] = "relaxed" if h_mode_raw == "relaxed" else "simple"
        b_mode: Literal["simple", "relaxed"] = "relaxed" if (b_mode_raw or "simple") == "relaxed" else "simple"

        # Verify body hash if message body is supplied
        if body_present:
            canon_body = canonicalize_body(body, b_mode)
            computed_bh = base64.b64encode(hashlib.sha256(canon_body).digest()).decode("ascii")
            detail.body_hash_computed = computed_bh
            detail.body_hash_verified = hmac.compare_digest(computed_bh, bh_tag)
            if not detail.body_hash_verified:
                detail.status = "fail"
                detail.reason = "Body hash (bh=) mismatch: message body was modified after signing."
                details.append(detail)
                continue

        # Reconstruct DKIM-Signature header with b= value stripped
        sig_header_empty_b = re.sub(
            r"(\bb\s*=\s*)[^;]*",
            r"\1",
            raw_sig_header,
            count=1,
            flags=re.IGNORECASE,
        )
        selected_headers = _select_headers_for_signing(headers, signed_list)
        signing_input = b"".join(canonicalize_header(h, h_mode) + b"\r\n" for h in selected_headers)
        signing_input += canonicalize_header(sig_header_empty_b, h_mode)

        try:
            sig_bytes = base64.b64decode(b_tag, validate=True)
        except Exception:
            detail.status = "permerror"
            detail.reason = "Malformed base64 in DKIM-Signature b= tag."
            details.append(detail)
            continue

        sig_ok = rsa_verify_sha256(signing_input, sig_bytes, pub_key)
        detail.signature_verified = sig_ok
        if sig_ok and body_present:
            detail.status = "pass"
            detail.reason = f"Verified RSA-{pub_key.key_bits} SHA-256 signature and body hash for d={domain} s={selector}."
            passing_domains.append(domain)
        elif sig_ok and not body_present:
            detail.status = "neutral"
            detail.reason = (
                f"Header RSA-{pub_key.key_bits} signature verified for d={domain} s={selector}; "
                "body hash (bh=) not verified because headers-only input omitted the message body."
            )
        else:
            detail.status = "fail"
            detail.reason = f"Cryptographic RSA signature verification failed for d={domain} s={selector}."

        details.append(detail)

    if passing_domains:
        overall: Literal["pass", "fail", "neutral", "temperror", "permerror", "none"] = "pass"
        summary = f"DKIM passed for domain(s): {', '.join(dict.fromkeys(passing_domains))}."
    elif any(d.status == "neutral" for d in details):
        overall = "neutral"
        summary = "DKIM header signature valid, but full body hash verification requires raw message body."
    elif any(d.status == "fail" for d in details):
        overall = "fail"
        summary = details[0].reason
    else:
        overall = details[0].status
        summary = details[0].reason

    return DKIMResult(
        status=overall,
        passing_domains=list(dict.fromkeys(passing_domains)),
        signatures=details,
        summary=summary,
    )
