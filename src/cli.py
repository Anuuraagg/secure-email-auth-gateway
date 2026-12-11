"""Command-line interface for the Secure Email Authentication Gateway."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from src.config import DEFAULT_DOMAIN, DEFAULT_SELECTOR, KEYS_DIR
from src.crypto_dkim import ensure_dkim_keypair, load_private_key_pem, sign_email
from src.dns_resolver import load_resolver
from src.gateway import analyze_email, setup_gateway


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="email-auth-gateway",
        description="Secure Email Authentication Gateway CLI (SPF, DKIM, DMARC).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="Generate keys, DNS zones, sample emails, and audit reports.")
    p_setup.add_argument("--force-keygen", action="store_true", help="Regenerate RSA-2048 DKIM keys.")

    p_keygen = sub.add_parser("keygen", help="Generate a DKIM RSA keypair and print DNS TXT record.")
    p_keygen.add_argument("--domain", default=DEFAULT_DOMAIN)
    p_keygen.add_argument("--selector", default=DEFAULT_SELECTOR)
    p_keygen.add_argument("--bits", type=int, default=2048)
    p_keygen.add_argument("--force", action="store_true")

    p_sign = sub.add_parser("sign", help="Sign a raw RFC 5322 email using the DKIM private key.")
    p_sign.add_argument("--file", required=True, help="Path to input .eml file.")
    p_sign.add_argument("--out", help="Optional output path (defaults to stdout).")
    p_sign.add_argument("--domain", default=DEFAULT_DOMAIN)
    p_sign.add_argument("--selector", default=DEFAULT_SELECTOR)

    p_analyze = sub.add_parser("analyze", help="Analyze raw email or email headers for SPF/DKIM/DMARC.")
    p_analyze.add_argument("--file", help="Path to raw .eml or header .txt file.")
    p_analyze.add_argument("--stdin", action="store_true", help="Read raw email/headers from stdin.")
    p_analyze.add_argument("--ip", dest="client_ip", help="Override connecting SMTP client IP.")
    p_analyze.add_argument("--mail-from", help="Override SMTP MAIL FROM address.")
    p_analyze.add_argument("--stage", choices=["monitoring", "enforced"], default="enforced")
    p_analyze.add_argument("--json", action="store_true", help="Output full JSON report.")

    p_serve = sub.add_parser("serve", help="Run the FastAPI web analyzer dashboard.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "setup":
        summary = setup_gateway(force_keygen=args.force_keygen)
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "keygen":
        priv_path, pub_path, _, p_b64 = ensure_dkim_keypair(
            KEYS_DIR, args.selector, bits=args.bits, force=args.force
        )
        print(f"Private key: {priv_path}")
        print(f"Public key : {pub_path}")
        print(f"DNS Record : {args.selector}._domainkey.{args.domain} IN TXT \"v=DKIM1; k=rsa; t=s; p={p_b64}\"")
        return 0

    if args.command == "sign":
        priv_path = KEYS_DIR / f"{args.selector}_private.pem"
        if not priv_path.exists():
            print(f"Private key not found at {priv_path}. Run 'setup' or 'keygen' first.", file=sys.stderr)
            return 1
        priv_key = load_private_key_pem(priv_path.read_text(encoding="utf-8"))
        with Path(args.file).open("r", encoding="utf-8", newline="") as fh:
            raw_email = fh.read()
        signed = sign_email(raw_email, domain=args.domain, selector=args.selector, private_key=priv_key)
        if args.out:
            with Path(args.out).open("w", encoding="utf-8", newline="") as fh:
                fh.write(signed)
            print(f"Signed email written to {args.out}")
        else:
            print(signed)
        return 0

    if args.command == "analyze":
        if args.stdin:
            raw_text = sys.stdin.read()
        elif args.file:
            with Path(args.file).open("r", encoding="utf-8", newline="") as fh:
                raw_text = fh.read()
        else:
            print("Provide --file PATH or --stdin.", file=sys.stderr)
            return 1

        resolver = load_resolver(stage=args.stage)
        result = analyze_email(
            raw_email=raw_text,
            resolver=resolver,
            client_ip=args.client_ip,
            mail_from=args.mail_from,
        )
        if args.json:
            print(result.model_dump_json(indent=2))
        else:
            print("=" * 72)
            print(f"GATEWAY ACTION : {result.gateway_action} (Risk Score: {result.risk_score}/100 | Stage: {result.stage})")
            print("=" * 72)
            print(f"From           : {', '.join(result.headers.from_addresses) or '(none)'}")
            print(f"MAIL FROM      : {result.effective_mail_from or '(none)'}")
            print(f"Client IP      : {result.effective_client_ip or '(none)'}")
            print(f"Subject        : {result.headers.subject or '(none)'}")
            print("-" * 72)
            print(f"SPF            : {result.spf.status.upper()} — {result.spf.explanation}")
            print(f"DKIM           : {result.dkim.status.upper()} — {result.dkim.summary}")
            print(f"DMARC          : {result.dmarc.status.upper()} (p={result.dmarc.effective_policy}, dis={result.dmarc.applied_disposition})")
            print(f"  SPF Align    : {result.dmarc.spf_alignment_detail}")
            print(f"  DKIM Align   : {result.dmarc.dkim_alignment_detail}")
            print("-" * 72)
            print(result.authentication_results_header)
            if result.recommendations:
                print("Findings:")
                for rec in result.recommendations:
                    print(f"  - {rec}")
        return 0

    if args.command == "serve":
        uvicorn.run("src.web:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
