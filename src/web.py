"""FastAPI web application and interactive Email Header & Authentication Gateway UI."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from src.config import (
    DEFAULT_AUTHORIZED_IP,
    DEFAULT_DOMAIN,
    DEFAULT_SELECTOR,
    ENFORCED_ZONE_PATH,
    KEYS_DIR,
    MONITORING_ZONE_PATH,
    SAMPLES_DIR,
)
from src.crypto_dkim import ensure_dkim_keypair, sign_email
from src.dns_resolver import LocalDNSResolver, load_resolver
from src.gateway import GatewayAnalysisResult, analyze_email, setup_gateway

app = FastAPI(
    title="Secure Email Authentication Gateway",
    description="SPF, DKIM, and DMARC Authentication Gateway & Raw Header Analyzer",
    version="1.0.0",
)


class AnalyzeRequest(BaseModel):
    """Request payload for raw email or email header authentication analysis."""

    raw_email: str = Field(..., min_length=5, description="Raw RFC 5322 email or raw header block.")
    client_ip: str | None = Field(default=None, description="Optional connecting SMTP client IP override.")
    mail_from: str | None = Field(default=None, description="Optional SMTP MAIL FROM envelope sender override.")
    stage: Literal["monitoring", "enforced"] = Field(
        default="enforced",
        description="DNS policy stage: 'monitoring' (p=none) or 'enforced' (p=reject).",
    )


class SignTestEmailRequest(BaseModel):
    """Request payload to compose and DKIM-sign a test email."""

    from_addr: str = Field(default=f"security@{DEFAULT_DOMAIN}")
    to_addr: str = Field(default="recipient@partner.example")
    subject: str = Field(default="Authenticated Test Message")
    body: str = Field(default="This outgoing message is cryptographically signed with DKIM (RSA-2048 SHA-256).")
    client_ip: str = Field(default=DEFAULT_AUTHORIZED_IP)


def _ensure_ready() -> None:
    if not ENFORCED_ZONE_PATH.exists() or not MONITORING_ZONE_PATH.exists():
        setup_gateway(force_keygen=False)


def _get_resolver(stage: Literal["monitoring", "enforced"]) -> LocalDNSResolver:
    _ensure_ready()
    return load_resolver(stage=stage)


@app.get("/health")
def health() -> dict[str, str]:
    """Service readiness endpoint."""
    _ensure_ready()
    return {
        "status": "ok",
        "domain": DEFAULT_DOMAIN,
        "selector": DEFAULT_SELECTOR,
    }


@app.get("/api/dns-records")
def get_dns_records(
    stage: Literal["monitoring", "enforced"] = Query(default="enforced"),
) -> dict[str, object]:
    """Return configured SPF, DKIM, and DMARC DNS records and BIND zone export."""
    resolver = _get_resolver(stage)
    return {
        "stage": resolver.zone.stage,
        "description": resolver.zone.description,
        "domains": resolver.zone.model_dump(mode="json")["domains"],
        "bind_zone": resolver.export_bind_zone(DEFAULT_DOMAIN),
    }


@app.get("/api/samples")
def list_samples() -> dict[str, list[dict[str, str]]]:
    """Return built-in sample email/header payloads for interactive testing."""
    _ensure_ready()
    samples: list[dict[str, str]] = []
    if SAMPLES_DIR.exists():
        for file_path in sorted(SAMPLES_DIR.iterdir()):
            if file_path.is_file():
                with file_path.open("r", encoding="utf-8", newline="") as fh:
                    content = fh.read()
                samples.append(
                    {
                        "id": file_path.stem,
                        "filename": file_path.name,
                        "content": content,
                    }
                )
    return {"samples": samples}


@app.post("/api/analyze", response_model=GatewayAnalysisResult)
def api_analyze(payload: AnalyzeRequest) -> GatewayAnalysisResult:
    """Analyze a raw email or header block for SPF, DKIM, DMARC, and spoofing anomalies."""
    resolver = _get_resolver(payload.stage)
    return analyze_email(
        raw_email=payload.raw_email,
        resolver=resolver,
        client_ip=payload.client_ip,
        mail_from=payload.mail_from,
    )


@app.post("/api/sign-test-email")
def api_sign_test_email(payload: SignTestEmailRequest) -> dict[str, str]:
    """Generate a signed outgoing test email using the active DKIM private key."""
    _ensure_ready()
    try:
        _, _, priv_key, _ = ensure_dkim_keypair(KEYS_DIR, DEFAULT_SELECTOR, bits=2048, force=False)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to load DKIM keypair: {exc}") from exc

    domain = payload.from_addr.rsplit("@", 1)[-1].strip().lower() if "@" in payload.from_addr else DEFAULT_DOMAIN
    unsigned = (
        f"From: {payload.from_addr}\r\n"
        f"To: {payload.to_addr}\r\n"
        f"Subject: {payload.subject}\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"{payload.body}\r\n"
    )
    signed_body = sign_email(unsigned, domain=domain, selector=DEFAULT_SELECTOR, private_key=priv_key)
    full_eml = (
        f"Return-Path: <{payload.from_addr}>\r\n"
        f"Received: from mail1.{domain} ([{payload.client_ip}])\r\n"
        f"\tby mx-gw.{DEFAULT_DOMAIN} with ESMTPS\r\n"
        + signed_body
    )
    return {"signed_email": full_eml}


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    """Serve the interactive Secure Email Authentication Gateway web dashboard."""
    return HTMLResponse(content=_DASHBOARD_HTML)


_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Secure Email Authentication Gateway (SPF / DKIM / DMARC)</title>
  <style>
    :root {
      --bg: #0b1120;
      --panel: #111a2e;
      --panel-2: #17233c;
      --border: #263554;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --pass: #22c55e;
      --warn: #f59e0b;
      --fail: #ef4444;
      --neutral: #64748b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: linear-gradient(135deg, #0f172a, #172554);
      padding: 20px 28px;
    }
    header h1 { margin: 0 0 4px; font-size: 1.35rem; }
    header p { margin: 0; color: var(--muted); font-size: 0.9rem; }
    .container {
      max-width: 1280px;
      margin: 24px auto;
      padding: 0 20px;
      display: grid;
      grid-template-columns: 1.05fr 1fr;
      gap: 20px;
    }
    @media (max-width: 980px) { .container { grid-template-columns: 1fr; } }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 1.05rem;
      color: var(--accent);
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
    }
    label { display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 4px; }
    input, select, textarea {
      width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 11px;
      font-size: 0.88rem;
      font-family: inherit;
    }
    textarea {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.8rem;
      min-height: 280px;
      resize: vertical;
    }
    .row { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; margin-bottom: 12px; }
    .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0; }
    button {
      background: #0284c7;
      color: #fff;
      border: none;
      border-radius: 8px;
      padding: 9px 14px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { background: #0369a1; }
    button.secondary { background: var(--panel-2); border: 1px solid var(--border); color: var(--text); }
    button.secondary:hover { border-color: var(--accent); }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 700;
      text-transform: uppercase;
    }
    .b-pass { background: rgba(34, 197, 94, 0.18); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }
    .b-fail { background: rgba(239, 68, 68, 0.18); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .b-warn { background: rgba(245, 158, 11, 0.18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .b-neutral { background: rgba(100, 116, 139, 0.22); color: #cbd5e1; border: 1px solid rgba(100, 116, 139, 0.45); }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
    .kpi {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
    }
    .kpi .label { font-size: 0.74rem; color: var(--muted); }
    .kpi .val { font-size: 1rem; font-weight: 700; margin-top: 4px; }
    .section {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      margin-bottom: 10px;
      font-size: 0.85rem;
    }
    .section h3 { margin: 0 0 6px; font-size: 0.92rem; }
    pre {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      overflow-x: auto;
      font-size: 0.77rem;
      margin: 6px 0 0;
      white-space: pre-wrap;
      word-break: break-word;
    }
    ul { margin: 6px 0 0 18px; padding: 0; }
    .muted { color: var(--muted); }
  </style>
</head>
<body>
  <header>
    <h1>Secure Email Authentication Gateway</h1>
    <p>SPF (RFC 7208) &bull; DKIM RSA-2048 (RFC 6376) &bull; DMARC Alignment &amp; Enforcement (RFC 7489) &bull; Raw Header Inspector</p>
  </header>

  <main class="container">
    <section class="card">
      <h2>1. Raw Email / Header Input</h2>
      <div class="row">
        <div>
          <label for="stage">DMARC Rollout Stage</label>
          <select id="stage">
            <option value="enforced">Enforced (p=reject, strict)</option>
            <option value="monitoring">Monitoring (p=none, relaxed)</option>
          </select>
        </div>
        <div>
          <label for="clientIp">Client IP Override (optional)</label>
          <input id="clientIp" placeholder="e.g. 198.51.100.10" />
        </div>
        <div>
          <label for="mailFrom">MAIL FROM Override (optional)</label>
          <input id="mailFrom" placeholder="e.g. bounce@securecorp.example" />
        </div>
      </div>

      <label for="sampleSelect">Load Built-In Scenario</label>
      <div class="btn-row" style="margin-top:4px;">
        <select id="sampleSelect" style="flex:1;"></select>
        <button type="button" class="secondary" onclick="loadSelectedSample()">Load Sample</button>
        <button type="button" class="secondary" onclick="generateSignedEmail()">Sign New Test Email</button>
      </div>

      <label for="rawEmail">Raw Email or Email Headers (RFC 5322)</label>
      <textarea id="rawEmail" placeholder="Paste raw email headers (and optional body) here..."></textarea>

      <div class="btn-row">
        <button type="button" onclick="analyze()">Analyze Email Headers</button>
        <button type="button" class="secondary" onclick="loadDnsZone()">Inspect Published DNS Records</button>
      </div>

      <div id="dnsBox" class="section" style="display:none;">
        <h3>Published DNS Zone (BIND Format)</h3>
        <pre id="dnsPre"></pre>
      </div>
    </section>

    <section class="card">
      <h2>2. Parsed Authentication Summary</h2>
      <div id="emptyState" class="muted">Select a sample or paste a raw email header and click <strong>Analyze Email Headers</strong>.</div>
      <div id="results" style="display:none;">
        <div class="kpi-grid">
          <div class="kpi"><div class="label">Gateway Action</div><div class="val" id="kpiAction"></div></div>
          <div class="kpi"><div class="label">SPF</div><div class="val" id="kpiSpf"></div></div>
          <div class="kpi"><div class="label">DKIM</div><div class="val" id="kpiDkim"></div></div>
          <div class="kpi"><div class="label">DMARC</div><div class="val" id="kpiDmarc"></div></div>
        </div>

        <div class="section">
          <h3>Header Metadata &amp; Risk Score (<span id="riskScore">0</span>/100)</h3>
          <div id="metaSummary"></div>
        </div>

        <div class="section">
          <h3>SPF Evaluation Trace</h3>
          <div id="spfDetail"></div>
          <pre id="spfTrace"></pre>
        </div>

        <div class="section">
          <h3>DKIM Signature &amp; Body Hash Verification</h3>
          <div id="dkimDetail"></div>
        </div>

        <div class="section">
          <h3>DMARC Policy &amp; Alignment Matrix</h3>
          <div id="dmarcDetail"></div>
        </div>

        <div class="section">
          <h3>Gateway Authentication-Results Stamp &amp; Findings</h3>
          <pre id="authStamp"></pre>
          <ul id="recList"></ul>
        </div>
      </div>
    </section>
  </main>

  <script>
    let samplesCache = [];

    function badgeClass(val) {
      const v = (val || '').toLowerCase();
      if (v === 'pass' || v === 'accept') return 'b-pass';
      if (v === 'fail' || v === 'reject' || v === 'permerror') return 'b-fail';
      if (v === 'softfail' || v === 'quarantine' || v === 'neutral') return 'b-warn';
      return 'b-neutral';
    }

    function setBadge(el, text) {
      el.innerHTML = '';
      const span = document.createElement('span');
      span.className = 'badge ' + badgeClass(text);
      span.textContent = text;
      el.appendChild(span);
    }

    async function init() {
      const res = await fetch('/api/samples');
      const data = await res.json();
      samplesCache = data.samples || [];
      const sel = document.getElementById('sampleSelect');
      samplesCache.forEach((s, idx) => {
        const opt = document.createElement('option');
        opt.value = String(idx);
        opt.textContent = s.filename;
        sel.appendChild(opt);
      });
      if (samplesCache.length > 0) {
        document.getElementById('rawEmail').value = samplesCache[0].content;
        await analyze();
      }
    }

    function loadSelectedSample() {
      const idx = Number(document.getElementById('sampleSelect').value || 0);
      if (samplesCache[idx]) {
        document.getElementById('rawEmail').value = samplesCache[idx].content;
        document.getElementById('clientIp').value = '';
        document.getElementById('mailFrom').value = '';
        analyze();
      }
    }

    async function generateSignedEmail() {
      const res = await fetch('/api/sign-test-email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      const data = await res.json();
      document.getElementById('rawEmail').value = data.signed_email;
      await analyze();
    }

    async function loadDnsZone() {
      const stage = document.getElementById('stage').value;
      const res = await fetch('/api/dns-records?stage=' + encodeURIComponent(stage));
      const data = await res.json();
      document.getElementById('dnsPre').textContent = data.bind_zone;
      document.getElementById('dnsBox').style.display = 'block';
    }

    async function analyze() {
      const rawEmail = document.getElementById('rawEmail').value;
      const clientIp = document.getElementById('clientIp').value.trim() || null;
      const mailFrom = document.getElementById('mailFrom').value.trim() || null;
      const stage = document.getElementById('stage').value;

      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_email: rawEmail, client_ip: clientIp, mail_from: mailFrom, stage: stage })
      });
      if (!res.ok) {
        alert('Analysis failed: ' + (await res.text()));
        return;
      }
      const d = await res.json();
      document.getElementById('emptyState').style.display = 'none';
      document.getElementById('results').style.display = 'block';

      setBadge(document.getElementById('kpiAction'), d.gateway_action);
      setBadge(document.getElementById('kpiSpf'), d.spf.status);
      setBadge(document.getElementById('kpiDkim'), d.dkim.status);
      setBadge(document.getElementById('kpiDmarc'), d.dmarc.status);
      document.getElementById('riskScore').textContent = String(d.risk_score);

      const meta = document.getElementById('metaSummary');
      meta.innerHTML = '';
      const rows = [
        ['From', (d.headers.from_addresses || []).join(', ') || '(none)'],
        ['Return-Path / MAIL FROM', d.effective_mail_from || '(none)'],
        ['Client IP (effective)', d.effective_client_ip || '(none)'],
        ['Subject', d.headers.subject || '(none)'],
        ['Body Included', d.headers.body_present ? 'Yes (full bh= verified)' : 'No (headers-only mode)'],
      ];
      rows.forEach(([k, v]) => {
        const line = document.createElement('div');
        const strong = document.createElement('strong');
        strong.textContent = k + ': ';
        line.appendChild(strong);
        line.appendChild(document.createTextNode(v));
        meta.appendChild(line);
      });

      document.getElementById('spfDetail').textContent =
        d.spf.explanation + ' (DNS lookups used: ' + d.spf.dns_lookups_used + '/10)';
      document.getElementById('spfTrace').textContent =
        (d.spf.trace && d.spf.trace.length) ? d.spf.trace.join('\\n') : 'No DNS trace available.';

      const dkimEl = document.getElementById('dkimDetail');
      dkimEl.innerHTML = '';
      const dkimSum = document.createElement('div');
      dkimSum.textContent = d.dkim.summary;
      dkimEl.appendChild(dkimSum);
      (d.dkim.signatures || []).forEach((sig) => {
        const p = document.createElement('div');
        p.className = 'muted';
        p.textContent = '• d=' + sig.domain + ' | s=' + sig.selector + ' | alg=' + sig.algorithm +
          ' | bits=' + (sig.key_bits || '?') + ' | status=' + sig.status + ' — ' + sig.reason;
        dkimEl.appendChild(p);
      });

      const dmarcEl = document.getElementById('dmarcDetail');
      dmarcEl.innerHTML = '';
      [
        'Policy Domain: ' + (d.dmarc.policy_domain || '(none)') +
          ' | Effective Policy: p=' + d.dmarc.effective_policy +
          ' | Applied Disposition: ' + d.dmarc.applied_disposition,
        'SPF Alignment: ' + d.dmarc.spf_alignment_detail,
        'DKIM Alignment: ' + d.dmarc.dkim_alignment_detail,
        d.dmarc.explanation,
      ].forEach((txt) => {
        const div = document.createElement('div');
        div.textContent = txt;
        dmarcEl.appendChild(div);
      });

      document.getElementById('authStamp').textContent = d.authentication_results_header;
      const recList = document.getElementById('recList');
      recList.innerHTML = '';
      (d.recommendations || []).forEach((r) => {
        const li = document.createElement('li');
        li.textContent = r;
        recList.appendChild(li);
      });
    }

    init();
  </script>
</body>
</html>
"""
