#!/usr/bin/env python3
"""SolSentinel v1.0 — Public Read-Only HTTP Demo UI & JSON API (Zero Secrets, Rate-Limited).

Stdlib-only ThreadingHTTPServer exposing read-only Solana Mainnet-Beta security inspection:
  GET /                         Interactive dark-mode SolSentinel web UI
  GET /health                   JSON liveness probe
  GET /api/audit?pubkey=<b58>   Read-only SPL/Token-2022 rent-reclaim + drainer risk audit
  GET /api/program?id=<b58>     Read-only BPF Upgradeable Loader upgrade-authority audit
  GET /api/quote?in=SOL&out=USDC&amount=1.0  Read-only Jupiter swap quote + price-impact guard
  GET /api/watchlist            Live BPF upgrade-authority status of flagship Solana DeFi programs

Security controls:
  - Strict base58 validation (no SSRF, hardcoded RPC/Jupiter upstream endpoints only)
  - Per-IP sliding-window rate limiter (20 req/min default)
  - Read-only: zero private keys, zero signing, zero wallet connection
  - Strict HTTP security headers (CSP, X-Content-Type-Options, X-Frame-Options)
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sol_sentinel as S  # noqa: E402
import capital_agent as CA  # noqa: E402

HOST = os.environ.get("SOLSENTINEL_HOST", "0.0.0.0")
PORT = int(os.environ.get("SOLSENTINEL_PORT", "8092"))
RATE_LIMIT_MAX = int(os.environ.get("SOLSENTINEL_RPM", "20"))
RATE_WINDOW_S = 60.0
WATCH_STATE_PATH = pathlib.Path(os.environ.get("SOLSENTINEL_WATCH_STATE", "/opt/sol-sentinel/bpf_watch_state.json"))


class RateLimiter:
    def __init__(self, max_req: int = RATE_LIMIT_MAX, window_s: float = RATE_WINDOW_S) -> None:
        self.max_req = max_req
        self.window_s = window_s
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, ip: str, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        with self._lock:
            if len(self._hits) > 4096:
                self._hits.clear()
            arr = [x for x in self._hits.get(ip, []) if t - x <= self.window_s]
            if len(arr) >= self.max_req:
                self._hits[ip] = arr
                return False
            arr.append(t)
            self._hits[ip] = arr
            return True


LIMITER = RateLimiter()

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>SolSentinel v1.0 — Solana Risk, Rent-Reclaim &amp; BPF Authority Auditor</title>
<style>
  body{margin:0;background:#0b1020;color:#e5edf7;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}
  .wrap{max-width:960px;margin:0 auto;padding:28px 18px}
  h1{margin:0 0 6px;font-size:26px;color:#7dd3fc}
  .sub{color:#94a3b8;font-size:14px;margin-bottom:22px}
  .card{background:#121a30;border:1px solid #243252;border-radius:12px;padding:18px;margin-bottom:16px}
  .row{display:flex;gap:10px;flex-wrap:wrap;margin-top:8px}
  input,select,button{border-radius:8px;border:1px solid #334155;padding:9px 12px;font-size:14px}
  input,select{background:#0b1224;color:#f8fafc;flex:1;min-width:220px}
  button{background:#0284c7;color:#fff;cursor:pointer;border:none;font-weight:600}
  button:hover{background:#0369a1}
  pre{background:#070c18;border:1px solid #1e293b;border-radius:8px;padding:14px;overflow:auto;font-size:12.5px;max-height:420px;color:#cbd5e1}
  .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;background:#1e293b;color:#38bdf8;margin-right:6px}
</style>
</head>
<body>
<div class="wrap">
  <h1>SolSentinel v1.0</h1>
  <div class="sub">
    <span class="badge">Read-Only</span>
    <span class="badge">Zero Wallet Connect</span>
    <span class="badge">Solana Mainnet-Beta</span>
    <span class="badge">MIT Open Source</span>
    <br/>Fail-closed Solana SPL/Token-2022 risk auditor, rent-reclaim finder, BPF upgrade-authority checker &amp; Jupiter slippage guard.
  </div>

  <div class="card">
    <strong>1. Wallet &amp; SPL / Token-2022 Risk + Rent-Reclaim Audit</strong>
    <div class="row">
      <input id="w" value="vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg" placeholder="Solana Base58 Pubkey"/>
      <button onclick="run('/api/audit?pubkey='+encodeURIComponent(document.getElementById('w').value))">Audit Wallet</button>
    </div>
  </div>

  <div class="card">
    <strong>2. BPF Upgradeable Loader Program Authority Audit</strong>
    <div class="row">
      <input id="p" value="JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4" placeholder="Solana Program ID"/>
      <button onclick="run('/api/program?id='+encodeURIComponent(document.getElementById('p').value))">Audit Program</button>
      <button onclick="run('/api/watchlist')">Check DeFi Watchlist</button>
    </div>
  </div>

  <div class="card">
    <strong>3. Live Jupiter Swap Quote &amp; Price-Impact Guard</strong>
    <div class="row">
      <select id="qin"><option>SOL</option><option>USDC</option><option>JUP</option><option>BONK</option></select>
      <select id="qout"><option>USDC</option><option>SOL</option><option>USDT</option><option>USDG</option></select>
      <input id="qamt" value="1.0" style="max-width:110px"/>
      <button onclick="run('/api/quote?in='+qin.value+'&out='+qout.value+'&amount='+encodeURIComponent(qamt.value))">Check Route</button>
    </div>
  </div>

  <div class="card">
    <strong>4. Autonomous Capital Agent (Fail-Closed Dry-Run Paper Cycle)</strong>
    <div class="row">
      <input id="cap" value="1.0" style="max-width:140px" placeholder="Capital SOL"/>
      <button onclick="run('/api/agent?capital_sol='+encodeURIComponent(document.getElementById('cap').value))">Run Agent Dry-Run Cycle</button>
    </div>
  </div>

  <div class="card">
    <strong>Live Mainnet-Beta JSON Output</strong>
    <pre id="out">Click any button above to query Solana Mainnet-Beta live (read-only).</pre>
  </div>
</div>
<script>
async function run(url){
  const el = document.getElementById('out');
  el.textContent = 'Querying Solana Mainnet-Beta... (' + url + ')';
  try {
    const r = await fetch(url);
    const t = await r.text();
    try { el.textContent = JSON.stringify(JSON.parse(t), null, 2); }
    catch { el.textContent = t; }
  } catch(e) { el.textContent = 'Error: ' + e; }
}
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:  # quiet access log
        return

    def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj, indent=2).encode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        ip = self.client_address[0] if self.client_address else "unknown"
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            self._json(200, {"ok": True, "service": "sol-sentinel", "version": "1.1.0", "mode": "read-only"})
            return
        if path in ("/", "/index.html"):
            self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return

        if not LIMITER.allow(ip):
            self._json(429, {"ok": False, "error": "rate limit exceeded (20 req/min)"})
            return

        try:
            if path == "/api/audit":
                pub = (qs.get("pubkey") or [""])[0].strip()
                if not S.is_valid_base58(pub):
                    self._json(400, {"ok": False, "error": "invalid Solana base58 pubkey"})
                    return
                self._json(200, S.audit_wallet(pub))
                return

            if path == "/api/program":
                pid = (qs.get("id") or [""])[0].strip()
                if not S.is_valid_base58(pid):
                    self._json(400, {"ok": False, "error": "invalid Solana base58 program id"})
                    return
                self._json(200, S.audit_program(pid))
                return

            if path == "/api/quote":
                in_s = (qs.get("in") or ["SOL"])[0].strip().upper()
                out_s = (qs.get("out") or ["USDC"])[0].strip().upper()
                amt = float((qs.get("amount") or ["1.0"])[0])
                if amt <= 0 or amt > 10000:
                    self._json(400, {"ok": False, "error": "amount must be in (0, 10000]"})
                    return
                self._json(200, S.fetch_jupiter_quote(in_s, out_s, amt))
                return

            if path == "/api/watchlist":
                if WATCH_STATE_PATH.is_file():
                    cached = json.loads(WATCH_STATE_PATH.read_text(encoding="utf-8"))
                    self._json(200, {"ok": True, "source": "cached_watcher", "programs": cached})
                    return
                live = [S.audit_program(pid) for pid in S.WATCHED_PROGRAMS]
                self._json(200, {"ok": True, "source": "live_rpc", "programs": live})
                return

            if path == "/api/agent":
                cap = float((qs.get("capital_sol") or ["1.0"])[0])
                if cap <= 0 or cap > 1000:
                    self._json(400, {"ok": False, "error": "capital_sol must be in (0, 1000]"})
                    return
                rep = CA.run_agent_cycle(
                    capital_sol=cap,
                    max_per_tx_sol=min(0.25, cap * 0.5),
                    max_day_sol=cap,
                    max_total_sol=cap * 2.0,
                    watch_state_path=WATCH_STATE_PATH,
                    ledger_path=None,
                    dry_run=True,
                )
                self._json(200, rep)
                return

            self._json(404, {"ok": False, "error": "not found"})
        except Exception as exc:  # noqa: BLE001
            self._json(502, {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:140]}"})


def main() -> int:
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SolSentinel v1.0 read-only demo listening on http://{HOST}:{PORT}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
