#!/usr/bin/env python3
"""SolSentinel — Fail-Closed Solana Wallet Risk, Rent-Reclaim & Jupiter Quote Sentinel.

Stdlib-only Python 3.12 CLI & library for Solana builders, traders, and airdrop operators:
  1. Wallet & SPL Audit (read-only Solana Mainnet-Beta JSON-RPC):
     - Native SOL balance + SPL Token & Token-2022 account scan
     - Rent-Reclaim Calculator: finds empty SPL token accounts locking ~0.00203928 SOL each
     - Delegate / Authority Risk Detector: flags active SPL delegates & unexpected closeAuthority
     - Unknown Inbound Airdrop / Dust Detector against known mint registry
  2. Jupiter Swap Quote & Slippage Guard (read-only):
     - Live route quotes with hard max price-impact & slippage thresholds
  3. Fail-Closed Solana SpendGuard:
     - Default-deny per-tx, 24-hour, and lifetime spend caps
     - Program-ID allowlist (System, SPL Token, Token-2022, ATA, Jupiter v6)
     - Unconditional hard-block on SetAuthority and unbounded Approve/ApproveChecked drainers
     - Append-only JSONL spend ledger

Usage:
    python3 sol_sentinel.py audit <SOLANA_PUBKEY> [--json] [--notify]
    python3 sol_sentinel.py quote --in SOL --out USDC --amount 1.0 --max-impact-pct 1.0
    python3 sol_sentinel.py guard-check --sol 0.05 --program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

WATCHED_PROGRAMS: dict[str, str] = {
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter Aggregator v6",
    "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium Liquidity Pool V4",
    "dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH": "Drift Protocol v2",
    "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD": "Kamino Lending",
}


def is_valid_base58(addr: str) -> bool:
    return bool(isinstance(addr, str) and BASE58_RE.match(addr.strip()))

SOLANA_RPCS = (
    os.environ.get("SOLANA_RPC_URL", "").strip(),
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
)
UA = "SolSentinel/1.0 (+https://github.com/YujiKiyotaka; read-only)"

SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
SYSTEM_PROGRAM = "11111111111111111111111111111111"
ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
JUPITER_V6_PROGRAM = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"

SAFE_PROGRAMS = frozenset({
    SYSTEM_PROGRAM,
    SPL_TOKEN_PROGRAM,
    SPL_TOKEN_2022_PROGRAM,
    ATA_PROGRAM,
    JUPITER_V6_PROGRAM,
})

# Standard rent-exempt minimum for a 165-byte SPL Token account (~0.00203928 SOL)
SPL_ACCOUNT_RENT_LAMPORTS = 2_039_280
LAMPORTS_PER_SOL = 1_000_000_000

KNOWN_MINTS: dict[str, tuple[str, int]] = {
    "So11111111111111111111111111111111111111112": ("SOL", 9),
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": ("USDC", 6),
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": ("USDT", 6),
    "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH": ("USDG", 6),
    "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN": ("JUP", 6),
    "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263": ("BONK", 5),
    "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm": ("WIF", 6),
    "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3": ("PYTH", 6),
    "jtojtomepa8beP8AuQc6eXt5FriJwfFMwQx2v2f9mCL": ("JTO", 9),
}
SYMBOL_TO_MINT = {sym: (mint, dec) for mint, (sym, dec) in KNOWN_MINTS.items()}

FORBIDDEN_INSTRUCTIONS = frozenset({
    "setauthority",
    "approve",
    "approvechecked",
    "transferchecked_unlimited",
    "assign",
})


def sol_rpc(method: str, params: list[Any], timeout: int = 20) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    last_err = "no rpc configured"
    for url in SOLANA_RPCS:
        if not url:
            continue
        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": UA},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if "error" in data and data["error"]:
                last_err = str(data["error"])[:140]
                continue
            return data.get("result")
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {str(exc)[:100]}"
            continue
    raise RuntimeError(f"Solana RPC {method} failed across all endpoints: {last_err}")


def analyze_token_accounts(accounts: list[dict[str, Any]], owner: str) -> dict[str, Any]:
    """Pure analyzer for parsed SPL token accounts: rent reclaim, drain risks, unknown airdrops."""
    reclaimable: list[dict[str, Any]] = []
    risk_flags: list[dict[str, Any]] = []
    unknown_airdrops: list[dict[str, Any]] = []
    known_holdings: list[dict[str, Any]] = []

    for acc in accounts:
        pubkey = acc.get("pubkey", "")
        lamports = int((acc.get("account") or {}).get("lamports") or SPL_ACCOUNT_RENT_LAMPORTS)
        parsed = (((acc.get("account") or {}).get("data") or {}).get("parsed") or {}).get("info") or {}
        mint = str(parsed.get("mint") or "")
        tok_amt = parsed.get("tokenAmount") or {}
        raw_amount = int(tok_amt.get("amount") or 0)
        ui_amount = float(tok_amt.get("uiAmount") or 0.0)
        delegate = parsed.get("delegate")
        delegated_raw = int(((parsed.get("delegatedAmount") or {}).get("amount")) or 0)
        close_auth = parsed.get("closeAuthority")
        state = str(parsed.get("state") or "initialized").lower()

        if delegate and delegated_raw > 0:
            risk_flags.append({
                "severity": "HIGH",
                "kind": "ACTIVE_SPL_DELEGATE",
                "account": pubkey,
                "mint": mint,
                "delegate": delegate,
                "delegated_raw": delegated_raw,
            })
        if close_auth and owner and close_auth != owner:
            risk_flags.append({
                "severity": "HIGH",
                "kind": "FOREIGN_CLOSE_AUTHORITY",
                "account": pubkey,
                "mint": mint,
                "close_authority": close_auth,
            })
        if state == "frozen" and raw_amount > 0:
            risk_flags.append({
                "severity": "MEDIUM",
                "kind": "FROZEN_TOKEN_ACCOUNT",
                "account": pubkey,
                "mint": mint,
            })

        # Token-2022 dangerous extension inspection
        for ext in (parsed.get("extensions") or []):
            if not isinstance(ext, dict):
                continue
            etype = str(ext.get("extension") or "")
            estate = ext.get("state") or {}
            if etype == "permanentDelegate" and estate.get("delegate"):
                risk_flags.append({
                    "severity": "HIGH",
                    "kind": "TOKEN2022_PERMANENT_DELEGATE",
                    "account": pubkey,
                    "mint": mint,
                    "delegate": str(estate.get("delegate")),
                })
            elif etype == "transferHook" and estate.get("programId"):
                risk_flags.append({
                    "severity": "HIGH",
                    "kind": "TOKEN2022_TRANSFER_HOOK",
                    "account": pubkey,
                    "mint": mint,
                    "hook_program": str(estate.get("programId")),
                })
            elif etype in ("transferFeeAmount", "transferFeeConfig"):
                risk_flags.append({
                    "severity": "MEDIUM",
                    "kind": "TOKEN2022_TRANSFER_FEE",
                    "account": pubkey,
                    "mint": mint,
                })
            elif etype in ("nonTransferableAccount", "nonTransferable"):
                risk_flags.append({
                    "severity": "MEDIUM",
                    "kind": "TOKEN2022_NON_TRANSFERABLE",
                    "account": pubkey,
                    "mint": mint,
                })

        if raw_amount == 0:
            reclaimable.append({
                "account": pubkey,
                "mint": mint,
                "rent_lamports": lamports,
                "rent_sol": round(lamports / LAMPORTS_PER_SOL, 8),
            })
        elif mint in KNOWN_MINTS:
            sym, _ = KNOWN_MINTS[mint]
            known_holdings.append({"symbol": sym, "mint": mint, "ui_amount": ui_amount, "account": pubkey})
        else:
            unknown_airdrops.append({"mint": mint, "ui_amount": ui_amount, "raw_amount": raw_amount, "account": pubkey})

    total_rent_lamports = sum(x["rent_lamports"] for x in reclaimable)
    return {
        "total_accounts": len(accounts),
        "known_holdings": known_holdings,
        "unknown_airdrops": unknown_airdrops,
        "reclaimable_empty_accounts": len(reclaimable),
        "reclaimable_sol": round(total_rent_lamports / LAMPORTS_PER_SOL, 8),
        "reclaimable_details": reclaimable[:25],
        "risk_flags": risk_flags,
        "risk_score": "CRITICAL" if any(r["severity"] == "HIGH" for r in risk_flags) else (
            "ELEVATED" if risk_flags else "CLEAN"
        ),
    }


def audit_wallet(pubkey: str) -> dict[str, Any]:
    bal_res = sol_rpc("getBalance", [pubkey])
    lamports = int((bal_res or {}).get("value") or 0)

    all_accounts: list[dict[str, Any]] = []
    for prog in (SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM):
        try:
            r = sol_rpc("getTokenAccountsByOwner", [pubkey, {"programId": prog}, {"encoding": "jsonParsed"}])
            all_accounts.extend((r or {}).get("value") or [])
        except RuntimeError:
            pass

    analysis = analyze_token_accounts(all_accounts, owner=pubkey)
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wallet": pubkey,
        "sol_lamports": lamports,
        "sol_balance": round(lamports / LAMPORTS_PER_SOL, 9),
        **analysis,
    }


def fetch_jupiter_quote(in_sym: str, out_sym: str, ui_amount: float,
                        slippage_bps: int = 50, max_impact_pct: float = 1.0) -> dict[str, Any]:
    """Read-only Jupiter quote with strict slippage & price-impact safety check."""
    in_info = SYMBOL_TO_MINT.get(in_sym.upper())
    out_info = SYMBOL_TO_MINT.get(out_sym.upper())
    if not in_info or not out_info:
        raise ValueError(f"Unsupported symbol pair {in_sym}/{out_sym}; known: {sorted(SYMBOL_TO_MINT)}")
    in_mint, in_dec = in_info
    out_mint, out_dec = out_info
    raw_in = int(round(ui_amount * (10 ** in_dec)))
    if raw_in <= 0:
        raise ValueError("amount must be positive")

    qs = urllib.parse.urlencode({
        "inputMint": in_mint,
        "outputMint": out_mint,
        "amount": str(raw_in),
        "slippageBps": str(int(slippage_bps)),
    })
    last_err = ""
    for base_url in ("https://lite-api.jup.ag/swap/v1/quote", "https://quote-api.jup.ag/v6/quote"):
        try:
            req = urllib.request.Request(f"{base_url}?{qs}", headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                q = json.loads(r.read().decode("utf-8", errors="replace"))
            out_raw = int(q.get("outAmount") or 0)
            impact = float(q.get("priceImpactPct") or 0.0) * 100.0
            safe = (out_raw > 0) and (abs(impact) <= max_impact_pct)
            return {
                "ok": True,
                "endpoint": base_url,
                "in_symbol": in_sym.upper(),
                "out_symbol": out_sym.upper(),
                "in_ui": ui_amount,
                "out_ui": round(out_raw / (10 ** out_dec), 6),
                "price_impact_pct": round(impact, 4),
                "slippage_bps": slippage_bps,
                "route_hops": len(q.get("routePlan") or []),
                "guard_pass": safe,
                "guard_reason": "within price-impact ceiling" if safe else f"price impact {impact:.3f}% > {max_impact_pct}%",
            }
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {str(exc)[:100]}"
    return {"ok": False, "error": last_err, "guard_pass": False}


class SolanaSpendGuard:
    """Fail-closed Solana spend & instruction policy guard (default-deny when caps unset)."""

    def __init__(self, ledger_path: pathlib.Path,
                 max_per_tx_sol: float = 0.0,
                 max_day_sol: float = 0.0,
                 max_total_sol: float = 0.0,
                 allowed_programs: frozenset[str] = SAFE_PROGRAMS) -> None:
        self.ledger = ledger_path
        self.max_per_tx = int(round(max_per_tx_sol * LAMPORTS_PER_SOL))
        self.max_day = int(round(max_day_sol * LAMPORTS_PER_SOL))
        self.max_total = int(round(max_total_sol * LAMPORTS_PER_SOL))
        self.allowed_programs = allowed_programs

    def _spent(self, window_s: int = 86400) -> tuple[int, int]:
        if not self.ledger.is_file():
            return 0, 0
        now = int(time.time())
        total = day = 0
        for line in self.ledger.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            amt = int(e.get("lamports") or 0)
            total += amt
            if now - int(e.get("epoch") or 0) <= window_s:
                day += amt
        return total, day

    def authorize(self, lamports: int, program_id: str, instruction: str = "swap",
                  purpose: str = "") -> tuple[bool, str]:
        if instruction.strip().lower() in FORBIDDEN_INSTRUCTIONS:
            return False, f"HARD_BLOCKED: forbidden instruction {instruction!r} (authority/approval drainer class)"
        if program_id not in self.allowed_programs:
            return False, f"DENY: program {program_id!r} not in SAFE_PROGRAMS allowlist"
        if lamports <= 0:
            return False, "DENY: lamports must be positive"
        if not any((self.max_per_tx, self.max_day, self.max_total)):
            return False, "DENY: fail-closed (no spend caps configured)"
        if self.max_per_tx and lamports > self.max_per_tx:
            return False, f"DENY: {lamports/1e9:.6f} SOL exceeds max_per_tx ({self.max_per_tx/1e9:.6f} SOL)"
        total, day = self._spent(86400)
        if self.max_day and day + lamports > self.max_day:
            return False, f"DENY: 24h spend {(day+lamports)/1e9:.6f} SOL exceeds max_day ({self.max_day/1e9:.6f} SOL)"
        if self.max_total and total + lamports > self.max_total:
            return False, f"DENY: lifetime spend {(total+lamports)/1e9:.6f} SOL exceeds max_total ({self.max_total/1e9:.6f} SOL)"
        return True, f"ALLOW: {lamports/1e9:.6f} SOL on {program_id[:8]}.. ({purpose or instruction})"

    def record(self, lamports: int, program_id: str, signature: str, purpose: str = "") -> dict[str, Any]:
        rec = {
            "epoch": int(time.time()),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "lamports": int(lamports),
            "sol": round(lamports / LAMPORTS_PER_SOL, 9),
            "program_id": program_id,
            "signature": signature,
            "purpose": purpose[:160],
        }
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        return rec


def notify_telegram(text: str) -> bool:
    tok = os.environ.get("TELEGRAM_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT", "").strip()
    if not tok or not chat:
        return False
    data = urllib.parse.urlencode({"chat_id": chat, "text": text[:3900]}).encode("utf-8")
    try:
        with urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, timeout=15) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001
        return False


BPF_UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"


def analyze_program_info(program_id: str, prog_acc: dict[str, Any] | None,
                         progdata_acc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Pure analyzer for Solana BPF Upgradeable program mutability & upgrade authority."""
    if not prog_acc:
        return {"program_id": program_id, "exists": False, "status": "NOT_FOUND", "risk": "UNKNOWN"}
    executable = bool(prog_acc.get("executable"))
    owner = str(prog_acc.get("owner") or "")
    parsed = ((prog_acc.get("data") or {}).get("parsed") or {})
    ptype = str(parsed.get("type") or "")
    pinfo = parsed.get("info") or {}
    if owner != BPF_UPGRADEABLE_LOADER:
        return {
            "program_id": program_id, "exists": True, "executable": executable, "owner": owner,
            "upgradeable": False, "status": "NON_UPGRADEABLE_LOADER", "risk": "LOW",
        }
    pd_addr = str(pinfo.get("programData") or "")
    if not progdata_acc:
        return {
            "program_id": program_id, "exists": True, "executable": executable, "owner": owner,
            "program_data": pd_addr, "upgradeable": None, "status": "PROGRAMDATA_UNFETCHED", "risk": "UNKNOWN",
        }
    pd_info = (((progdata_acc.get("data") or {}).get("parsed") or {}).get("info") or {})
    authority = pd_info.get("authority")
    slot = pd_info.get("slot")
    upgradeable = bool(authority)
    return {
        "program_id": program_id, "exists": True, "executable": executable, "owner": owner,
        "program_data": pd_addr, "upgradeable": upgradeable,
        "upgrade_authority": authority, "last_deploy_slot": slot,
        "status": "UPGRADEABLE" if upgradeable else "IMMUTABLE",
        "risk": "ELEVATED_UPGRADE_AUTHORITY" if upgradeable else "IMMUTABLE_SAFE",
    }


def audit_program(program_id: str) -> dict[str, Any]:
    r1 = sol_rpc("getAccountInfo", [program_id, {"encoding": "jsonParsed"}])
    v1 = (r1 or {}).get("value")
    pd_val = None
    if isinstance(v1, dict) and v1.get("owner") == BPF_UPGRADEABLE_LOADER:
        pd_addr = ((((v1.get("data") or {}).get("parsed") or {}).get("info") or {}).get("programData"))
        if pd_addr:
            r2 = sol_rpc("getAccountInfo", [pd_addr, {"encoding": "jsonParsed"}])
            pd_val = (r2 or {}).get("value")
    out = analyze_program_info(program_id, v1, pd_val)
    out["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return out


INVOKE_RE = re.compile(r"^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) invoke \[(\d+)\]")
FORBIDDEN_LOG_RE = re.compile(
    r"Instruction:\s*(SetAuthority|ApproveChecked|Approve|Assign)\b", re.IGNORECASE
)


def analyze_simulation(
    sim_value: dict[str, Any] | None,
    allowed_programs: frozenset[str] = SAFE_PROGRAMS,
    pre_lamports: int | None = None,
    post_lamports: int | None = None,
    max_sol_outflow_lamports: int = 0,
) -> dict[str, Any]:
    """Fail-closed pre-flight analyzer for Solana simulateTransaction responses."""
    if not isinstance(sim_value, dict):
        return {"allow": False, "reasons": ["MISSING_SIMULATION_RESULT"], "invoked_programs": []}
    reasons: list[str] = []
    if sim_value.get("err") is not None:
        reasons.append(f"SIMULATION_ERROR: {str(sim_value['err'])[:120]}")
    logs = sim_value.get("logs") or []
    invoked: list[str] = []
    for line in logs:
        if not isinstance(line, str):
            continue
        m_inv = INVOKE_RE.match(line.strip())
        if m_inv:
            pid = m_inv.group(1)
            if pid not in invoked:
                invoked.append(pid)
            if pid not in allowed_programs:
                reasons.append(f"UNALLOWLISTED_PROGRAM_CPI: {pid}")
        m_forb = FORBIDDEN_LOG_RE.search(line)
        if m_forb:
            reasons.append(f"FORBIDDEN_INSTRUCTION_IN_LOGS: {m_forb.group(1)}")
    sol_outflow = 0
    if pre_lamports is not None and post_lamports is not None:
        sol_outflow = max(0, int(pre_lamports) - int(post_lamports))
        if max_sol_outflow_lamports > 0 and sol_outflow > max_sol_outflow_lamports:
            reasons.append(
                f"SOL_OUTFLOW_EXCEEDS_CAP: {sol_outflow/1e9:.6f} > {max_sol_outflow_lamports/1e9:.6f} SOL"
            )
    return {
        "allow": len(reasons) == 0,
        "reasons": reasons,
        "invoked_programs": invoked,
        "units_consumed": int(sim_value.get("unitsConsumed") or 0),
        "sol_outflow_lamports": sol_outflow,
    }


def simulate_guard(
    tx_base64: str,
    allowed_programs: frozenset[str] = SAFE_PROGRAMS,
    max_sol_outflow_sol: float = 0.05,
) -> dict[str, Any]:
    """Run read-only Solana simulateTransaction and evaluate against fail-closed policy."""
    res = sol_rpc(
        "simulateTransaction",
        [tx_base64, {"encoding": "base64", "sigVerify": False, "replaceRecentBlockhash": True}],
    )
    val = (res or {}).get("value") if isinstance(res, dict) else None
    out = analyze_simulation(
        val,
        allowed_programs=allowed_programs,
        max_sol_outflow_lamports=int(round(max_sol_outflow_sol * LAMPORTS_PER_SOL)),
    )
    out["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return out


def diff_program_snapshot(
    prev: dict[str, dict[str, Any]], current: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Detect BPF Upgradeable Loader authority rotations or slot redeployments across snapshots."""
    alerts: list[dict[str, Any]] = []
    for cur in current:
        pid = str(cur.get("program_id") or "")
        old = prev.get(pid)
        if not old:
            continue
        if old.get("upgrade_authority") != cur.get("upgrade_authority"):
            kind = "IMMUTABILITY_LOCKED" if (old.get("upgrade_authority") and not cur.get("upgrade_authority")) else "AUTHORITY_CHANGED"
            alerts.append({
                "severity": "INFO" if kind == "IMMUTABILITY_LOCKED" else "CRITICAL",
                "kind": kind,
                "program_id": pid,
                "old_authority": old.get("upgrade_authority"),
                "new_authority": cur.get("upgrade_authority"),
            })
        if old.get("last_deploy_slot") and cur.get("last_deploy_slot") and old.get("last_deploy_slot") != cur.get("last_deploy_slot"):
            alerts.append({
                "severity": "HIGH",
                "kind": "PROGRAM_REDEPLOYED",
                "program_id": pid,
                "old_slot": old.get("last_deploy_slot"),
                "new_slot": cur.get("last_deploy_slot"),
            })
    return alerts


def watch_programs(
    program_ids: list[str], state_path: pathlib.Path, notify: bool = False
) -> dict[str, Any]:
    prev: dict[str, dict[str, Any]] = {}
    if state_path.is_file():
        try:
            prev = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            prev = {}
    snapshots = []
    for pid in program_ids:
        rep = audit_program(pid)
        rep["label"] = WATCHED_PROGRAMS.get(pid, pid[:8])
        snapshots.append(rep)
    alerts = diff_program_snapshot(prev, snapshots)
    new_state = {s["program_id"]: s for s in snapshots}
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(new_state, indent=2), encoding="utf-8")
    if alerts and notify:
        lines = ["[SolSentinel BPF Drift Alert]"]
        for a in alerts:
            lines.append(f"• {a['severity']} {a['kind']} on {a['program_id'][:10]}..")
        notify_telegram("\n".join(lines))
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checked": len(snapshots),
        "alerts": alerts,
        "programs": snapshots,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SolSentinel: Solana Risk, Rent-Reclaim & Jupiter Quote Sentinel")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_aud = sub.add_parser("audit", help="Read-only Solana wallet, rent-reclaim, delegate & airdrop audit")
    p_aud.add_argument("pubkey", help="Solana base58 public key")
    p_aud.add_argument("--json", action="store_true")
    p_aud.add_argument("--notify", action="store_true")

    p_prog = sub.add_parser("program-audit", help="Read-only BPF Upgradeable Loader authority audit")
    p_prog.add_argument("program_id", help="Solana program base58 ID")

    p_q = sub.add_parser("quote", help="Read-only Jupiter swap quote + price-impact guard")
    p_q.add_argument("--in", dest="in_sym", default="SOL")
    p_q.add_argument("--out", dest="out_sym", default="USDC")
    p_q.add_argument("--amount", type=float, default=1.0)
    p_q.add_argument("--slippage-bps", type=int, default=50)
    p_q.add_argument("--max-impact-pct", type=float, default=1.0)

    p_g = sub.add_parser("guard-check", help="Evaluate a proposed Solana spend against fail-closed policy")
    p_g.add_argument("--sol", type=float, required=True)
    p_g.add_argument("--program", default=JUPITER_V6_PROGRAM)
    p_g.add_argument("--instruction", default="swap")
    p_g.add_argument("--ledger", default="sol_spend_ledger.jsonl")

    p_sim = sub.add_parser("simulate-guard", help="Pre-flight simulateTransaction drainer & CPI guard")
    p_sim.add_argument("tx_base64", help="Base64-encoded unsigned or signed Solana transaction")
    p_sim.add_argument("--max-outflow-sol", type=float, default=0.05)

    p_w = sub.add_parser("watch-programs", help="Continuous BPF Upgradeable Loader drift watcher")
    p_w.add_argument("--state", default="bpf_watch_state.json")
    p_w.add_argument("--notify", action="store_true")
    p_w.add_argument("programs", nargs="*", help="Optional custom program IDs (defaults to flagship DeFi set)")

    args = ap.parse_args(argv)
    if args.cmd == "audit":
        rep = audit_wallet(args.pubkey)
        if args.notify:
            msg = (
                f"[SolSentinel] {rep['wallet'][:8]}..{rep['wallet'][-6:]}\n"
                f"SOL: {rep['sol_balance']} | Risk: {rep['risk_score']} ({len(rep['risk_flags'])} flags)\n"
                f"Empty SPL accounts: {rep['reclaimable_empty_accounts']} (~{rep['reclaimable_sol']} SOL rent reclaimable)\n"
                f"Unknown airdrops: {len(rep['unknown_airdrops'])}"
            )
            rep["telegram_delivered"] = notify_telegram(msg)
        print(json.dumps(rep, indent=2))
        return 0

    if args.cmd == "program-audit":
        print(json.dumps(audit_program(args.program_id), indent=2))
        return 0

    if args.cmd == "quote":
        rep = fetch_jupiter_quote(args.in_sym, args.out_sym, args.amount, args.slippage_bps, args.max_impact_pct)
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("guard_pass") else 1

    if args.cmd == "guard-check":
        guard = SolanaSpendGuard(
            pathlib.Path(args.ledger),
            max_per_tx_sol=float(os.environ.get("SOL_MAX_PER_TX", "0") or 0),
            max_day_sol=float(os.environ.get("SOL_MAX_DAY", "0") or 0),
            max_total_sol=float(os.environ.get("SOL_MAX_TOTAL", "0") or 0),
        )
        ok, reason = guard.authorize(int(round(args.sol * LAMPORTS_PER_SOL)), args.program, args.instruction)
        print(json.dumps({"allow": ok, "reason": reason}, indent=2))
        return 0 if ok else 1

    if args.cmd == "simulate-guard":
        rep = simulate_guard(args.tx_base64, max_sol_outflow_sol=args.max_outflow_sol)
        print(json.dumps(rep, indent=2))
        return 0 if rep.get("allow") else 1

    if args.cmd == "watch-programs":
        pids = args.programs or list(WATCHED_PROGRAMS.keys())
        rep = watch_programs(pids, pathlib.Path(args.state), notify=args.notify)
        print(json.dumps(rep, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
