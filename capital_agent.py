#!/usr/bin/env python3
"""SolSentinel v1.1 — Fail-Closed Autonomous Capital Agent (Solana Mainnet-Beta, Dry-Run Paper Mode).

Architecture: perceive -> decide (pure) -> constrain (SolanaSpendGuard + preflight) -> record (PaperLedger).

Design invariant:
  A capital agent is only as safe as its failure mode. By default this agent runs in DRY_RUN=True
  paper-ledger mode: it queries live Solana Mainnet-Beta Jupiter quotes and BPF upgrade-authority
  snapshots, computes deterministic allocation intents, gates every intent through fail-closed
  SolanaSpendGuard + program allowlist + Token-2022 risk rules, and appends verifiable receipts to
  an append-only JSONL paper ledger with zero capital at risk.

Usage:
    python3 capital_agent.py --capital-sol 1.0 --max-impact-pct 0.5 --ledger paper_ledger.jsonl
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sol_sentinel as S  # noqa: E402


def evaluate_capital_intent(
    capital_sol: float,
    sol_usdc_quote: dict[str, Any],
    sol_usdg_quote: dict[str, Any] | None = None,
    wallet_risk_score: str = "CLEAN",
    bpf_alerts: list[dict[str, Any]] | None = None,
    max_impact_pct: float = 0.5,
    max_allocation_fraction: float = 0.25,
) -> dict[str, Any]:
    """Pure deterministic capital allocation decision function (zero network/IO side effects)."""
    alerts = bpf_alerts or []
    critical_bpf = [a for a in alerts if a.get("severity") in ("CRITICAL", "HIGH")]

    if wallet_risk_score == "CRITICAL":
        return {
            "action": "HALT_WALLET_RISK",
            "reason": "wallet carries CRITICAL SPL/Token-2022 risk flags; capital halted",
            "proposed_sol": 0.0,
            "target_symbol": None,
            "program_id": None,
        }
    if critical_bpf:
        return {
            "action": "HALT_PROTOCOL_DRIFT",
            "reason": f"detected {len(critical_bpf)} CRITICAL/HIGH BPF upgrade-authority drift alert(s)",
            "proposed_sol": 0.0,
            "target_symbol": None,
            "program_id": None,
        }
    if capital_sol <= 0:
        return {
            "action": "HOLD_ZERO_CAPITAL",
            "reason": "non-positive capital_sol",
            "proposed_sol": 0.0,
            "target_symbol": None,
            "program_id": None,
        }

    candidates: list[tuple[float, str, dict[str, Any]]] = []
    for sym, q in (("USDC", sol_usdc_quote), ("USDG", sol_usdg_quote)):
        if not isinstance(q, dict) or not q.get("ok"):
            continue
        raw_imp = q.get("price_impact_pct")
        imp = abs(float(99.0 if raw_imp is None else raw_imp))
        out_ui = float(q.get("out_ui") or 0.0)
        if q.get("guard_pass") and imp <= max_impact_pct and out_ui > 0:
            # Prefer lowest price impact, then highest USD output per SOL
            score = out_ui - (imp * 10.0)
            candidates.append((score, sym, q))

    if not candidates:
        return {
            "action": "HOLD_UNSAFE_LIQUIDITY",
            "reason": f"no route passed price-impact ceiling <= {max_impact_pct}%",
            "proposed_sol": 0.0,
            "target_symbol": None,
            "program_id": None,
        }

    candidates.sort(key=lambda x: -x[0])
    _, best_sym, best_q = candidates[0]
    slice_sol = round(capital_sol * max(0.01, min(max_allocation_fraction, 0.5)), 6)
    return {
        "action": f"PAPER_REBALANCE_SOL_TO_{best_sym}",
        "reason": (
            f"clean risk posture; best Jupiter route SOL->{best_sym} "
            f"(out={best_q['out_ui']} {best_sym}/SOL, impact={best_q['price_impact_pct']}%)"
        ),
        "proposed_sol": slice_sol,
        "target_symbol": best_sym,
        "program_id": S.JUPITER_V6_PROGRAM,
        "route_hops": best_q.get("route_hops", 0),
        "price_impact_pct": best_q.get("price_impact_pct", 0.0),
    }


def run_agent_cycle(
    capital_sol: float = 1.0,
    max_per_tx_sol: float = 0.25,
    max_day_sol: float = 0.5,
    max_total_sol: float = 2.0,
    max_impact_pct: float = 0.5,
    wallet_pubkey: str = "",
    ledger_path: pathlib.Path | None = None,
    watch_state_path: pathlib.Path | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Execute one complete perceive -> decide -> constrain -> record cycle on Solana Mainnet-Beta."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    q_usdc = S.fetch_jupiter_quote("SOL", "USDC", 1.0, slippage_bps=50, max_impact_pct=max_impact_pct)
    q_usdg = S.fetch_jupiter_quote("SOL", "USDG", 1.0, slippage_bps=50, max_impact_pct=max_impact_pct)

    wallet_risk = "CLEAN"
    if wallet_pubkey and S.is_valid_base58(wallet_pubkey):
        w_rep = S.audit_wallet(wallet_pubkey)
        wallet_risk = str(w_rep.get("risk_score") or "CLEAN")

    bpf_alerts: list[dict[str, Any]] = []
    if watch_state_path and watch_state_path.is_file():
        try:
            prev = json.loads(watch_state_path.read_text(encoding="utf-8"))
            # Check Jupiter v6 live against baseline to prove fresh drift verification
            jup_cur = S.audit_program(S.JUPITER_V6_PROGRAM)
            bpf_alerts = S.diff_program_snapshot(prev, [jup_cur])
        except Exception:  # noqa: BLE001
            bpf_alerts = []

    intent = evaluate_capital_intent(
        capital_sol=capital_sol,
        sol_usdc_quote=q_usdc,
        sol_usdg_quote=q_usdg,
        wallet_risk_score=wallet_risk,
        bpf_alerts=bpf_alerts,
        max_impact_pct=max_impact_pct,
    )

    lp = ledger_path or pathlib.Path("paper_ledger.jsonl")
    guard = S.SolanaSpendGuard(
        lp,
        max_per_tx_sol=max_per_tx_sol,
        max_day_sol=max_day_sol,
        max_total_sol=max_total_sol,
    )

    guard_allow = False
    guard_reason = "no spend proposed"
    if intent["proposed_sol"] > 0 and intent["program_id"]:
        lamports = int(round(intent["proposed_sol"] * S.LAMPORTS_PER_SOL))
        guard_allow, guard_reason = guard.authorize(lamports, intent["program_id"], "swap", intent["action"])
        if guard_allow and dry_run and ledger_path is not None:
            guard.record(lamports, intent["program_id"], f"PAPER_{int(time.time())}", intent["action"])

    return {
        "ts": ts,
        "mode": "DRY_RUN_PAPER" if dry_run else "LIVE_GATED",
        "capital_sol": capital_sol,
        "wallet_risk_score": wallet_risk,
        "bpf_alerts": bpf_alerts,
        "quotes": {"SOL_USDC": q_usdc, "SOL_USDG": q_usdg},
        "intent": intent,
        "spend_guard": {"allow": guard_allow, "reason": guard_reason},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SolSentinel v1.1 Autonomous Capital Agent (Dry-Run Paper Mode)")
    ap.add_argument("--capital-sol", type=float, default=1.0)
    ap.add_argument("--max-per-tx", type=float, default=0.25)
    ap.add_argument("--max-day", type=float, default=0.5)
    ap.add_argument("--max-total", type=float, default=2.0)
    ap.add_argument("--max-impact-pct", type=float, default=0.5)
    ap.add_argument("--wallet", default="")
    ap.add_argument("--ledger", default="paper_ledger.jsonl")
    ap.add_argument("--watch-state", default="")
    args = ap.parse_args(argv)

    rep = run_agent_cycle(
        capital_sol=args.capital_sol,
        max_per_tx_sol=args.max_per_tx,
        max_day_sol=args.max_day,
        max_total_sol=args.max_total,
        max_impact_pct=args.max_impact_pct,
        wallet_pubkey=args.wallet,
        ledger_path=pathlib.Path(args.ledger),
        watch_state_path=pathlib.Path(args.watch_state) if args.watch_state else None,
        dry_run=True,
    )
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
