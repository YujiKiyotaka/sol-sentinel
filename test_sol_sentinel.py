#!/usr/bin/env python3
"""Unit tests for SolSentinel (zero network calls; verifies every safety invariant)."""
from __future__ import annotations

import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import sol_sentinel as S  # noqa: E402

OWNER = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
ATTACKER = "Bad1111111111111111111111111111111111111111"
PASSED = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name} ({detail})")


def run_tests() -> int:
    # 1. Token account analyzer: rent reclaim + delegate risk + foreign closeAuthority + unknown airdrop
    sample = [
        {"pubkey": "accEmpty1", "account": {"lamports": 2039280, "data": {"parsed": {"info": {
            "mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "tokenAmount": {"amount": "0", "uiAmount": 0.0}, "state": "initialized"}}}}},
        {"pubkey": "accEmpty2", "account": {"lamports": 2039280, "data": {"parsed": {"info": {
            "mint": "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263",
            "tokenAmount": {"amount": "0", "uiAmount": 0.0}, "state": "initialized"}}}}},
        {"pubkey": "accDelegate", "account": {"lamports": 2039280, "data": {"parsed": {"info": {
            "mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            "tokenAmount": {"amount": "50000000", "uiAmount": 50.0},
            "delegate": ATTACKER, "delegatedAmount": {"amount": "50000000"}, "state": "initialized"}}}}},
        {"pubkey": "accCloseAuth", "account": {"lamports": 2039280, "data": {"parsed": {"info": {
            "mint": "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN",
            "tokenAmount": {"amount": "1000000", "uiAmount": 1.0},
            "closeAuthority": ATTACKER, "state": "initialized"}}}}},
        {"pubkey": "accUnknownDrop", "account": {"lamports": 2039280, "data": {"parsed": {"info": {
            "mint": "UnknownMint99999999999999999999999999999999",
            "tokenAmount": {"amount": "42000000", "uiAmount": 42.0}, "state": "initialized"}}}}},
    ]
    rep = S.analyze_token_accounts(sample, owner=OWNER)
    check("counts all 5 token accounts", rep["total_accounts"] == 5)
    check("detects 2 rent-reclaimable empty accounts", rep["reclaimable_empty_accounts"] == 2)
    check("computes exact 0.00407856 SOL reclaimable", abs(rep["reclaimable_sol"] - 0.00407856) < 1e-9)
    check("detects active SPL delegate drain risk", any(f["kind"] == "ACTIVE_SPL_DELEGATE" for f in rep["risk_flags"]))
    check("detects foreign closeAuthority risk", any(f["kind"] == "FOREIGN_CLOSE_AUTHORITY" for f in rep["risk_flags"]))
    check("marks risk_score CRITICAL on HIGH flags", rep["risk_score"] == "CRITICAL")
    check("detects 1 unknown inbound airdrop mint", len(rep["unknown_airdrops"]) == 1)
    check("tracks 2 known holdings (USDC, JUP)", len(rep["known_holdings"]) == 2)

    clean = S.analyze_token_accounts([sample[0]], owner=OWNER)
    check("clean account reports CLEAN risk_score", clean["risk_score"] == "CLEAN")

    # 2. Fail-closed SolanaSpendGuard
    with tempfile.TemporaryDirectory() as td:
        lp = pathlib.Path(td) / "ledger.jsonl"

        # Default deny when no caps set
        g0 = S.SolanaSpendGuard(lp)
        ok, why = g0.authorize(1_000_000, S.JUPITER_V6_PROGRAM, "swap")
        check("unconfigured guard fails closed", not ok and "fail-closed" in why)

        g = S.SolanaSpendGuard(lp, max_per_tx_sol=0.1, max_day_sol=0.2, max_total_sol=0.35)
        ok, _ = g.authorize(50_000_000, S.JUPITER_V6_PROGRAM, "swap", "test")
        check("allows bounded swap on Jupiter v6", ok)

        ok, why = g.authorize(10_000, S.SPL_TOKEN_PROGRAM, "SetAuthority")
        check("hard-blocks SetAuthority in every mode", not ok and "HARD_BLOCKED" in why)

        ok, why = g.authorize(10_000, S.SPL_TOKEN_PROGRAM, "ApproveChecked")
        check("hard-blocks ApproveChecked in every mode", not ok and "HARD_BLOCKED" in why)

        ok, why = g.authorize(10_000, ATTACKER, "swap")
        check("blocks unknown program ID", not ok and "allowlist" in why)

        ok, why = g.authorize(150_000_000, S.JUPITER_V6_PROGRAM, "swap")
        check("blocks spend above max_per_tx", not ok and "max_per_tx" in why)

        ok, why = g.authorize(0, S.JUPITER_V6_PROGRAM, "swap")
        check("blocks zero-lamport misconfiguration", not ok)

        g.record(90_000_000, S.JUPITER_V6_PROGRAM, "sig1", "swap1")
        g.record(90_000_000, S.JUPITER_V6_PROGRAM, "sig2", "swap2")
        ok, why = g.authorize(50_000_000, S.JUPITER_V6_PROGRAM, "swap")
        check("enforces 24h daily spend ceiling", not ok and "max_day" in why)

        # Lifetime cap check with wider daily cap
        g_life = S.SolanaSpendGuard(lp, max_per_tx_sol=0.5, max_day_sol=1.0, max_total_sol=0.25)
        ok, why = g_life.authorize(80_000_000, S.JUPITER_V6_PROGRAM, "swap")
        check("enforces lifetime spend ceiling", not ok and "max_total" in why)

    # 3. BPF Upgradeable Loader program authority analyzer
    up_prog = {"executable": True, "owner": S.BPF_UPGRADEABLE_LOADER,
               "data": {"parsed": {"type": "program", "info": {"programData": "PD111"}}}}
    pd_mutable = {"data": {"parsed": {"info": {"authority": OWNER, "slot": 300123456}}}}
    pd_immut = {"data": {"parsed": {"info": {"authority": None, "slot": 300123456}}}}
    r_mut = S.analyze_program_info("ProgA", up_prog, pd_mutable)
    r_imm = S.analyze_program_info("ProgB", up_prog, pd_immut)
    r_miss = S.analyze_program_info("ProgC", None, None)
    check("flags upgradeable BPF program authority", r_mut["status"] == "UPGRADEABLE" and r_mut["upgrade_authority"] == OWNER)
    check("verifies immutable BPF program (null authority)", r_imm["status"] == "IMMUTABLE" and r_imm["risk"] == "IMMUTABLE_SAFE")
    check("handles missing program account cleanly", r_miss["status"] == "NOT_FOUND")

    # 4. Token-2022 dangerous extensions (permanentDelegate, transferHook, transferFee, nonTransferable)
    t22_sample = [
        {"pubkey": "accT22Perm", "account": {"lamports": 2039280, "data": {"parsed": {"info": {
            "mint": "MintT22Perm1111111111111111111111111111111",
            "tokenAmount": {"amount": "100", "uiAmount": 0.0001}, "state": "initialized",
            "extensions": [
                {"extension": "permanentDelegate", "state": {"delegate": ATTACKER}},
                {"extension": "transferHook", "state": {"programId": ATTACKER}},
                {"extension": "transferFeeAmount", "state": {"withheldAmount": 5}},
                {"extension": "nonTransferableAccount", "state": {}},
            ]}}}}},
    ]
    t22 = S.analyze_token_accounts(t22_sample, owner=OWNER)
    kinds = {f["kind"] for f in t22["risk_flags"]}
    check("detects Token-2022 permanentDelegate", "TOKEN2022_PERMANENT_DELEGATE" in kinds)
    check("detects Token-2022 transferHook", "TOKEN2022_TRANSFER_HOOK" in kinds)
    check("detects Token-2022 transferFee", "TOKEN2022_TRANSFER_FEE" in kinds)
    check("detects Token-2022 nonTransferable", "TOKEN2022_NON_TRANSFERABLE" in kinds)
    check("Token-2022 dangerous extensions escalate risk to CRITICAL", t22["risk_score"] == "CRITICAL")

    # 5. Pre-flight simulateTransaction drainer & CPI guard
    sim_ok = S.analyze_simulation(
        {"err": None, "unitsConsumed": 45000, "logs": [
            f"Program {S.JUPITER_V6_PROGRAM} invoke [1]",
            f"Program {S.SPL_TOKEN_PROGRAM} invoke [2]",
            "Program log: Instruction: TransferChecked",
            f"Program {S.SPL_TOKEN_PROGRAM} success",
            f"Program {S.JUPITER_V6_PROGRAM} success",
        ]},
        pre_lamports=1_000_000_000, post_lamports=990_000_000, max_sol_outflow_lamports=50_000_000,
    )
    check("allows clean allowlisted Jupiter simulation within outflow cap", sim_ok["allow"] and sim_ok["sol_outflow_lamports"] == 10_000_000)

    sim_drainer = S.analyze_simulation(
        {"err": None, "unitsConsumed": 12000, "logs": [
            f"Program {S.SPL_TOKEN_PROGRAM} invoke [1]",
            "Program log: Instruction: SetAuthority",
        ]}
    )
    check("hard-blocks SetAuthority detected in simulation logs", not sim_drainer["allow"] and any("FORBIDDEN_INSTRUCTION" in r for r in sim_drainer["reasons"]))

    sim_cpi = S.analyze_simulation(
        {"err": None, "unitsConsumed": 22000, "logs": [
            f"Program {S.JUPITER_V6_PROGRAM} invoke [1]",
            f"Program {ATTACKER} invoke [2]",
        ]}
    )
    check("blocks hidden CPI to unallowlisted program", not sim_cpi["allow"] and any("UNALLOWLISTED_PROGRAM_CPI" in r for r in sim_cpi["reasons"]))

    sim_outflow = S.analyze_simulation(
        {"err": None, "logs": [f"Program {S.SYSTEM_PROGRAM} invoke [1]"]},
        pre_lamports=1_000_000_000, post_lamports=800_000_000, max_sol_outflow_lamports=50_000_000,
    )
    check("blocks unexpected SOL outflow above simulation cap", not sim_outflow["allow"] and any("SOL_OUTFLOW_EXCEEDS_CAP" in r for r in sim_outflow["reasons"]))

    sim_err = S.analyze_simulation({"err": {"InstructionError": [0, "Custom"]}, "logs": []})
    check("blocks failed simulation error", not sim_err["allow"])

    # 6. BPF Upgradeable Loader drift watcher
    prev_snap = {"ProgA": {"program_id": "ProgA", "upgrade_authority": OWNER, "last_deploy_slot": 100}}
    cur_snap = [{"program_id": "ProgA", "upgrade_authority": ATTACKER, "last_deploy_slot": 150}]
    alerts = S.diff_program_snapshot(prev_snap, cur_snap)
    check("alerts CRITICAL on upgradeAuthority rotation", any(a["kind"] == "AUTHORITY_CHANGED" and a["severity"] == "CRITICAL" for a in alerts))
    check("alerts HIGH on program redeploy slot change", any(a["kind"] == "PROGRAM_REDEPLOYED" and a["new_slot"] == 150 for a in alerts))

    # 7. Base58 validator & Web Demo RateLimiter
    import sol_sentinel_web as W
    import capital_agent as CA
    check("accepts valid Solana base58 pubkey", S.is_valid_base58(OWNER))
    check("rejects SSRF/malformed pubkey", not S.is_valid_base58("http://169.254.169.254/latest"))
    lim = W.RateLimiter(max_req=2, window_s=60.0)
    check("web rate limiter allows within burst and blocks excess", lim.allow("1.2.3.4", 10.0) and lim.allow("1.2.3.4", 11.0) and not lim.allow("1.2.3.4", 12.0))

    # 8. Autonomous Capital Agent deterministic policy & risk halts
    q_good_usdc = {"ok": True, "guard_pass": True, "out_ui": 61.1, "price_impact_pct": 0.02, "route_hops": 1}
    q_good_usdg = {"ok": True, "guard_pass": True, "out_ui": 61.3, "price_impact_pct": 0.01, "route_hops": 1}
    q_bad = {"ok": True, "guard_pass": False, "out_ui": 55.0, "price_impact_pct": 4.2, "route_hops": 3}

    d1 = CA.evaluate_capital_intent(1.0, q_good_usdc, q_good_usdg)
    check("selects highest risk-adjusted stablecoin route (USDG)", d1["action"] == "PAPER_REBALANCE_SOL_TO_USDG" and d1["proposed_sol"] == 0.25)

    d2 = CA.evaluate_capital_intent(1.0, q_good_usdc, None)
    check("falls back cleanly to USDC when USDG quote absent", d2["action"] == "PAPER_REBALANCE_SOL_TO_USDC" and d2["program_id"] == S.JUPITER_V6_PROGRAM)

    d3 = CA.evaluate_capital_intent(1.0, q_good_usdc, q_good_usdg, wallet_risk_score="CRITICAL")
    check("halts capital agent when wallet risk is CRITICAL", d3["action"] == "HALT_WALLET_RISK" and d3["proposed_sol"] == 0.0)

    d4 = CA.evaluate_capital_intent(1.0, q_good_usdc, q_good_usdg, bpf_alerts=[{"severity": "CRITICAL", "kind": "AUTHORITY_CHANGED"}])
    check("halts capital agent on CRITICAL BPF authority drift", d4["action"] == "HALT_PROTOCOL_DRIFT" and d4["proposed_sol"] == 0.0)

    d5 = CA.evaluate_capital_intent(1.0, q_bad, None, max_impact_pct=0.5)
    check("holds capital when no route passes price-impact ceiling", d5["action"] == "HOLD_UNSAFE_LIQUIDITY" and d5["proposed_sol"] == 0.0)

    d6 = CA.evaluate_capital_intent(0.0, q_good_usdc, q_good_usdg)
    check("holds cleanly on zero capital", d6["action"] == "HOLD_ZERO_CAPITAL")

    q_zero_imp = {"ok": True, "guard_pass": True, "out_ui": 60.35, "price_impact_pct": 0.0, "route_hops": 1}
    d7 = CA.evaluate_capital_intent(1.0, q_zero_imp, None)
    check("accepts 0.0% zero-slippage Jupiter route without falsy fallback bug", d7["action"] == "PAPER_REBALANCE_SOL_TO_USDC" and d7["price_impact_pct"] == 0.0)

    print(f"\nRESULT: {'PASS' if FAILED == 0 else 'FAIL'} ({PASSED} passed, {FAILED} failed)")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_tests())
