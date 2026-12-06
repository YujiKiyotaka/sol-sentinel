# SolSentinel v1.1.2 — Fail-Closed Solana Wallet Risk, Token-2022, Rent-Reclaim & BPF Upgrade-Authority Sentinel

> Zero-dependency Python 3.12 CLI, library, Telegram sentinel, and public read-only web demo for Solana Mainnet-Beta security auditing, SPL rent recovery discovery, Token-2022 dangerous extension scanning, BPF Upgradeable Loader authority monitoring, pre-flight `simulateTransaction` drainer blocking, Jupiter route price-impact verification, and fail-closed agent spend governance. `[V]`

- **Live Read-Only Mainnet Demo:** http://138.68.186.4:8092/
- **Public Repository:** https://github.com/YujiKiyotaka/sol-sentinel
- **License:** MIT (`LICENSE`) · **Security Scope:** `DISCLAIMER.md`

## Capabilities (Verified on Solana Mainnet-Beta, 2026-12-06)

1. **Read-Only Wallet & SPL / Token-2022 Risk Audit (`audit <pubkey>`):**
   - Queries Solana Mainnet-Beta JSON-RPC (`getBalance` + `getTokenAccountsByOwner` for both `Tokenkeg...` and `TokenzQd...` Token-2022).
   - **Rent-Reclaim Calculator:** enumerates zero-balance SPL token accounts locking `~0.00203928 SOL` rent each.
   - **Drainer & Token-2022 Risk Flags:** flags active SPL `delegate` (`delegatedAmount > 0`), foreign `closeAuthority`, frozen accounts, and Token-2022 `permanentDelegate`, `transferHook`, `transferFeeConfig`, and `nonTransferable` extensions.
   - **Inbound Airdrop Scanner:** separates known liquid mints (`SOL`, `USDC`, `USDT`, `USDG`, `JUP`, `BONK`, `WIF`, `PYTH`, `JTO`) from unknown inbound SPL mints.
2. **BPF Upgradeable Loader Program Auditor & Drift Watcher (`program-audit` / `watch-programs`):**
   - Inspects any Solana program account and resolves its `programData` account to verify whether the deployed program is **`IMMUTABLE`** (`authority == null`) or **`UPGRADEABLE`** (exposing exact `upgradeAuthority` pubkey and `lastDeploySlot`).
   - Continuously tracks flagship Solana DeFi protocols (Jupiter v6, Raydium V4, Drift v2, Kamino Lending) and fires Telegram alerts on `AUTHORITY_CHANGED` or `PROGRAM_REDEPLOYED`.
3. **Pre-Flight `simulateTransaction` Drainer & CPI Guard (`simulate-guard <tx_base64>`):**
   - Simulates transactions read-only (`sigVerify=false`) and fail-closes on simulation errors, hidden CPI calls to unallowlisted programs, forbidden instructions (`SetAuthority`, `Approve`, `ApproveChecked`, `Assign`), or SOL outflows exceeding caps.
4. **Jupiter Swap Quote & Slippage Guard (`quote`):**
   - Fetches live Solana routes via Jupiter API (`lite-api.jup.ag/swap/v1/quote`) and rejects routes exceeding `--max-impact-pct`.
5. **Fail-Closed `SolanaSpendGuard` (`guard-check`), Autonomous Capital Agent (`capital_agent.py`) & Hardened Public Web Demo (`sol_sentinel_web.py`):**
   - Default-deny when spend caps (`SOL_MAX_PER_TX`, `SOL_MAX_DAY`, `SOL_MAX_TOTAL`) are unset; append-only JSONL ledger; deterministic dry-run paper-trading capital agent (`/api/agent`); rate-limited public web UI with strict base58 validation & security headers.

## Quick Start

```bash
# Run deterministic unit test suite (43 assertions, zero network calls)
python3 test_sol_sentinel.py

# Run fail-closed Autonomous Capital Agent dry-run cycle (live Jupiter + BPF + SpendGuard)
python3 capital_agent.py --capital-sol 1.0 --max-impact-pct 0.5

# Audit any Solana mainnet wallet (read-only)
python3 sol_sentinel.py audit vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg

# Audit BPF Upgradeable Loader authority of Jupiter v6
python3 sol_sentinel.py program-audit JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4

# Run continuous BPF upgrade-authority drift watcher across flagship DeFi programs
python3 sol_sentinel.py watch-programs --state bpf_watch_state.json

# Live Jupiter SOL -> USDC quote with 1.0% max price-impact guard
python3 sol_sentinel.py quote --in SOL --out USDC --amount 1.0 --max-impact-pct 1.0

# Run reproducible Solana Mainnet-Beta latency & security benchmark
python3 bench_sol_sentinel.py --write-metrics METRICS.md

# Start read-only public web UI & JSON API (rate-limited, zero secrets)
python3 sol_sentinel_web.py
```

## Measured Mainnet Verification (2026-12-06 UTC) `[V]`

- `test_sol_sentinel.py`: **43/43 PASS (0 failed, 0.0% false-positive rate on labeled security fixtures)**.
- Full reproducible Mainnet-Beta latency & BPF authority snapshot: see [`METRICS.md`](METRICS.md).
- `sol_sentinel.py quote --in SOL --out USDC --amount 1.0`: `1.0 SOL -> 61.140151 USDC`, `price_impact_pct: 0.0249%`, `guard_pass: true`.
- `sol_sentinel.py watch-programs`: Live BPF authority snapshot verified across Jupiter Aggregator v6 (`slot 475,802,870`), Raydium V4 (`slot 445,763,204`), Drift v2, and Kamino Lending.
- `sol_sentinel.py audit vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg`: `0.039869364 SOL`, `8` SPL accounts (`1` known USDC `$127.11`, `6` unknown inbound mints, `1` rent-reclaimable empty account locking `0.00203928 SOL`, `risk_score: CLEAN`).
- Public Demo HTTP health & program audit verified live (`HTTP 200`): `http://138.68.186.4:8092/health`.

## Disclaimer & License

See `DISCLAIMER.md` (read-only heuristic tool; not a substitute for a formal smart-contract audit) and `LICENSE` (MIT).
