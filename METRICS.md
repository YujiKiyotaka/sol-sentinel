# SolSentinel — Reproducible Mainnet-Beta Benchmark (`METRICS.md`)

- **Measured UTC:** `2026-12-06T17:35:54Z` `[V]`
- **Command:** `python3 bench_sol_sentinel.py --write-metrics METRICS.md`
- **Dependencies:** Python 3.12 standard library only (0 external packages)

## 1. Deterministic Security & Guard Suite

- **Result:** `RESULT: PASS (43 passed, 0 failed)` (`exit=0`, runtime `75.4 ms`) `[V]`
- **False-positive / false-negative rate on 43 labeled fixtures:** `0 / 43 (0.0%)` (covers SPL delegate, foreign `closeAuthority`, Token-2022 `permanentDelegate`/`transferHook`/`transferFee`/`nonTransferable`, exact `0.00203928 SOL` rent math, `simulateTransaction` hidden CPI/drainer blocking, BPF authority drift, SSRF pubkey validation, fail-closed `SolanaSpendGuard`, and `0.0%` price-impact edge case). `[V]`

## 2. Live Solana Mainnet-Beta RPC Latency

| Operation | Runs | p50 (ms) | p95 (ms) | Live Result |
|---|---:|---:|---:|---|
| `audit_wallet` (`vines1vz..`) | 3 | 106.0 | 139.4 | `8 SPL`, `1 rent-reclaimable`, risk=`CLEAN` |
| `audit_program` (4 Tier-1 DeFi programs) | 1 | 955.5 | 955.5 | `4/4` BPF Upgradeable Loader accounts inspected |
| `capital_agent.run_agent_cycle` (`1.0 SOL` paper) | 1 | 165.8 | 165.8 | action=`PAPER_REBALANCE_SOL_TO_USDC`, guard=`True` |

## 3. Live BPF Upgradeable Loader Watchlist Snapshot

| Protocol | Program ID | Risk | Last Deployed Slot | Upgrade Authority |
|---|---|---|---:|---|
| Jupiter Aggregator v6 | `JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4` | `ELEVATED_UPGRADE_AUTHORITY` | `475802870` | `CvQZZ23qYDWF2RUp..` |
| Raydium Liquidity Pool V4 | `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8` | `ELEVATED_UPGRADE_AUTHORITY` | `445763204` | `FytDrVzDybM1TwFQ..` |
| Drift Protocol v2 | `dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH` | `ELEVATED_UPGRADE_AUTHORITY` | `429731225` | `8jj7zJgdr5bDndc7..` |
| Kamino Lending | `KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD` | `ELEVATED_UPGRADE_AUTHORITY` | `472935074` | `GzFgdRJXmawPhGeB..` |
