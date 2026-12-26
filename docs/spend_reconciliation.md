# Spend Reconciliation

AgentGuard records estimated and actual spend in integer nano-GBP (`cost_nano`) inside `data/guard_state.db`. Because provider pricing and FX rates (`USD_TO_GBP`) can change over time, reconcile recorded spend periodically against your provider's bill.

## Procedure

1. **Check rate freshness:** Confirm the date in `core/pricing_meta.py` (`RATES_LAST_CHECKED`) and verify `USD_TO_GBP` plus per-model token prices in `.env`.
2. **Export period totals from the ledger:**
   ```bash
   .venv/bin/python -m core.storage estimated
   ```
   Compare daily and monthly totals from the console or `usage_totals` table against the provider's usage dashboard for the same UTC dates.
3. **Investigate differences:**
   - **Estimated spend higher than provider bill:** Usually timeouts, cancellations, or network errors charged at the reservation bound. After confirming the bill, use `core.storage write-off-estimated --apply --before <ISO-timestamp>`.
   - **Recorded spend lower than provider bill:** Usually stale token prices, stale `USD_TO_GBP`, or calls sent outside AgentGuard. Update rates immediately and review model blocks.
4. **Update `RATES_LAST_CHECKED`** after verifying prices so staleness warnings clear.
