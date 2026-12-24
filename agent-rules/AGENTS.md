# LedgerWell Agent Rules (drop-in)

Use this snippet in `AGENTS.md`, `CLAUDE.md`, Cursor Rules, Windsurf Rules, or Cline rules when working on quantitative/risk code that produces claims, floors, or benchmark results.

## Rule

When a task involves a risk floor, benchmark claim, statistical threshold, model boundary, or any number that could be treated as certified:

1. **Seal before execution.** Before running the benchmark/analysis, create a pre-run commitment with `ledgerwell_create_seal` (or write a `.seal.json`) recording the hypothesis, input reference, and timestamp. Do not compute first and seal later.
2. **Verify offline before trusting a bundle.** Run `ledgerwell_verify_bundle` on any proof bundle before citing its receipts. Treat `INVALID` or any per-file `FAIL` as a hard stop.
3. **Fail closed.** Treat `NO-RECEIPT`, `P4-REFUSED`, `CI-NEGATIVE`, `FLOOR-AT-ZERO`, `THRESHOLD-REQUIRED`, or `CALIBRATE` as refusal to certify. Do not upgrade them to "pass". `CERTIFIED-NO` is an explicit refusal/boundary outcome, not a success.
4. **No silent certification.** If live certification is requested and `ledgerwell_request_certification` returns `NO-RECEIPT` (for example missing `LEDGERWELL_API_KEY`), report the NO-RECEIPT and stop; do not fabricate a certificate.
5. **Separate precision from validity.** A tight confidence interval is not model validity. Require the validity/structure gate result before calling a floor consumable.

## MCP wiring (10 seconds)

```json
{
  "mcpServers": {
    "ledgerwell": {
      "command": "python3",
      "args": ["path/to/vscode-extension/mcp/ledgerwell_mcp.py"]
    }
  }
}
```

Use `python` instead of `python3` on Windows if needed.

## v0.2.0 Workflow (4-stage methodology & cost governance)

1. `ledgerwell_mode_card` - select the mode/coupling (41 modes / 42 coupling rows in `bundled/modes_catalog.json`).
2. `ledgerwell_create_seal` - seal the hypothesis/input before execution (additive: refuses to overwrite).
3. `ledgerwell_preflight_gate` (or `ledgerwell_batch_planner`) - Stage-0 gate: verify bundle, confirm additive seal, dedupe by seal sha, require claim/threshold for threshold-gated modes, check budget/renewal guard and `max_index_spend`.
4. `ledgerwell_request_certification` (with `sign=false` unless explicitly approved) - live Lean-kernel certification only when preflight says GO.
5. `ledgerwell_verify_bundle` - audit existing receipts offline.
6. `ledgerwell_receipt_inspect` - interpret read-order (anti-TBC -> P4 -> B_ci vs threshold -> verdict -> E233 -> convert_by_channel -> tier) and the next route.
7. `ledgerwell_cost_ledger` - account certificate/CA index spend and terminal verdict efficiency.

Terminal non-retry rules: never retry `CERTIFIED-NO` (real floor or axis-does-not-convert), `CALIBRATE` (including P4 downgrade), `THRESHOLD-REQUIRED`, `NO-RECEIPT`, `NOT-TESTABLE`, `EDGE`, or `FORM-SPLIT`. Retry only transient transport/readiness.
