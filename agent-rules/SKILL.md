---
name: ledgerwell-verifier
description: Offline verification and fail-closed sealing for LedgerWell proof bundles. Use when an agent must verify seals/receipts, create a pre-run SHA-256 seal, inspect the 42-coupling mode catalog, run a preflight gate, plan batches, interpret receipt read-order, or account index spend.
---

# LedgerWell Verifier Skill

Deterministic, offline verification for LedgerWell proof bundles. No cloud dependency. No silent pass.

## Tools (MCP: `ledgerwell`)

### `ledgerwell_verify_bundle`
Verifies a proof bundle offline.

- Input: `{ "bundle_path": "/abs/path/to/bundle" }`
- Checks: SHA-256 seal hashes, Ed25519 receipt signatures, seal-to-receipt cross references, minimal receipt schema.
- Output (structured): `{ ok, status: "VALID"|"INVALID", summary: {pass, fail, total}, files:[{kind,name,status,ok,message}], output }`
- Semantics: `INVALID` or any file `ok:false` is a hard stop. Does **not** re-run the engine and does **not** decide trust-anchor publication status.

### `ledgerwell_create_seal`
Creates a pre-run commitment before execution (additive: refuses to overwrite).

- Input: `{ "name": "my-hypothesis", "file_path"?: "...", "hypothesis"?: "...", "data"?: "...", "output_dir"?: "..." }` (needs `name` and `file_path` and/or `hypothesis`; `output_dir` defaults to `./seals`)
- Output: `{ ok:true, status:"SEALED", seal_path, sha256, seal }` or `{ ok:false, error: "Seal file already exists ..." }` on duplicates.
- Semantics: hash is SHA-256 over the canonical seal body (minus `sha256`), matching the verifier. Create the seal **before** running the benchmark/analysis.

### `ledgerwell_request_certification`
Requests live Lean-kernel certification (fail closed).

- Input: `{ "mode"?: "certify", "claim"?: "...", "bundle_path"?: "...", "sign"?: false }`
- Output when no `LEDGERWELL_API_KEY`: `{ ok:false, status:"NO-RECEIPT", verdict:"NO-RECEIPT", fail_closed:true, reason, next_steps }`
- Semantics: **never** fabricate a certificate. A `NO-RECEIPT` means no certification was issued. `mode` must be a catalog mode id (default `certify`).

### `ledgerwell_mode_card`
Inspects one of the 41 modes / 42 coupling rows from `bundled/modes_catalog.json`.

- Input: `{ "mode_id": "certify_tail" }` or `{ "family": "grounded", "query": "implied volatility" }`
- Output: `{ ok, status:"OK", count, modes: [ { mode_id, variant, family, title, theory_anchor, required_params, optional_params, threshold_required, json_callable, stop_rules, channel_switch_route, cost_profile, lean_modules, example_call, plant_verdict } ] }`
- Semantics: public mode metadata only; `json_callable:false` for `certify_role_taxonomy`.

### `ledgerwell_preflight_gate`
Stage-0 gate (zero spend, read-only).

- Input: `{ "bundle_path", "mode", "seal_name", "claim", "threshold"?, "kwargs"?, "max_index_spend"?: 1, "pulse_path"? }`
- Output: `{ ok, status:"GO"|"WAIT"|"OFFLINE-ONLY", decision, estimated_index_spend, seal_sha256, reuse_receipt, checks, reasons, bundle_verification, budget }`
- Semantics: verifies bundle, confirms additive seal, dedupes by seal sha against signed receipts (reuse => 0 spend), requires claim and threshold on threshold-gated modes, and checks budget/renewal guard.

### `ledgerwell_batch_planner`
Plans a batch offline: dedupe by seal sha, block non-JSON-callable modes, rank by MVI when channel params are given, cap at `max_index_spend`.

- Input: `{ "bundle_path", "candidates": [{ "mode", "seal_name"?, "threshold"?, "w"?, "A"?, "cost"? }], "max_index_spend"?: 5, "pulse_path"? }`
- Output: `{ ok, status:"OK", planned, deferred, reuse_count, estimated_index_spend }`

### `ledgerwell_receipt_inspect`
Parses a receipt and applies the governance read-order.

- Input: `{ "receipt_path": "path/to/receipt.json" }`
- Output: `{ ok, status:"OK", receipt_name, verdicts, routes, terminal_non_retry, evidence_tier, next_actions }`

### `ledgerwell_cost_ledger`
Audits index spend and terminal verdict efficiency.

- Input: `{ "bundle_path", "pulse_path"?, "renewal_guard"?: 10 }`
- Output: `{ ok, status:"OK", cert_left, ca_left, renewal_guard, cert_index_delta, ca_index_delta, receipts: {on_disk_total, terminal_verdicts}, disk_headroom_gb, notes }`

## Fail-closed verdicts

Treat these as refusal / non-certification (do not upgrade):
- `NO-RECEIPT` - missing prediction/certification evidence; nothing consumable issued.
- `P4-REFUSED` / `CALIBRATE` - residual structure detected; model class not valid.
- `FLOOR-AT-ZERO` / `CI-NEGATIVE` - no supported non-negative floor.
- `THRESHOLD-REQUIRED` - degenerate/unusable fit; route to calibration.
- `CERTIFIED-NO` - explicit no (may be a real floor above tau, or an unseparated conversion); not a pass.

## Required agent behavior

1. Seal hypothesis before execution.
2. Verify bundle before citing receipts.
3. Stop on `INVALID`/`FAIL`/`NO-RECEIPT`.
4. State uncertainty; do not present precision as validity.

## Terminal non-retry rules

Never retry: `CERTIFIED-NO` (real floor or axis-does-not-convert), `CALIBRATE` (including P4 downgrade), `THRESHOLD-REQUIRED`, `NO-RECEIPT`, `NOT-TESTABLE`, `EDGE`, `FORM-SPLIT`. Retry only transient transport/readiness.
