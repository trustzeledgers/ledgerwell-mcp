# LedgerWell Agent Rules (Claude / coding agents)

Use this snippet in `AGENTS.md`, `CLAUDE.md`, Cursor Rules, Windsurf Rules, or Cline rules when working on quantitative/risk code, security-sensitive code, or any workflow that produces claims, floors, or benchmark results.

## Fail-Closed Inference Guardrail (required)

Treat the LedgerWell rail as a guardrail against hallucinated certainty, data tampering, and fail-open boundary bugs:

1. **Seal before execution.** Create a pre-run commitment with `ledgerwell_create_seal` (or write a `.seal.json`) recording the hypothesis, input reference, and timestamp. Do not compute first and seal later.
2. **Preflight before spend.** Run `ledgerwell_preflight_gate` (or `ledgerwell_batch_planner` for multiple candidates) to confirm bundle integrity, additive seal, dedupe, threshold completeness, and budget/index guard. Use `max_index_spend=0` for planning.
3. **Unsigned rail check first.** If live certification is needed, call `ledgerwell_request_certification` with `sign=false` unless explicitly approved. Never spend a signature index by default.
4. **Read-order inspection.** Use `ledgerwell_receipt_inspect` and apply read order: anti-TBC/separation -> P4/validity -> B_ci vs threshold -> verdict -> E233/convert_by_channel -> evidence tier. Treat `NO-RECEIPT`, `P4-REFUSED`, `CI-NEGATIVE`, `FLOOR-AT-ZERO`, `THRESHOLD-REQUIRED`, or `CALIBRATE` as refusal to certify. `CERTIFIED-NO` is an explicit refusal/boundary outcome, not a pass.
5. **Signed receipt only when approved.** Only request a signed receipt (`sign=true`) after preflight is GO and a human explicitly approves spend. If `LEDGERWELL_API_KEY` is missing or the call cannot be made, report `NO-RECEIPT` and stop; do not fabricate a certificate.
6. **Verify before citing.** Run `ledgerwell_verify_bundle` on any proof bundle before citing its receipts. Treat `INVALID` or any per-file `FAIL` as a hard stop.

## Security Hardening Recipe

- Use `ledgerwell_mode_card` to select a security-relevant mode (for example provenance, selection, discrimination, tail) and review `security_defense_mapping` and `stop_rules`.
- Seal the exact input/config with `ledgerwell_create_seal`.
- Run `ledgerwell_preflight_gate` (unsigned, zero-spend planning first). Refuse on missing seal, invalid bundle, threshold gaps, or budget guard.
- For confidential aggregates, run `ledgerwell_privacy_attest` on salted SHA-256 commitments only (no PII/raw records).
- Only after GO + explicit approval, request signed certification. Inspect receipt and route by fail-closed verdict; never retry terminal non-retry verdicts.

## Privacy Attestation Recipe (zero PII)

- Compute a salted commitment externally: `SHA256(SALT || canonical_aggregates_json)` (keep salts private; never commit them).
- Call `ledgerwell_privacy_attest` with `commitment_sha256` and policy predicates (metric/op/bound/observed_or_committed). Optionally pass `receipt_path` to bind to a signed receipt commitment.
- Treat any predicate failure or commitment mismatch as `REFUSE`. Do not expose raw records or identity data.

## Zirconolite / Long-Horizon Integrity Floor Recipe

- Use `ledgerwell_mode_card` to inspect materials/long-horizon couplings and their recorded rail values.
- Call `ledgerwell_zirconolite_floor` with `A`, `B`, `B_ci_upper`, `threshold` (tau > 0), optional `w_current`, and `anti_tbc_separates`.
- If verdict is `CERTIFIED-NO`, `THRESHOLD-REQUIRED`, or `SPEND`, treat as fail-closed boundary (do not certify). Use `ledgerwell_optimizer_plan` / `ledgerwell_batch_planner` to plan next safe checks.

## Optimizer / Benchmark Coupling Recipe

- Call `ledgerwell_optimizer_plan` with objective (`inference-guardrail`, `security-hardening`, `hyperparameter-floor`, `multi-channel-mvi`, or `cross-family-transfer`) and optional `mode_ids`.
- Use returned Lean modules, public benchmark wiring, device-level cost profiles, and anti-tampering checkpoints to design the run.
- Pass candidate runs to `ledgerwell_batch_planner` to dedupe by seal hash and cap index spend.
- Record results with `ledgerwell_cost_ledger` and keep terminal non-retry verdicts terminal.

## Carbon Credit & Registry Audit Rules (fail-closed)

When auditing carbon credit issuances, retirements, tokenized bridges, or baseline/permanence claims:

1. **Never certify unverified serials.** Call `ledgerwell_carbon_audit` with `audit_direction`, `registry_name`, `project_id`, and `serial_records`. Require unique serial IDs, positive quantities, valid statuses (`issued`, `retired`, `bridged`, `cancelled`), and no double retirement.
2. **Fail closed on double counting.** Any duplicate serial, double-retired serial, issued/bridged lock conflict, overlapping parcel/vintage boundary, or unverified bridge returns `DOUBLE-COUNT-REFUSED` or `CERTIFIED-NO`. Never downgrade to a warning or manually reconcile credits.
3. **Fail closed on non-separating baselines.** When `baseline_fit` is supplied, `anti_tbc_separates` and `p4_valid` must both be `true`. Forward certification additionally requires `threshold > 0` and `B_ci_upper <= threshold`; missing forward evidence returns `NO-RECEIPT`.
4. **Handle E233 boundary transfers honestly.** `E233-PREDICTED-OK` means `predicted_B` is within 25% relative gap of `B`: it is a predicted boundary transfer, not a fitted or signed certificate.
5. **Zero PII / no private tapes.** Private landowner/developer/MRV records are represented only by a salted SHA-256 `commitment_sha256`; never publish names, parcels with owner identity, keys, or salts.
6. **Lean provenance.** Reference `EngineRules`, `FloorValidity`, `Receipt`, `Spatial`, `Conservation`, `ConservationCheck` from the catalog's `carbon_registry_coupling` entry.

## MCP wiring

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

## v0.3.2 Tooling (13 tools)

- `ledgerwell_verify_bundle` - offline bundle verification (signatures, seals, cross-references).
- `ledgerwell_create_seal` - additive pre-run SHA-256 seal (no overwrite).
- `ledgerwell_request_certification` - fail-closed live certification (`sign=false` default).
- `ledgerwell_mode_card` - inspect 41 modes / 42 couplings from catalog.
- `ledgerwell_preflight_gate` - Stage-0 zero-spend gate before certification.
- `ledgerwell_batch_planner` - dedupe/cap multi-run plans by seal hash and budget.
- `ledgerwell_receipt_inspect` - verdict read-order and next route.
- `ledgerwell_cost_ledger` - local quota/spend/yield accounting.
- `ledgerwell_privacy_attest` - salted commitment invariant checks (zero PII).
- `ledgerwell_zirconolite_floor` - physical/long-horizon integrity floor evaluation.
- `ledgerwell_optimizer_plan` - optimizer/advanced prediction workflow routing.
- `ledgerwell_carbon_audit` - strict carbon credit registry, double-count, and back-and-forward certification.
- `ledgerwell_run_pipeline` - deterministic 8-module prediction-execution-validation cycle with closed-loop feedback.

Terminal non-retry rules: never retry `CERTIFIED-NO` (real floor or axis-does-not-convert), `CALIBRATE`, `THRESHOLD-REQUIRED`, `NO-RECEIPT`, `NOT-TESTABLE`, `EDGE`, or `FORM-SPLIT`. Retry only transient transport/readiness.
