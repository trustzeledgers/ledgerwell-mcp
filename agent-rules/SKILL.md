---
name: ledgerwell-verifier
description: "Fail-closed verification guardrail for coding and security agents: seal pre-run inputs, preflight before spend, inspect verdicts in read order, and use privacy/zirconolite/optimizer/carbon-registry audit tools without exposing secrets or PII."
---

# LedgerWell Verifier Skill (v0.3.2)

Use this skill when a task produces a risk floor, benchmark claim, security boundary, privacy invariant, or long-horizon integrity claim.

## Core guardrail (fail-closed)

1. **Seal before execution** - `ledgerwell_create_seal` (additive; never overwrite).
2. **Preflight before spend** - `ledgerwell_preflight_gate` or `ledgerwell_batch_planner` (`max_index_spend=0` for planning).
3. **Unsigned rail check first** - `ledgerwell_request_certification` with `sign=false` unless explicitly approved.
4. **Read-order inspection** - `ledgerwell_receipt_inspect`: anti-TBC/separation -> P4/validity -> B_ci vs threshold -> verdict -> E233/convert_by_channel -> evidence tier.
5. **Signed receipt only on approval** - request `sign=true` only after GO + explicit human approval. Missing key/endpoint -> `NO-RECEIPT` (stop, do not fabricate).
6. **Verify before citing** - `ledgerwell_verify_bundle`; any `INVALID`/FAIL is a hard stop.

Never upgrade `NO-RECEIPT`, `P4-REFUSED`, `CI-NEGATIVE`, `FLOOR-AT-ZERO`, `THRESHOLD-REQUIRED`, or `CALIBRATE` to pass. `CERTIFIED-NO` is an explicit refusal/boundary outcome. Terminal non-retry: `CERTIFIED-NO`, `CALIBRATE`, `THRESHOLD-REQUIRED`, `NO-RECEIPT`, `NOT-TESTABLE`, `EDGE`, `FORM-SPLIT`.

## Tools (12)

| Tool | Purpose | Key inputs |
|---|---|---|
| `ledgerwell_verify_bundle` | Offline bundle verification | `bundle_path` |
| `ledgerwell_create_seal` | Additive pre-run SHA-256 seal | `name`, `file_path`/`hypothesis` |
| `ledgerwell_request_certification` | Fail-closed live certification | `mode`, `claim`, `bundle_path?`, `sign=false` |
| `ledgerwell_mode_card` | Inspect 41 modes / 42 couplings | `mode_id?`, `family?`, `query?` |
| `ledgerwell_preflight_gate` | Stage-0 zero-spend gate | `bundle_path`, `mode`, `seal_name`, `claim`, `threshold?` |
| `ledgerwell_batch_planner` | Dedupe/cap multi-run plan | `bundle_path`, `candidates`, `max_index_spend` |
| `ledgerwell_receipt_inspect` | Verdict read-order + next route | `receipt_path` |
| `ledgerwell_cost_ledger` | Local quota/spend/yield accounting | `bundle_path`, `pulse_path?` |
| `ledgerwell_privacy_attest` | Salted commitment invariant checks (zero PII) | `commitment_sha256`, `predicates`, `receipt_path?` |
| `ledgerwell_zirconolite_floor` | Physical/long-horizon floor evaluation | `domain`, `A`,`B`,`B_ci_upper`,`threshold` |
| `ledgerwell_optimizer_plan` | Optimizer/prediction workflow routing | `objective`, `mode_ids?`, `include_benchmarks` |
| `ledgerwell_carbon_audit` | Carbon registry, double-count & back-and-forward certification | `audit_direction`, `registry_name`, `project_id`, `serial_records`, `baseline_fit?`, `commitment_sha256?` |

## Security hardening recipe

- Pick mode via `ledgerwell_mode_card` (review `security_defense_mapping`, `stop_rules`, `lean_modules`).
- Seal inputs (`ledgerwell_create_seal`).
- Preflight (`ledgerwell_preflight_gate`, `max_index_spend=0` for planning). Stop on invalid bundle/missing seal/threshold gap/budget guard.
- Use `ledgerwell_privacy_attest` for confidential aggregates (salted SHA-256 only; no PII/raw records).
- Only after GO + explicit approval: `ledgerwell_request_certification` (`sign=true` only when approved).
- Inspect receipt (`ledgerwell_receipt_inspect`) and account (`ledgerwell_cost_ledger`).

## Privacy attestation recipe (zero PII)

```json
{
  "name": "ledgerwell_privacy_attest",
  "arguments": {
    "commitment_sha256": "<64-hex-sha256>",
    "predicates": [
      {"metric": "collateralization_ratio", "op": ">=", "bound": 1.2, "observed_or_committed": 1.35}
    ]
  }
}
```
Returns deterministic PASS/REFUSE per invariant. No raw records or identity data are read.

## Zirconolite / long-horizon integrity floor recipe

```json
{
  "name": "ledgerwell_zirconolite_floor",
  "arguments": {
    "domain": "zirconolite-durability",
    "A": 1.0,
    "B": 0.02,
    "B_ci_upper": 0.04,
    "threshold": 0.1,
    "w_current": 200,
    "anti_tbc_separates": true
  }
}
```
Fail-closed: `CERTIFIED-NO`/`SPEND`/`THRESHOLD-REQUIRED` means do not certify.

## Optimizer / benchmark coupling recipe

```json
{
  "name": "ledgerwell_optimizer_plan",
  "arguments": {
    "objective": "security-hardening",
    "mode_ids": ["certify_provenance", "certify_selection"],
    "include_benchmarks": true
  }
}
```
Use the returned Lean modules, benchmark wiring, device-level cost profiles, and anti-tampering checkpoints; then feed candidates to `ledgerwell_batch_planner`.

## Carbon Credit & Registry Audit Rules (fail-closed)

- Never certify unverified serials: run `ledgerwell_carbon_audit` with `audit_direction` (`backward`, `forward`, `back-and-forward`), `registry_name`, `project_id`, and `serial_records`.
- Fail closed with `DOUBLE-COUNT-REFUSED` or `CERTIFIED-NO` on duplicate serials, double retirement, issued/bridged lock conflicts, unverified bridges, overlapping parcel/vintage boundaries, or failed baseline separation (`anti_tbc_separates=false` or `p4_valid=false`).
- Forward certification requires `threshold > 0` and `B_ci_upper <= threshold`; missing forward evidence returns `NO-RECEIPT`.
- `E233-PREDICTED-OK` is a predicted boundary transfer (`predicted_B` within 25% relative gap of `B`), not a signed certificate.
- Zero PII: private project/MRV tapes are referenced only by salted SHA-256 `commitment_sha256`; no keys, salts, or landowner/developer identities.

```json
{
  "name": "ledgerwell_carbon_audit",
  "arguments": {
    "audit_direction": "back-and-forward",
    "registry_name": "Verra-VCS",
    "project_id": "VCS-1234",
    "serial_records": [
      {"serial_id": "VCS-1234-2021-0001", "vintage_year": 2021, "quantity_tco2e": 1200, "status": "issued"},
      {"serial_id": "VCS-1234-2021-0002", "vintage_year": 2021, "quantity_tco2e": 800, "status": "retired"}
    ],
    "baseline_fit": {"A": 40.0, "B": 0.06, "B_ci_upper": 0.08, "threshold": 0.12, "predicted_B": 0.065, "anti_tbc_separates": true, "p4_valid": true}
  }
}
```
Lean modules: `EngineRules`, `FloorValidity`, `Receipt`, `Spatial`, `Conservation`, `ConservationCheck`.

## Safety

- No private keys, no salts, no PII, no proprietary solver internals.
- No local path/secret leakage in outputs.
- Treat unsigned checks as previews; signed receipts only with explicit approval.
