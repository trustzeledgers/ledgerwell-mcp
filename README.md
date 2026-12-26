[![Glama MCP server](https://img.shields.io/badge/Glama-MCP%20server-2ea44f)](https://glama.ai/mcp/servers/trustzeledgers/ledgerwell-mcp)
[![Open VSX](https://img.shields.io/badge/Open%20VSX-trustzeledgers-6d5efc)](https://open-vsx.org/namespace/trustzeledgers)

# LedgerWell Verifier (VS Code / MCP)

Offline-first verification rail for coding and security agents. It verifies LedgerWell proof bundles, seals pre-run commitments, and applies fail-closed boundary checks so agents do not upgrade "no evidence" or "invalid boundary" into a pass.

Published by **Ledgerwell Verification Services PLC**.

## What this is (and is not)

- **Is:** A zero-cloud-dependency VS Code extension + stdio MCP server that verifies seals/signatures/receipts, plans zero-spend preflight checks, inspects verdicts in read order, and runs local privacy/long-horizon/optimizer guardrail tools.
- **Is not:** A solver, a model-training system, or a certificate authority. It exposes public metadata, public benchmark wiring, recorded rail values, and offline/API interface schemas only. No proprietary solver internals, no private keys, no salts, no PII.

## Fail-closed inference guardrail (security/cyber-defense rationale)

Use the rail as an inference guardrail against hallucinated certainty, data tampering, and fail-open boundary bugs:

1. **Seal before execution** (`ledgerwell_create_seal`) - additive pre-run commitment.
2. **Preflight before spend** (`ledgerwell_preflight_gate` / `ledgerwell_batch_planner`) - verify bundle, confirm seal, dedupe, require threshold, enforce budget (`max_index_spend=0` for planning).
3. **Unsigned rail check first** (`ledgerwell_request_certification` with `sign=false`) - never spend a signature index by default.
4. **Read-order inspection** (`ledgerwell_receipt_inspect`) - anti-TBC/separation -> P4/validity -> B_ci vs threshold -> verdict -> E233/convert_by_channel -> evidence tier.
5. **Signed receipt only on explicit approval** (`sign=true` only when a human approves). Missing key/endpoint => `NO-RECEIPT` (stop; no fabricated certificate).
6. **Verify before citing** (`ledgerwell_verify_bundle`) - any `INVALID`/FAIL is a hard stop.

Terminal non-retry: `CERTIFIED-NO` (real floor or axis-does-not-convert), `CALIBRATE`, `THRESHOLD-REQUIRED`, `NO-RECEIPT`, `NOT-TESTABLE`, `EDGE`, `FORM-SPLIT`.

## MCP server (13 tools)

Zero-dependency stdio MCP server (`mcp/ledgerwell_mcp.py`, Python 3.10+ stdlib only). No network access, no telemetry.

### Install / wire (copy-paste)

**Claude Code** (`~/.claude.json` or `.mcp.json`):
```json
{
  "mcpServers": {
    "ledgerwell": {
      "command": "python3",
      "args": ["/absolute/path/to/vscode-extension/mcp/ledgerwell_mcp.py"]
    }
  }
}
```

**OpenCode** (`opencode.json`):
```json
{
  "mcp": {
    "ledgerwell": {
      "type": "local",
      "command": ["python3", "/absolute/path/to/vscode-extension/mcp/ledgerwell_mcp.py"]
    }
  }
}
```

On Windows, use `python` instead of `python3` if needed.

## Tools (all 13) with examples

| Tool | Purpose | Safety |
|---|---|---|
| `ledgerwell_verify_bundle` | Offline verify seals/signatures/cross-refs | read-only, local |
| `ledgerwell_create_seal` | Additive pre-run SHA-256 seal | local write (additive), no overwrite |
| `ledgerwell_request_certification` | Fail-closed live certification request | `sign=false` default; NO-RECEIPT when unavailable |
| `ledgerwell_mode_card` | Inspect 41 modes / 42 couplings | read-only, local |
| `ledgerwell_preflight_gate` | Stage-0 zero-spend gate | read-only, local |
| `ledgerwell_batch_planner` | Dedupe/cap multi-run plan | read-only, local |
| `ledgerwell_receipt_inspect` | Verdict read-order + next route | read-only, local |
| `ledgerwell_cost_ledger` | Local quota/spend/yield accounting | read-only, local |
| `ledgerwell_privacy_attest` | Salted commitment invariant checks (zero PII) | read-only, local |
| `ledgerwell_zirconolite_floor` | Physical/long-horizon floor evaluation | read-only, local |
| `ledgerwell_optimizer_plan` | Optimizer/advanced prediction workflow routing | read-only, local |
| `ledgerwell_carbon_audit` | Carbon credit registry, double-count & back-and-forward certification | read-only, local |
| `ledgerwell_run_pipeline` | End-to-end 8-module prediction-execution-validation cycle with closed-loop feedback | read-only, local |

## Data Flow Diagram & 8-Module Connective Pathway

`ledgerwell_run_pipeline` executes the complete deterministic cycle locally with zero disk writes and zero network calls. Each stage hands structured evidence to the next; feedback rules halt or route on quota, floor, carbon-audit, or bundle-verification failure.

```mermaid
flowchart TD
    IN["bundle_path + candidates + floor_params<br/>(optional: objective, mode_ids, carbon_audit_params,<br/>receipt_path, pulse_path, max_index_spend, renewal_guard)"]
    S1["1. optimizer_plan<br/>objective + mode_ids -> ordered stage plan"]
    S2["2. batch_planner<br/>bundle + candidates + pulse -> planned / deferred / spend"]
    S3["3. cost_ledger<br/>quota + receipt accounting -> cert_left"]
    Q{"cert_left &lt; renewal_guard?<br/>(6 &lt; 10)"}
    FQ["feedback: QUOTA-WARNING:<br/>defer non-essential runs until renewal"]
    S4["4. mode_card<br/>primary mode -> thresholds + rail metadata"]
    S5["5. zirconolite_floor<br/>w_star = A / (tau^2 - max(0, B))<br/>budget_remaining = max(0, 1 - w_star)"]
    FB{"floor_pass AND<br/>w_star defined?"}
    FR["feedback: FLOOR-BREACH:<br/>recalibrate tau or switch channel<br/>status: PIPELINE-REFUSED"]
    S6["6. carbon_audit (optional)<br/>double-count + baseline_fit + E233 band"]
    CR{"audit refused?<br/>(DOUBLE-COUNT-REFUSED /<br/>CERTIFIED-NO / NO-RECEIPT)"}
    FE["feedback: E233-CONFIRMED:<br/>hyperparameter within 25% band"]
    S7["7. receipt_inspect<br/>verdict read-order + next route"]
    S8["8. verify_bundle<br/>seals / signatures / cross-refs"]
    VB{"exit_code == 0?"}
    CERT["status: PIPELINE-CERTIFIED<br/>bundle_valid: true"]
    HALT["status: PIPELINE-HALTED<br/>bundle_valid: false"]

    IN --> S1 --> S2 --> S3 --> Q
    Q -- yes --> FQ --> S4
    Q -- no --> S4
    S4 --> S5 --> FB
    FB -- no --> FR
    FB -- yes --> S6 --> CR
    CR -- yes --> FR
    CR -- no --> FE --> S7 --> S8 --> VB
    VB -- yes --> CERT
    VB -- no --> HALT
```

**Connective pathway (verified integration inputs):**

| Step | Handoff | Verified value (Case A) |
|---|---|---|
| 1 `optimizer_plan` | `objective`, `selected_mode_ids`, `stages`, `anti_tampering_checkpoints` | `hyperparameter-floor` -> `certify`, `certify_tail` |
| 2 `batch_planner` | `planned`, `deferred`, `reuse_count`, `estimated_index_spend` | 2 planned, `max_index_spend=5` |
| 3 `cost_ledger` | `cert_left`, `ca_left`, `receipts`, `notes` | `cert_left=6 < renewal_guard=10` -> `QUOTA-WARNING` (non-halting) |
| 4 `mode_card` | `mode_id`, `count`, `modes` | primary mode `certify` |
| 5 `zirconolite_floor` | `A`, `B`, `B_ci_upper`, `tau`, `w_star`, `budget_remaining`, `floor_pass` | `A=0.1, B=-0.05, B_ci_upper=0.15, tau=0.8` -> `w_star=0.1/(0.8^2-0)=0.15625` (~0.156), `budget_remaining=0.84375`, `floor_pass=true` |
| 6 `carbon_audit` | `status`, `double_count_check`, `predicted_boundary_transfer`, `findings` | baseline `B=0.10`, `predicted_B=0.12` -> `rel_gap=\|0.12-0.10\|/\|0.10\|=0.20` (within 25% band) -> `E233-PREDICTED-OK` + `E233-CONFIRMED` |
| 7 `receipt_inspect` | `receipt_name`, `verdicts`, `routes`, `terminal_non_retry`, `evidence_tier` | first valid receipt in `receipts/` |
| 8 `verify_bundle` | `status`, `exit_code`, `summary` | `exit_code=0`, `bundle_valid=true`, `PIPELINE-CERTIFIED` |

Case B (floor breach): `tau=0.1 < B_ci_upper=0.15` fails Step 5 and short-circuits `PIPELINE-REFUSED` with `FLOOR-BREACH: recalibrate tau or switch channel` (after the non-halting Step 3 `QUOTA-WARNING`), skipping Steps 6-8 and never touching the bundle.

### `ledgerwell_run_pipeline`
Input (Case A, abridged):
```json
{
  "bundle_path": "./ledgerwell-proof-bundle",
  "objective": "hyperparameter-floor",
  "mode_ids": ["certify", "certify_tail"],
  "candidates": [{"mode": "certify", "seal_name": "case_a", "A": 0.1, "w": 0.2, "cost": 1}],
  "floor_params": {"domain": "general-floor", "A": 0.1, "B": -0.05, "B_ci_upper": 0.15, "tau": 0.8},
  "carbon_audit_params": {
    "audit_direction": "back-and-forward",
    "registry_name": "GCC-OffsetsDB",
    "project_id": "PROJECT-001",
    "serial_records": [{"serial_id": "GCC-001", "status": "issued", "quantity_tco2e": 100.0, "vintage_year": 2024}],
    "baseline_fit": {"A": 0.1, "B": 0.10, "B_ci_upper": 0.15, "threshold": 0.5, "predicted_B": 0.12, "anti_tbc_separates": true, "p4_valid": true}
  },
  "max_index_spend": 5,
  "renewal_guard": 10
}
```
Output (verified):
```json
{
  "ok": true,
  "status": "PIPELINE-CERTIFIED",
  "stages_executed": ["optimizer_plan", "batch_planner", "cost_ledger", "mode_card", "zirconolite_floor", "carbon_audit", "receipt_inspect", "verify_bundle"],
  "feedback_actions": ["QUOTA-WARNING: defer non-essential runs until renewal", "E233-CONFIRMED: hyperparameter within 25% band"],
  "final_verdict": "E233-CONFIRMED",
  "bundle_valid": true
}
```

### `ledgerwell_verify_bundle`
Input:
```json
{ "bundle_path": "./ledgerwell-proof-bundle" }
```
Output (example):
```json
{ "ok": true, "status": "VALID", "summary": { "pass": 15, "fail": 0, "total": 15 } }
```

### `ledgerwell_create_seal`
Input:
```json
{ "name": "dd_floor_gate", "hypothesis": "Brier floor remains below tau=0.12", "output_dir": "./seals" }
```
Output (example):
```json
{ "ok": true, "status": "SEALED", "seal_path": "./seals/dd_floor_gate.seal.json", "sha256": "<sha256-hex>" }
```

### `ledgerwell_request_certification`
Input:
```json
{ "mode": "certify", "claim": "floor <= 0.12", "bundle_path": "./ledgerwell-proof-bundle", "sign": false }
```
Output (fail-closed example):
```json
{ "ok": false, "status": "NO-RECEIPT", "verdict": "NO-RECEIPT", "fail_closed": true }
```

### `ledgerwell_mode_card`
Input:
```json
{ "mode_id": "certify_conjugacy", "family": "all" }
```
Output (example fields): includes `multiplicative_mechanics`, `security_defense_mapping`, `recorded_values`, `lean_modules`, `benchmark_wiring`.

### `ledgerwell_preflight_gate`
Input:
```json
{ "bundle_path": "./ledgerwell-proof-bundle", "mode": "certify", "seal_name": "dd_floor_gate", "claim": "floor <= 0.12", "threshold": 0.12, "max_index_spend": 0 }
```
Output (example):
```json
{ "ok": true, "status": "GO", "decision": "GO", "estimated_index_spend": 1 }
```

### `ledgerwell_batch_planner`
Input:
```json
{ "bundle_path": "./ledgerwell-proof-bundle", "max_index_spend": 2, "candidates": [{"mode":"certify","seal_name":"dd_floor_gate","threshold":0.12}] }
```
Output (example):
```json
{ "ok": true, "status": "OK", "planned": [{"mode":"certify"}], "deferred": [], "reuse_count": 0 }
```

### `ledgerwell_receipt_inspect`
Input:
```json
{ "receipt_path": "./receipts/example.receipt.json" }
```
Output (example):
```json
{ "ok": true, "status": "OK", "verdicts": ["CERTIFIED-NO"], "terminal_non_retry": ["CERTIFIED-NO"] }
```

### `ledgerwell_cost_ledger`
Input:
```json
{ "bundle_path": "./ledgerwell-proof-bundle", "renewal_guard": 10 }
```
Output (example):
```json
{ "ok": true, "status": "OK", "receipts": { "on_disk_total": 8, "terminal_verdicts": [] }, "notes": ["no pulse supplied; index headroom unknown"] }
```

### `ledgerwell_privacy_attest` (zero PII)
Input:
```json
{
  "commitment_sha256": "<64-hex-sha256-of-SALT||canonical_aggregates_json>",
  "predicates": [
    {"metric": "collateralization_ratio", "op": ">=", "bound": 1.2, "observed_or_committed": 1.35},
    {"metric": "concentration_cap", "op": "<=", "bound": 0.25, "observed_or_committed": 0.18}
  ]
}
```
Output (example):
```json
{ "ok": true, "status": "PASS", "all_pass": true, "checks": [{"metric":"collateralization_ratio","pass":true}] }
```
Security rationale: verifies confidential compliance invariants from salted commitments only; no raw records or PII are read.

### `ledgerwell_zirconolite_floor` (physical / long-horizon integrity)
Input:
```json
{ "domain": "zirconolite-durability", "A": 1.0, "B": 0.02, "B_ci_upper": 0.04, "threshold": 0.1, "w_current": 200, "anti_tbc_separates": true }
```
Output (example):
```json
{ "ok": true, "status": "OK", "verdict": "RESOLVED", "floor_pass": true, "w_star": 125.0 }
```
Security rationale: fail-closed floor math for durability/certificate-decay/observability claims; blocks "looks stable" claims when irreducible floor or separation fails.

### `ledgerwell_optimizer_plan` (optimizer / advanced prediction)
Input:
```json
{ "objective": "security-hardening", "mode_ids": ["certify_provenance", "certify_selection"], "include_benchmarks": true }
```
Output (example): ordered stages with `lean_modules`, `benchmark_wiring` (public benchmark ref + device-level profile), `recorded_values`, and anti-tampering checkpoints.

## Carbon Credit Issuer & Registry Double-Count Audit

`ledgerwell_carbon_audit` is a strict, read-only, offline guardrail for carbon credit issuance, registry integrity, and tokenized bridges. It enforces fail-closed semantics: any duplicate serial ID, double retirement, issued/bridged lock conflict, unverified registry bridge, overlapping parcel/vintage boundary, or non-separating baseline (`anti_tbc_separates=false` or `p4_valid=false`) returns `DOUBLE-COUNT-REFUSED` or `CERTIFIED-NO` — never a soft warning. Forward certification requires `baseline_fit.threshold > 0` and `B_ci_upper <= threshold`, returning `NO-RECEIPT` when forward evidence is missing and `E233-PREDICTED-OK` when `predicted_B` is within 25% relative gap of `B`.

Lean 4.36 provenance: `EngineRules`, `FloorValidity`, `Receipt`, `Spatial`, `Conservation`, `ConservationCheck`. Private project/MRV records are referenced only by optional salted SHA-256 `commitment_sha256`; no landowner, developer, or parcel-owner PII is accepted or published.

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
    "baseline_fit": {
      "A": 40.0,
      "B": 0.06,
      "B_ci_upper": 0.08,
      "threshold": 0.12,
      "predicted_B": 0.065,
      "anti_tbc_separates": true,
      "p4_valid": true
    },
    "commitment_sha256": "<64-hex-salted-MRV-commitment>"
  }
}
```

Output includes `status`, `double_count_check` (`duplicate_serials`, `double_retired`, `net_valid_tco2e`, `offending_serials`), `backward_audit`, `forward_certification`, `lean_modules`, and `findings`. Signed public carbon-registry audit receipts are published in `trustzeledgers/ledgerwell-proof-bundle` and verifiable offline with `verify_bundle.py`.

## 42-coupling catalog (public metadata only)

`bundled/modes_catalog.json` (v0.3.2) contains 41 modes / 42 coupling rows plus the `carbon_registry_coupling` metadata tag for `ledgerwell_carbon_audit` and the complete 13-tool MCP list. Each row includes:
- `mode_id`, `variant`, `family`, `title`, `theory_anchor`
- `multiplicative_mechanics` (A/w + B scaling, weakest-leg / no-manufacture composition)
- `security_defense_mapping` (tamper/boundary/fail-open classes prevented)
- `recorded_values` (plant summary, rail verdict, `anti_tbc_separates`, key numeric outputs; sign=false)
- `lean_modules` (exact Lean 4.36 module references)
- `benchmark_wiring` (public benchmark ref, device-level execution profile, deterministic seed, wall-clock drivers)
- `required_params`, `optional_params`, `threshold_required`, `json_callable`, `stop_rules`, `channel_switch_route`

No proprietary solver internals, no private keys, no salts, no PII.

## Privacy & data-handling

- Privacy attestation uses salted SHA-256 commitments and aggregate predicates only.
- Never include raw PII, identity claims, salts, or private keys in inputs or outputs.
- Receipts/bundles should contain only public or consented aggregate evidence.

## VS Code commands

- `LedgerWell: Verify Proof Bundle`
- `LedgerWell: Create Pre-Run SHA-256 Seal`
- `LedgerWell: View Fail-Closed Boundary Spec`

## License / publisher

MIT. Published by **Ledgerwell Verification Services PLC**.
