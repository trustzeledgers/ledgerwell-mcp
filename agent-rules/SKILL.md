---
name: ledgerwell-verifier
description: Offline verification and fail-closed sealing for LedgerWell proof bundles. Use when an agent must verify seals/receipts, create a pre-run SHA-256 seal, or handle a certification request with fail-closed NO-RECEIPT semantics.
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
Creates a pre-run commitment before execution.

- Input: `{ "name": "my-hypothesis", "file_path"?: "...", "hypothesis"?: "...", "data"?: "...", "output_dir"?: "..." }` (needs `name` and `file_path` and/or `hypothesis`)
- Output: `{ ok:true, status:"SEALED", seal_path, sha256, seal }`
- Semantics: hash is SHA-256 over the canonical seal body (minus `sha256`), matching the verifier. Create the seal **before** running the benchmark/analysis.

### `ledgerwell_request_certification`
Requests live Lean-kernel certification (fail closed).

- Input: `{ "bundle_path"?: "...", "claim"?: "...", "mode"?: "..." }`
- Output when no `LEDGERWELL_API_KEY`: `{ ok:false, status:"NO-RECEIPT", verdict:"NO-RECEIPT", fail_closed:true, reason, next_steps }`
- Semantics: **never** fabricate a certificate. A `NO-RECEIPT` means no certification was issued.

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
