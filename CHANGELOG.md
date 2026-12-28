# Changelog

## 0.3.5
- Added Visual Studio Marketplace OIDC Trusted Publishing workflow (`publish-vsmarketplace.yml`, `vsce publish --oidc`, Node 22, `id-token: write`; manual dispatch until Marketplace policy is active).
- Upgraded `@vscode/vsce` to `^4.1.1` for OIDC Trusted Publishing support and aligned `.gitignore` / `.vscodeignore` governance publish-gate exclusions.
- Synchronized all release artifacts to 0.3.5 (no tool schema or handler behavior changes).
## 0.3.4
- Parameter-rubric 5/5 pass across all 13 MCP tools: stripped schema restatement from descriptions and replaced it with non-obvious parameter intent, exact valid ranges, precedence rules, path/pulse syntax, and failure consequences verified against handler code (no schema shape or handler behavior changes).
- Documented cross-parameter mechanics including `threshold > sqrt(B)` vs linear `B_ci_upper <= threshold`, `mode_ids` wholesale override and UNKNOWN stage preservation, `mode_id` + `family`/`query` filter interaction, double-count gate precedence, `pulse_path` JSON/JSONL staleness and WAIT reasons, `predicted_B` 25% band denominator, and exact terminal verdict routing.
- Synchronized all release artifacts to 0.3.4; OIDC Trusted Publishing workflow remains version-agnostic.
## 0.3.3
- Surgical Parameter-rubric improvement across all 13 MCP tool descriptions: documented valid numeric ranges, defaults, parameter precedence, fail-closed ordering, and return-field interactions beyond the structured schemas (no schema or handler behavior changes).
- Clarified `ledgerwell_optimizer_plan` objective-to-mode orderings, `mode_ids` wholesale override vs. UNKNOWN-stage preservation, and the exact three fields controlled by `include_benchmarks`; sharpened `ledgerwell_run_pipeline` parameter descriptions while keeping its canonical top-level description verbatim.
- Synchronized all release artifacts to 0.3.3 and made the Open VSX publish workflow version-agnostic (`vsce package` + `ledgerwell-verifier-*.vsix`).
## 0.3.2
- Added `ledgerwell_run_pipeline` (Tool #13): deterministic 8-module prediction-execution-validation cycle chaining `optimizer_plan`, `batch_planner`, `cost_ledger`, `mode_card`, `zirconolite_floor`, optional `carbon_audit`, `receipt_inspect`, and `verify_bundle` with zero disk writes or network calls.
- Closed-loop feedback: non-halting `QUOTA-WARNING` when `cert_left < renewal_guard`, fail-closed `FLOOR-BREACH` (`PIPELINE-REFUSED`) on `w_star`/floor failure, optional `E233-CONFIRMED` on within-25% predicted boundary transfer, carbon double-count/baseline refusal, and final `PIPELINE-CERTIFIED` / `PIPELINE-HALTED` from `verify_bundle`.
- Added the verified Data Flow Diagram & 8-Module Connective Pathway to `README.md` (`w_star=0.15625`, `rel_gap=0.20`), added integration test `tests/test_run_pipeline.py`, updated `mcp_tools` to 13 entries, and synchronized all release artifacts to 0.3.2.

## 0.3.1
- Added `ledgerwell_carbon_audit` (Tool #12): strict read-only offline carbon credit registry, double-count, additionality/permanence floor, and back-and-forward certification with full annotations, inputSchema, outputSchema, and 5.0-grade description.
- Strict fail-closed refusal (`DOUBLE-COUNT-REFUSED` / `CERTIFIED-NO` / `NO-RECEIPT`) for duplicate serials, double retirement, issued/bridged lock conflicts, unverified bridges, overlapping parcel/vintage boundaries, and non-separating baselines; `E233-PREDICTED-OK` for within-25% predicted boundary transfer; zero-PII salted SHA-256 MRV commitment binding.
- Added `carbon_registry_coupling` metadata tag and `mcp_tools` list (12 tools) to `bundled/modes_catalog.json`; updated agent rules and README with Carbon Credit & Registry Audit rules, JSON example, and Lean 4.36 provenance modules.
- Synchronized all release artifacts to 0.3.1.

## 0.3.0
- Deepened `bundled/modes_catalog.json` across all 41 modes / 42 couplings with multiplicative mechanics, security/anti-tampering mappings, recorded rail values, Lean module references, and public benchmark/device-level wiring (public metadata only).
- Added 3 read-only offline MCP tools: `ledgerwell_privacy_attest` (salted commitment invariant checks, zero PII), `ledgerwell_zirconolite_floor` (physical/long-horizon floor evaluation), and `ledgerwell_optimizer_plan` (optimizer and prediction workflow routing).
- Upgraded agent rules and README for fail-closed inference guardrails, security hardening, privacy attestation, zirconolite/long-horizon integrity floors, and optimizer/benchmark coupling; fixed badges to reliable URLs.
- All 11 tools expose annotations, inputSchema, and outputSchema; version synchronized to 0.3.0.

## 0.2.2
- Clarified ledgerwell_cost_ledger description to plain-language TDQS 4.9+ semantics; added missing-receipts edge-case handling (zero uncaught errors if receipts/ absent or malformed JSON).
- Annotations and outputSchema unchanged; all 8 tools retain 5/5 TDQS rubric scores.

## 0.2.1
- Aligned all 8 tool annotations and descriptions to the 5.0/5.0 TDQS standard: `ledgerwell_request_certification` now has `readOnlyHint: false`; `ledgerwell_receipt_inspect` title updated to "Inspect Receipt Verdict & Next Route".
- Rewrote the 8 tool descriptions to the exact rubric-driven wording (parameters, defaults, and when-to-use guidance per tool).
- Version bumped to 0.2.1; VSIX output renamed to ledgerwell-verifier-0.2.1.vsix.

## 0.2.0
- Added the 42-coupling mode catalog (`bundled/modes_catalog.json`) with 41 modes / 42 coupling rows, public metadata only.
- Added 5 read-only, zero-spend tools: `ledgerwell_mode_card`, `ledgerwell_preflight_gate`, `ledgerwell_batch_planner`, `ledgerwell_receipt_inspect`, and `ledgerwell_cost_ledger`.
- Polished the 3 existing tool schemas and descriptions to the 5.0/5.0 standard (exact inputSchema defaults, enums, examples; outputSchema on every tool).
- `ledgerwell_request_certification` now validates `mode` against the catalog (default `certify`) and exposes `sign` (default false).
- `ledgerwell_create_seal` `output_dir` now defaults to `./seals`.

## 0.1.4
- Made `ledgerwell_create_seal` strictly additive: it now fails with an explicit error when `<name>.seal.json` already exists instead of overwriting the pre-run commitment.
- Updated the `ledgerwell_create_seal` description to state the additive behavior and existing-file error case.
- Bumped extension version to 0.1.4.

## 0.1.3
- Removed the `Destructive` badge from `ledgerwell_create_seal` by setting `destructiveHint: false`.
- Rewrote all three MCP tool descriptions into short, direct sentences that state parameter interactions, defaults, and valid values without nested parentheticals.
- Bumped extension version to 0.1.3.

## 0.1.2
- Upgraded MCP tool schemas: added `annotations`, `outputSchema`, `enum`/`default`/`examples` constraints, and sibling-routing descriptions ("Use X instead of Y when Z") for all three tools.
- Expanded README with copy-paste MCP config snippets (Claude Code, Cursor, Cline, OpenCode), JSON input/output examples, and a fail-closed verdict table.

## 0.1.1
- Added stdio MCP server (`mcp/ledgerwell_mcp.py`) exposing `ledgerwell_verify_bundle`, `ledgerwell_create_seal`, and fail-closed `ledgerwell_request_certification` (NO-RECEIPT when `LEDGERWELL_API_KEY` is not set).
- Added drop-in agent rules and skill (`agent-rules/AGENTS.md`, `agent-rules/CLAUDE.md`, `agent-rules/SKILL.md`).
- Added `glama.json` maintainer manifest and minimal Python Dockerfile for MCP registry stdio build checks.
- Marketplace metadata and packaging prep (icon, categories/keywords, license).

## 0.1.0
- Initial release: offline Ed25519 proof-bundle verification (seals, signatures, cross-references) with VS Code diagnostics.
- Pre-run SHA-256 hypothesis/file sealing command (`.seal.json`).
- Lean 4.36 fail-closed boundary spec viewer (NO-RECEIPT / P4-REFUSED / CERTIFIED-NO / CALIBRATE / THRESHOLD-REQUIRED / E233).
