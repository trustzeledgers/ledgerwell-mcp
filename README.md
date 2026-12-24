[![Glama MCP server](https://glama.ai)](https://glama.ai)\n\n[![Open VSX Version](https://shields.io)](https://open-vsx.org)

# LedgerWell Verifier (VS Code)

[Glama MCP server listing (score/maintenance)](https://glama.ai/mcp/servers/trustzeledgers/ledgerwell-mcp)

Offline, zero-cloud-dependency VS Code extension that embeds the LedgerWell proof-bundle verification workflow.

## What it does

- **Status bar gate indicator**: shows `LedgerWell: Ready`, `LedgerWell: BUNDLE: VALID`, or `LedgerWell: BUNDLE: INVALID` when a workspace contains `seals/` and `receipts/`.
- **LedgerWell: Verify Proof Bundle** (`ledgerwell.verifyBundle`): runs the zero-dependency Python verifier (`verifier/verify_bundle.py` in the workspace, or the bundled copy) and surfaces per-file PASS/FAIL diagnostics on failing seal or receipt JSON files.
- **LedgerWell: Create Pre-Run SHA-256 Seal** (`ledgerwell.sealFile`): hashes the active editor file (SHA-256 over canonical seal body minus `sha256`), records a UTC timestamp, and writes a canonical `<name>.seal.json` commitment next to the file before execution.
- **LedgerWell: View Fail-Closed Boundary Spec** (`ledgerwell.inspectKernelSpec`): opens a Markdown view explaining the fail-closed boundary rules (`NO-RECEIPT`, `P4-REFUSED`, `CERTIFIED-NO`, `CALIBRATE`, `THRESHOLD-REQUIRED`, `E233`/OK) that prevent fail-open certification.

## Requirements

- Python 3.10+ available as `python` or `python3` on PATH (only for bundle verification).
- No network access, no telemetry, no cloud dependency.

## Install

```bash
code --install-extension ledgerwell-verifier-0.1.0.vsix
```

Or in VS Code: Extensions view -> `...` menu -> `Install from VSIX...` -> select `ledgerwell-verifier-0.1.0.vsix`.

## Verify the LedgerWell proof bundle

1. Open the `ledgerwell-proof-bundle` folder in VS Code.
2. Run `LedgerWell: Verify Proof Bundle` from the Command Palette.
3. The status bar and Problems panel show the result. Exit-0 verification reports `BUNDLE: VALID`.

## MCP server (for AI coding agents)

Zero-dependency stdio MCP server (`mcp/ledgerwell_mcp.py`, Python 3.10+ stdlib only). No network access, no telemetry.

### Config snippets (copy-paste)

**Claude Code** (`~/.claude.json` or project `.mcp.json`):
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

**Cursor** (`.cursor/mcp.json`):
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

**Cline** (Cline MCP settings):
```json
{
  "mcpServers": {
    "ledgerwell": {
      "command": "python3",
      "args": ["/absolute/path/to/vscode-extension/mcp/ledgerwell_mcp.py"],
      "disabled": false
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

### Tools (input/output examples)

#### `ledgerwell_create_seal` (pre-run commitment; writes local `.seal.json`)
Input:
```json
{
  "name": "dd_floor_gate",
  "file_path": "./experiments/run_config.json",
  "hypothesis": "Brier floor remains below tau=0.12 on next window",
  "data": "polymarket snapshot 2026-12-23",
  "output_dir": "./seals"
}
```
Output:
```json
{
  "ok": true,
  "status": "SEALED",
  "seal_path": "./seals/dd_floor_gate.seal.json",
  "sha256": "<sha256-hex>",
  "seal": { "name": "dd_floor_gate", "sealed_at": "2026-12-23T00:00:00Z", "data": "polymarket snapshot 2026-12-23", "prediction": {"expectation": "..."}, "sha256": "<sha256-hex>" }
}
```

#### `ledgerwell_verify_bundle` (offline, read-only)
Input:
```json
{ "bundle_path": "./ledgerwell-proof-bundle" }
```
Output:
```json
{
  "ok": true,
  "status": "VALID",
  "summary": { "pass": 15, "fail": 0, "total": 15 },
  "files": [{ "kind": "seal", "name": "example.seal.json", "status": "PASS", "ok": true, "message": "seal hash matches (compact)" }],
  "output": "..."
}
```

#### `ledgerwell_request_certification` (fail-closed; live certification)
Input:
```json
{
  "bundle_path": "./ledgerwell-proof-bundle",
  "claim": "dd floor transfer within 25% band",
  "mode": "drawdown-transfer"
}
```
Output (no `LEDGERWELL_API_KEY` set; fail-closed NO-RECEIPT):
```json
{
  "ok": false,
  "status": "NO-RECEIPT",
  "verdict": "NO-RECEIPT",
  "fail_closed": true,
  "reason": "LEDGERWELL_API_KEY is not set; live Lean-kernel certification is unavailable in fail-closed mode.",
  "next_steps": ["Set LEDGERWELL_API_KEY ...", "Or run offline bundle verification with ledgerwell_verify_bundle ..."]
}
```

### Fail-closed verdicts

| Verdict / status | Meaning | Agent action |
|---|---|---|
| `VALID` | Bundle seals/signatures/cross-refs verified offline | Safe to cite verified receipts |
| `INVALID` | A seal/signature/schema/cross-ref check failed | Stop; do not trust bundle |
| `SEALED` | Pre-run commitment written (`.seal.json`) | Proceed to execution; keep seal |
| `NO-RECEIPT` | No certification issued (missing key/evidence/prediction) | Stop; do not fabricate a certificate |
| `P4-REFUSED` / `CALIBRATE` | Residual structure / model-class invalid | Refuse certification; recalibrate |
| `CERTIFIED-NO` | Explicit boundary refusal (not a pass) | Treat as refusal; inspect separation |
| `FLOOR-AT-ZERO` / `CI-NEGATIVE` / `THRESHOLD-REQUIRED` | No supported/usable floor | Refuse; measure/re-specify |

## Agent rules / skill

- `agent-rules/AGENTS.md` - drop-in rule snippet (seal before execution, verify before citing, fail closed on `NO-RECEIPT`/`CALIBRATE`/`CERTIFIED-NO`).
- `agent-rules/SKILL.md` - OpenCode/Claude skill definition with tool inputs/outputs and fail-closed semantics.

## Notes

- Verification checks seal hashes, Ed25519 signatures, seal-to-receipt cross references, and minimal receipt schema. It does **not** re-run the engine, does **not** check the Lean kernel, and does **not** decide trust-anchor publication status.
- The bundled verifier is a copy of the public bundle's `verifier/verify_bundle.py` (pure Python, zero dependencies).


## v0.2.0 tool suite (8 tools)

All tools are exposed over stdio JSON-RPC (MCP). Every tool defines `annotations`, `inputSchema`, and `outputSchema`. All five new tools are read-only, zero-spend, zero disk writes.

| Tool | Purpose |
|---|---|
| `ledgerwell_mode_card` | Look up any of the 41 modes / 42 coupling rows in `bundled/modes_catalog.json` (filter by `mode_id`, `family`, `query`). |
| `ledgerwell_preflight_gate` | Stage-0 zero-spend gate: verify bundle, confirm additive seal, dedupe by seal sha, require claim/threshold on threshold-gated modes, check budget/renewal guard and `max_index_spend`. |
| `ledgerwell_batch_planner` | Plan a batch offline: dedupe by seal sha, block non-JSON-callable modes, rank by MVI when channel params are given, cap at `max_index_spend`. |
| `ledgerwell_receipt_inspect` | Parse a receipt and apply the governance read-order; flag terminal non-retry verdicts. |
| `ledgerwell_cost_ledger` | Audit certificate/CA index spend and terminal verdict efficiency (with optional rail pulse). |
| `ledgerwell_verify_bundle` | Offline proof-bundle verification (unchanged behavior; description updated for v0.2.0). |
| `ledgerwell_create_seal` | Additive pre-run seal creation (`output_dir` now defaults to `./seals`). |
| `ledgerwell_request_certification` | Fail-closed live certification request; `mode` is validated against the catalog (default `certify`); `sign` defaults to false. |

Workflow (see `agent-rules/AGENTS.md`): `ledgerwell_mode_card` -> `ledgerwell_create_seal` -> `ledgerwell_preflight_gate` / `ledgerwell_batch_planner` -> `ledgerwell_request_certification` (only when preflight says GO) -> `ledgerwell_verify_bundle` -> `ledgerwell_receipt_inspect` -> `ledgerwell_cost_ledger`. Terminal non-retry rules: never retry `CERTIFIED-NO` (real floor or axis-does-not-convert), `CALIBRATE`, `THRESHOLD-REQUIRED`, `NO-RECEIPT`, `NOT-TESTABLE`, `EDGE`, or `FORM-SPLIT`.
\n\nPublished by **Ledgerwell Verification Services PLC**.