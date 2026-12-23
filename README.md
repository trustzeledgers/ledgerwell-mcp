# LedgerWell Verifier (VS Code)

[![ledgerwell-mcp MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/trustzeledgers/ledgerwell-mcp/badges/score.svg)](https://glama.ai/mcp/servers/trustzeledgers/ledgerwell-mcp)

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

Wire LedgerWell into Claude Code, Cursor, Windsurf, Cline, or OpenCode (stdio MCP, Python stdlib only):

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

Tools exposed: `ledgerwell_verify_bundle`, `ledgerwell_create_seal`, `ledgerwell_request_certification` (fail-closed `NO-RECEIPT` when `LEDGERWELL_API_KEY` is not set).

## Agent rules / skill

- `agent-rules/AGENTS.md` - drop-in rule snippet (seal before execution, verify before citing, fail closed on `NO-RECEIPT`/`CALIBRATE`/`CERTIFIED-NO`).
- `agent-rules/SKILL.md` - OpenCode/Claude skill definition with tool inputs/outputs and fail-closed semantics.

## Notes

- Verification checks seal hashes, Ed25519 signatures, seal-to-receipt cross references, and minimal receipt schema. It does **not** re-run the engine, does **not** check the Lean kernel, and does **not** decide trust-anchor publication status.
- The bundled verifier is a copy of the public bundle's `verifier/verify_bundle.py` (pure Python, zero dependencies).
