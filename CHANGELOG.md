# Changelog

## 0.1.1
- Added stdio MCP server (`mcp/ledgerwell_mcp.py`) exposing `ledgerwell_verify_bundle`, `ledgerwell_create_seal`, and fail-closed `ledgerwell_request_certification` (NO-RECEIPT when `LEDGERWELL_API_KEY` is not set).
- Added drop-in agent rules and skill (`agent-rules/AGENTS.md`, `agent-rules/CLAUDE.md`, `agent-rules/SKILL.md`).
- Added `glama.json` maintainer manifest and minimal Python Dockerfile for MCP registry stdio build checks.
- Marketplace metadata and packaging prep (icon, categories/keywords, license).

## 0.1.0
- Initial release: offline Ed25519 proof-bundle verification (seals, signatures, cross-references) with VS Code diagnostics.
- Pre-run SHA-256 hypothesis/file sealing command (`.seal.json`).
- Lean 4.36 fail-closed boundary spec viewer (NO-RECEIPT / P4-REFUSED / CERTIFIED-NO / CALIBRATE / THRESHOLD-REQUIRED / E233).
