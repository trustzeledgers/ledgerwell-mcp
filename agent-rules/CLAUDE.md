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
