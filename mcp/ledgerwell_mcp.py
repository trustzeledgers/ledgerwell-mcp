#!/usr/bin/env python3
"""LedgerWell MCP server (JSON-RPC over stdio, Python 3.10+ stdlib only).

Tools:
  - ledgerwell_verify_bundle
  - ledgerwell_create_seal
  - ledgerwell_request_certification
  - ledgerwell_mode_card
  - ledgerwell_preflight_gate
  - ledgerwell_batch_planner
  - ledgerwell_receipt_inspect
  - ledgerwell_cost_ledger
  - ledgerwell_privacy_attest
  - ledgerwell_zirconolite_floor
  - ledgerwell_optimizer_plan
  - ledgerwell_carbon_audit
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SERVER_NAME = "ledgerwell-mcp"
SERVER_VERSION = "0.3.4"
PROTOCOL_VERSION = "2024-11-05"

BUNDLE_VERIFIER = Path(__file__).resolve().parents[1] / "bundled" / "verify_bundle.py"
CATALOG_PATH = Path(__file__).resolve().parents[1] / "bundled" / "modes_catalog.json"

CATALOG = None
RENEWAL_GUARD_DEFAULT = 10
TERMINAL_VERDICTS = {"CERTIFIED-NO", "CALIBRATE", "THRESHOLD-REQUIRED", "NO-RECEIPT", "NOT-TESTABLE", "EDGE"}


# ---------------- helpers ----------------

def canon(obj: Any) -> str:
    return json.dumps(sort_keys(obj), separators=(",", ":"), ensure_ascii=False)


def sort_keys(value: Any) -> Any:
    if isinstance(value, list):
        return [sort_keys(v) for v in value]
    if isinstance(value, dict):
        return {k: sort_keys(value[k]) for k in sorted(value)}
    return value


def sanitize_name(name: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in name).strip("_")
    return cleaned or "seal"


def err(msg: str, code: str = "bad_request") -> dict[str, Any]:
    return {"ok": False, "error": {"code": code, "message": msg}}


# ---------------- tool definitions (12 tools) ----------------

TOOLS = [
    {
        "name": "ledgerwell_verify_bundle",
        "title": "Verify Proof Bundle Offline",
        "description": "Offline integrity gate for an existing proof bundle. bundle_path is expanded (~) and resolved relative to the process CWD and must be an existing directory, not a single file or .vsix archive. Verifier selection is a precedence rule: <bundle_path>/verifier/verify_bundle.py wins when present, otherwise the bundled verifier runs as `python -B <verifier> --bundle <root>` with zero writes and zero network calls. exit_code == 0 means status VALID (ok: true); any nonzero exit is INVALID, with files[] parsed only from [seal]/[receipt] PASS/FAIL lines and summary pass/fail/total counts. Missing roots or verifiers return structured ok:false (not_found) rather than throwing. Downstream interaction: ledgerwell_preflight_gate calls this first and returns OFFLINE-ONLY on INVALID, and ledgerwell_run_pipeline uses exit_code == 0 as its final gate; run this before ledgerwell_receipt_inspect.",
        "annotations": {
            "title": "Verify Proof Bundle Offline",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Path to the proof bundle root containing seals/, receipts/, keys/, verifier/.",
                    "examples": ["./ledgerwell-proof-bundle"],
                }
            },
            "required": ["bundle_path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string", "enum": ["VALID", "INVALID"]},
                "exit_code": {"type": "integer"},
                "bundle_path": {"type": "string"},
                "verifier": {"type": "string"},
                "summary": {
                    "type": "object",
                    "properties": {
                        "pass": {"type": "integer"},
                        "fail": {"type": "integer"},
                        "total": {"type": "integer"},
                    },
                },
                "files": {"type": "array"},
                "output": {"type": "string"},
            },
            "required": ["ok", "status"],
        },
    },
    {
        "name": "ledgerwell_create_seal",
        "title": "Create Pre-Run SHA-256 Seal",
        "description": "Creates the pre-run commitment that later spend gates deduplicate against; the only offline tool that writes to disk. name is sanitized to [A-Za-z0-9._-] (other characters become '_', leading/trailing '_' stripped) to form <name>.seal.json, and an existing target is never overwritten — rerun with a new name for a new commitment. At least one of file_path or hypothesis must be non-empty; giving both binds the resolved file's SHA-256 and byte count together with the hypothesis text into one prediction object, and a missing file_path fails before any write. data is only a metadata label (never hashed as payload), defaulting to the file basename or 'hypothesis'. output_dir (default ./seals relative to CWD, created on demand) must point inside <bundle_path>/seals for the seal to be found by ledgerwell_preflight_gate or batch_planner candidates. The returned sha256 is the canonical-JSON digest compared against receipt seal.sha256 for reuse.",
        "annotations": {
            "title": "Create Pre-Run SHA-256 Seal",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Seal name (used for filename and body). Required.",
                    "examples": ["dd_floor_gate", "manifold_bettors_v1"],
                },
                "file_path": {
                    "type": "string",
                    "description": "Path to the file to seal. At least one of file_path or hypothesis must be non-empty.",
                    "examples": ["./experiments/run_config.json", "./data/input.csv"],
                },
                "hypothesis": {
                    "type": "string",
                    "description": "Hypothesis/prediction string to seal. At least one of file_path or hypothesis must be non-empty.",
                    "examples": ["Brier floor remains below tau=0.12 on next window", "Residual structure z > 6 indicates CALIBRATE"],
                },
                "data": {
                    "type": "string",
                    "description": "Optional data/input reference recorded in the seal.",
                    "examples": ["seals/rwa_drawdown_rows.json", "polymarket snapshot 2026-12-23"],
                },
                "output_dir": {
                    "type": "string",
                    "default": "./seals",
                    "description": "Target directory where <name>.seal.json is written (defaults to ./seals).",
                    "examples": ["./seals", "./out/seals"],
                },
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "seal_path": {"type": "string"},
                "sha256": {"type": "string"},
                "seal": {"type": "object"},
                "error": {"type": "string"},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "ledgerwell_request_certification",
        "title": "Request Live Lean-Kernel Certification",
        "description": "Fail-closed certification request with zero disk writes, zero network calls, and zero index spend. mode must be an exact catalog ID from ledgerwell_mode_card (default 'certify'); an unknown mode returns NO-RECEIPT naming the bad mode, and LEDGERWELL_API_KEY must be set in the environment to pass the credential check. Crucially, even with a valid key this local MCP never contacts a remote endpoint, so every call ends in NO-RECEIPT rather than a certificate. claim and bundle_path are echoed in the `request` field for context but are not evaluated here; sign=true is an approval-intent flag only and does not change the outcome or spend a signature index. For signed receipts call the official LedgerWell endpoint with your key; for offline evidence seal with ledgerwell_create_seal, gate with ledgerwell_preflight_gate, and inspect with ledgerwell_verify_bundle.",
        "annotations": {
            "title": "Request Live Lean-Kernel Certification",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "default": "certify",
                    "description": "Certification mode ID validated against bundled/modes_catalog.json (default: certify).",
                    "examples": ["certify", "certify_tail", "certify_impliedvol", "certify_conjugacy"],
                },
                "claim": {
                    "type": "string",
                    "description": "Boundary claim to certify. Pass as the target predicate; optionally pair with bundle_path to scope the claim to a bundle.",
                    "examples": ["dd floor transfer within 25% band", "peg-stability invariant holds under tau=0.3"],
                },
                "bundle_path": {
                    "type": "string",
                    "description": "Optional bundle or artifact path to certify. When provided, claim is evaluated in the context of this bundle.",
                    "examples": ["./ledgerwell-proof-bundle", "./artifacts/rwa-case"],
                },
                "sign": {
                    "type": "boolean",
                    "default": False,
                    "description": "Whether to spend a signature index and sign the certificate (requires explicit approval).",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "verdict": {"type": "string"},
                "fail_closed": {"type": "boolean"},
                "reason": {"type": "string"},
                "next_steps": {"type": "array", "items": {"type": "string"}},
                "receipt": {"type": "object"},
            },
            "required": ["ok", "status", "verdict"],
        },
    },
    {
        "name": "ledgerwell_mode_card",
        "title": "Inspect Verification Mode & Coupling Card",
        "description": "Catalog lookup with a non-obvious precedence rule: mode_id performs an exact-ID lookup that bypasses catalog scanning, but family and query still filter that single result, so combining mode_id with a conflicting family or query yields not_found. Omit mode_id to scan up to all 42 rows, narrowing by family (default 'all' = no filter) and query, a case-insensitive substring matched across mode_id, title, theory_anchor, family, channel_switch_route, stop_rules, lean_modules, example_call, and plant_verdict — not just titles. Read `json_callable` and `threshold_required` on the chosen card before spending: ledgerwell_preflight_gate returns OFFLINE-ONLY for non-callable modes or threshold-gated modes lacking a strictly positive threshold, and ledgerwell_batch_planner defers those candidates.",
        "annotations": {
            "title": "Inspect Verification Mode & Coupling Card",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode_id": {
                    "type": "string",
                    "description": "Exact mode ID (e.g., certify, certify_tail, certify_impliedvol, mvi) to inspect full card, parameters, stop rules, and channel-switch route.",
                    "examples": ["certify_tail"],
                },
                "family": {
                    "type": "string",
                    "enum": ["all", "core", "modes", "grounded", "materials"],
                    "default": "all",
                    "description": "Filter catalog by theoretical family when mode_id is omitted.",
                },
                "query": {
                    "type": "string",
                    "description": "Optional keyword filter across theory anchors, stop rules, and use cases.",
                    "examples": ["implied volatility"],
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "count": {"type": "integer"},
                "modes": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["ok", "status"],
        },
    },
    {
        "name": "ledgerwell_preflight_gate",
        "title": "Run Stage-0 Preflight & Index Spend Gate",
        "description": "Zero-spend Stage-0 gate whose verdict depends on *which* check fails: missing/invalid bundle_path, unknown or non-json_callable mode, threshold <= 0 on a threshold_required mode, failed bundle verification, missing or malformed <bundle_path>/seals/<seal_name>.seal.json, blank claim, or an existing receipt whose seal.sha256 equals the pre-run seal's digest all produce OFFLINE-ONLY; only budget/cap blockers produce WAIT; otherwise GO. seal_name must be the exact name passed to ledgerwell_create_seal (without .seal.json), and kwargs supply canonical dedupe context while actual reuse is keyed on the seal's SHA-256 — editing a sealed file changes its digest and defeats dedupe. max_index_spend (default 1) is compared against a fixed estimated spend of 1, so 0 always blocks. pulse_path accepts a JSON object, array (last element), or JSONL (last line) with ISO-8601 `at`; staleness > 90 min, rail read errors, unhealthy status, cert_left < 10, token expiry < 15 min, or disk below floor each add a WAIT reason. No disk writes; use ledgerwell_batch_planner for multi-call ordering.",
        "annotations": {
            "title": "Run Stage-0 Preflight & Index Spend Gate",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Path to proof bundle directory to verify and check for reusable signed receipts.",
                },
                "mode": {
                    "type": "string",
                    "description": "Target verification mode ID validated against bundled/modes_catalog.json.",
                },
                "seal_name": {
                    "type": "string",
                    "description": "Name of the pre-run seal in seals/<seal_name>.seal.json required before any engine call.",
                },
                "claim": {
                    "type": "string",
                    "description": "Explicit falsifiable predicate; missing claim fails closed with NO-RECEIPT.",
                },
                "threshold": {
                    "type": "number",
                    "description": "Declared positive threshold tau (> 0); missing threshold on threshold-gated modes blocks spend to avoid THRESHOLD-REQUIRED.",
                },
                "kwargs": {
                    "type": "object",
                    "description": "Optional candidate mode parameters used to compute canonical deduplication key sha256(mode, seal_sha256, kwargs).",
                },
                "max_index_spend": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 1,
                    "description": "Maximum certificate indices authorized (0 forces WAIT/OFFLINE-ONLY).",
                },
                "pulse_path": {
                    "type": "string",
                    "description": "Optional path to cached L1/L2 rail status JSON (suppresses stale pulses > 90 min).",
                },
            },
            "required": ["bundle_path", "mode", "seal_name", "claim"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string", "enum": ["GO", "WAIT", "OFFLINE-ONLY"]},
                "decision": {"type": "string", "enum": ["GO", "WAIT", "OFFLINE-ONLY"]},
                "mode": {"type": "string"},
                "estimated_index_spend": {"type": "integer"},
                "seal_sha256": {"type": "string"},
                "reuse_receipt": {"type": "object"},
                "checks": {"type": "array", "items": {"type": "object"}},
                "reasons": {"type": "array", "items": {"type": "string"}},
                "bundle_verification": {"type": "object"},
                "budget": {"type": "object"},
            },
            "required": ["ok", "status", "decision"],
        },
    },
    {
        "name": "ledgerwell_batch_planner",
        "title": "Plan Deduplicated Verification Batch",
        "description": "Offline batch scheduler that filters by catalog validity and prior receipts before ranking. candidates must be non-empty objects with a known, json_callable mode (unknown/non-callable entries are deferred with reasons); a seal_name whose seal SHA-256 already appears in a receipt under <bundle_path>/receipts is dropped into reuse_count so no index is spent twice. Ranking uses marginal value of information A/(w^2*cost) descending and requires A plus w > 0 and cost > 0; candidates missing any of those keep input order after the ranked ones, while threshold, predicted_B, and kwargs pass through unchanged without affecting priority. The effective cap is min(max_index_spend, fresh cert_left from pulse_path) when pulse telemetry supplies cert_left (including 0, which defers everything); max_index_spend defaults to 5 and surplus enters deferred with an index-cap reason. A missing or stale pulse imposes no telemetry cap. Returns planned, deferred, reuse_count, and estimated_index_spend; for a single call use ledgerwell_preflight_gate.",
        "annotations": {
            "title": "Plan Deduplicated Verification Batch",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Path to proof bundle directory used to deduplicate already-certified calls.",
                },
                "candidates": {
                    "type": "array",
                    "description": "List of candidate run objects ({ mode, seal_name, threshold?, predicted_B?, w?, A?, cost?, kwargs? }).",
                    "items": {"type": "object"},
                },
                "max_index_spend": {
                    "type": "integer",
                    "default": 5,
                    "description": "Hard cap on new certificate indices authorized for the batch.",
                },
                "pulse_path": {
                    "type": "string",
                    "description": "Optional path to cached L1 rail pulse JSON to enforce renewal_guard (min 10 indices remaining).",
                },
            },
            "required": ["bundle_path", "candidates"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "planned": {"type": "array", "items": {"type": "object"}},
                "deferred": {"type": "array", "items": {"type": "object"}},
                "reuse_count": {"type": "integer"},
                "estimated_index_spend": {"type": "integer"},
            },
            "required": ["ok", "status"],
        },
    },
    {
        "name": "ledgerwell_receipt_inspect",
        "title": "Inspect Receipt Verdict & Next Route",
        "description": "Single-receipt verdict router. receipt_path must point to an existing readable JSON file (relative paths resolve from CWD; any .json file works, not only names ending .receipt.json), accepting either a bare receipt object or a {'receipt': ...} wrapper; missing files and invalid JSON return structured errors. It reads result.<call>.verdict and applies the canonical route table rather than recomputing floors or checking signatures, so run ledgerwell_verify_bundle first if cryptographic validity matters. evidence_tier is KERNEL-PROVEN only when engine.lean_commit is present, else PROVENANCE (unsigned previews still parse). terminal_non_retry collects CERTIFIED-NO, CALIBRATE, THRESHOLD-REQUIRED, NO-RECEIPT, NOT-TESTABLE, and EDGE; next_actions separates the non-converting axis case (CERTIFIED-NO with anti_tbc_separates=false -> stop spending on this axis) from other terminal verdicts (follow the route). Use ledgerwell_cost_ledger for multi-receipt quota accounting.",
        "annotations": {
            "title": "Inspect Receipt Verdict & Next Route",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_path": {
                    "type": "string",
                    "description": "Path to a signed or unsigned LedgerWell .receipt.json file.",
                }
            },
            "required": ["receipt_path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "receipt_name": {"type": "string"},
                "verdicts": {"type": "array", "items": {"type": "string"}},
                "routes": {"type": "array", "items": {"type": "string"}},
                "terminal_non_retry": {"type": "array", "items": {"type": "string"}},
                "evidence_tier": {"type": "string"},
                "next_actions": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["ok", "status"],
        },
    },
    {
        "name": "ledgerwell_cost_ledger",
        "title": "Audit Certificate & CA Index Ledger",
        "description": "Post-execution accounting tool, not a spend gate: only <bundle_path>/receipts/*.json is scanned (seals/ and keys/ are irrelevant), and an absent, empty, or malformed receipts directory yields zero counts plus notes instead of an error. pulse_path accepts a JSON object, array (last element), or JSONL (last line) with ISO-8601 `at`; missing pulse or staleness > 90 min leaves cert_left/ca_left unknown (no headroom inferred), while fresh telemetry also exposes disk_free_gb minus disk_floor_gb as disk_headroom_gb. renewal_guard is a lower bound on *remaining* cert_left (default 10): when cert_left < renewal_guard a renewal note is appended but status stays OK, and ledgerwell_run_pipeline converts that exact condition into the non-halting QUOTA-WARNING (raising renewal_guard warns earlier; 0 suppresses it). Terminal verdicts are counted from result.<call>.verdict across receipts. Gate upcoming spend with ledgerwell_preflight_gate or ledgerwell_batch_planner instead.",
        "annotations": {
            "title": "Audit Certificate & CA Index Ledger",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Path to the proof bundle directory root; returns zero counts if the receipts/ subdirectory is absent or empty.",
                },
                "pulse_path": {
                    "type": "string",
                    "description": "Optional path to a cached rail telemetry JSON file for quota deltas and wall-clock stats; snapshots older than 90 minutes are ignored.",
                },
                "renewal_guard": {
                    "type": "integer",
                    "default": RENEWAL_GUARD_DEFAULT,
                    "description": "Minimum remaining signature quota required before flagging a renewal warning (default: 10).",
                },
            },
            "required": ["bundle_path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "cert_left": {"type": "integer"},
                "ca_left": {"type": "integer"},
                "renewal_guard": {"type": "integer"},
                "cert_index_delta": {"type": "integer"},
                "ca_index_delta": {"type": "integer"},
                "receipts": {"type": "object"},
                "disk_headroom_gb": {"type": "object"},
                "notes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["ok", "status"],
        },
    },
    {
        "name": "ledgerwell_privacy_attest",
        "title": "Verify Privacy-Preserving Invariant Attestation",
        "description": "Attests policy invariants over aggregates you supply without ever opening raw records or PII: commitment_sha256 is an out-of-band salted SHA-256 binding (64 hex chars, case-insensitive, no 0x prefix) of SALT || canonical_aggregates_json, while each predicate's observed_or_committed is evaluated directly against its bound using the chosen operator — the tool does NOT recompute the commitment from those numbers, so the caller must supply truthful committed aggregates. == is exact numeric equality with no tolerance; use >=/<= with a margin for float-derived values. Overall PASS requires every predicate to pass; a single REFUSE fails the whole attestation. If receipt_path is supplied, binding is fail-closed: the receipt must contain a 64-hex commitment under input_commitment / commitment_sha256 / commitment / salted_commitment / aggregate_commitment or seal.sha256 that matches case-insensitively, otherwise a missing field, mismatch, unreadable file, or bad JSON forces REFUSE even when all predicates pass. Use ledgerwell_create_seal for new commitments.",
        "annotations": {
            "title": "Verify Privacy-Preserving Invariant Attestation",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "commitment_sha256": {
                    "type": "string",
                    "description": "64-character hex SHA-256 hash of salted private aggregate inputs (SALT || canonical_aggregates_json).",
                    "pattern": "^[a-fA-F0-9]{64}$",
                    "examples": ["3f786850e387550fdab836ed7e6dc881de23001b96cfd347f5a3b7c2a1d9e0f4"],
                },
                "predicates": {
                    "type": "array",
                    "description": "List of policy invariant objects ({ metric, op, bound, observed_or_committed }) evaluated without exposing raw records or PII.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "metric": {"type": "string"},
                            "op": {"type": "string", "enum": [">=", "<=", "==", ">", "<"]},
                            "bound": {"type": "number"},
                            "observed_or_committed": {"type": "number"},
                        },
                        "required": ["metric", "op", "bound", "observed_or_committed"],
                        "additionalProperties": False,
                    },
                    "examples": [[{"metric": "collateralization_ratio", "op": ">=", "bound": 1.2, "observed_or_committed": 1.35}]],
                },
                "receipt_path": {
                    "type": "string",
                    "description": "Optional path to a signed .receipt.json file to cross-check that its input_commitment matches commitment_sha256.",
                },
            },
            "required": ["commitment_sha256", "predicates"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "commitment_sha256": {"type": "string"},
                "all_pass": {"type": "boolean"},
                "checks": {"type": "array", "items": {"type": "object"}},
                "receipt_binding": {"type": "object"},
                "notes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["ok", "status", "all_pass"],
        },
    },
    {
        "name": "ledgerwell_zirconolite_floor",
        "title": "Evaluate Physical & Long-Horizon Integrity Floor",
        "description": "Local fail-closed floor evaluator with a key two-threshold subtlety: B_ci_upper <= threshold and B <= threshold are linear admissibility checks (upper confidence bound on B first), but the admissible budget is w_star = A / (threshold^2 - B), so a finite w_star additionally requires threshold > sqrt(B) — e.g. threshold=0.15 with B=0.10 satisfies the linear checks yet yields THRESHOLD-REQUIRED. Precedence is strict: anti_tbc_separates=false -> CERTIFIED-NO (non-converting axis, stop spend) overrides all numeric checks; then B_ci_upper > threshold or B > threshold -> CERTIFIED-NO; then threshold^2 <= B -> THRESHOLD-REQUIRED. Omit w_current to obtain w_star alone (budget_remaining is null); supply w_current > 0 to get budget_remaining = w_current - w_star and RESOLVED vs SPEND. That budget_remaining is a resource delta in the domain's units, distinct from ledgerwell_run_pipeline's normalized max(0, 1 - w_star). domain is a reporting label only and does not change the arithmetic; use ledgerwell_mode_card for coupling context.",
        "annotations": {
            "title": "Evaluate Physical & Long-Horizon Integrity Floor",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": ["zirconolite-durability", "certificate-longevity", "sensor-observability", "general-floor"],
                    "default": "zirconolite-durability",
                    "description": "Physical durability or long-horizon integrity domain to evaluate.",
                },
                "A": {"type": "number", "minimum": 0, "description": "Fitted convertible resource/exposure coefficient (A >= 0)."},
                "B": {"type": "number", "minimum": 0, "description": "Fitted irreducible asymptotic floor (B >= 0)."},
                "B_ci_upper": {"type": "number", "minimum": 0, "description": "Upper confidence bound on the irreducible floor B."},
                "threshold": {"type": "number", "exclusiveMinimum": 0, "description": "Declared maximum acceptable floor tau (> 0)."},
                "w_current": {"type": "number", "exclusiveMinimum": 0, "description": "Optional current resource, dose, or observation depth used to compute remaining budget w* = A / (tau^2 - B)."},
                "anti_tbc_separates": {"type": "boolean", "default": True, "description": "Whether signal separates from shuffle/independence null; false forces non-converting refusal."},
            },
            "required": ["A", "B", "B_ci_upper", "threshold"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "domain": {"type": "string"},
                "verdict": {"type": "string"},
                "floor_pass": {"type": "boolean"},
                "w_star": {"type": "number"},
                "budget_remaining": {"type": "number"},
                "reasons": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["ok", "status", "verdict"],
        },
    },
    {
        "name": "ledgerwell_optimizer_plan",
        "title": "Plan Optimizer & Advanced Prediction Workflow",
        "description": "Deterministic plan builder where objective is only a *default-order selector*, not a filter: inference-guardrail -> [certify, certify_selection, certify_provenance, certify_tail]; security-hardening -> [certify, certify_provenance, certify_selection, mvi]; hyperparameter-floor -> [certify, certify_channel_selection, certify_dose, mvi]; multi-channel-mvi -> [mvi, certify_channel_selection, certify_conjugacy, certify_equilibrium]; cross-family-transfer -> [certify_conjugacy, certify_equilibrium, certify_transfer, certify_tail]. A non-empty mode_ids list replaces that entire sequence (no merge, dedupe, or reordering; [] or omission falls back to the objective default); exact catalog IDs resolve to stages, while unknown IDs are preserved as status UNKNOWN and listed in unknown_mode_ids for correction rather than silently dropped or rejected. include_benchmarks=false removes only benchmark_wiring, recorded_values, and security_defense_mapping from known stages; threshold_required, json_callable, channel_switch_route, stop_rules, lean_modules, and all five anti_tampering_checkpoints are always present. Plan-only (no index spend): seal with ledgerwell_create_seal and cap concrete runs with ledgerwell_batch_planner using selected_mode_ids.",
        "annotations": {
            "title": "Plan Optimizer & Advanced Prediction Workflow",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "objective": {
                    "type": "string",
                    "enum": ["inference-guardrail", "security-hardening", "hyperparameter-floor", "multi-channel-mvi", "cross-family-transfer"],
                    "default": "inference-guardrail",
                    "description": "Target objective that selects the default 4-mode stage order when mode_ids is absent or empty; see the tool description for each objective's exact order.",
                },
                "mode_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Exact catalog IDs from ledgerwell_mode_card; a non-empty list overrides the objective default order wholesale (no merge), preserves input order including duplicates, and marks unknown IDs as UNKNOWN stages.",
                },
                "include_benchmarks": {
                    "type": "boolean",
                    "default": True,
                    "description": "When false, omits benchmark_wiring, recorded_values, and security_defense_mapping only; Lean modules, stop rules, channel-switch routes, threshold/callable flags, and checkpoints are always included.",
                },
            },
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {"type": "string"},
                "objective": {"type": "string"},
                "selected_mode_ids": {"type": "array", "items": {"type": "string"}},
                "stages": {"type": "array", "items": {"type": "object"}},
                "anti_tampering_checkpoints": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["ok", "status", "objective", "stages"],
        },
    },
    {
        "name": "ledgerwell_carbon_audit",
        "title": "Audit Carbon Credits & Registry Integrity",
        "description": "Direction- and gate-dependent audit: the double-count gate always runs first regardless of audit_direction, short-circuiting with DOUBLE-COUNT-REFUSED on duplicate serial IDs, double retirement, or issued/bridged lock conflicts, and with CERTIFIED-NO on unverified bridges, unknown statuses, invalid fields, or multiple distinct serials sharing one parcel_id + vintage_year. A bridged record needs bridge_verified=true OR a 64-hex beneficiary_commitment lock, and bridge_verified=false always fails closed. audit_direction then selects the second stage: backward verifies continuity and evaluates baseline separation only if baseline_fit is given; forward requires baseline_fit (missing -> NO-RECEIPT); back-and-forward (default) does both. Within baseline_fit, B >= 0, B_ci_upper >= 0, threshold > 0, B_ci_upper <= threshold, and *strict boolean* anti_tbc_separates=true and p4_valid=true are required; optional predicted_B >= 0 triggers E233-PREDICTED-OK when |predicted_B - B| / max(|B|, 1) <= 0.25 (denominator falls back to 1 when B=0), else CERTIFIED-NO. Status precedence: double-count gate, then NO-RECEIPT, then CERTIFIED-NO, then E233-PREDICTED-OK, then CERTIFIED-PASS. commitment_sha256 is an optional 64-hex zero-PII MRV binding not verified against serial contents; use ledgerwell_privacy_attest for general commitment predicates.",
        "annotations": {
            "title": "Audit Carbon Credits & Registry Integrity",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "audit_direction": {
                    "type": "string",
                    "enum": ["backward", "forward", "back-and-forward"],
                    "default": "back-and-forward",
                    "description": "Audit direction: backward (historical issuance/retirement & baseline check), forward (ex-ante issuance & permanence floor gate), or back-and-forward (full bidirectional certification).",
                },
                "registry_name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Target carbon registry or tokenized bridge identifier.",
                    "examples": ["Verra-VCS", "Gold-Standard", "ACR", "CAR", "ART-TREES", "OnChain-Bridge"],
                },
                "project_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Registry project identifier.",
                    "examples": ["VCS-1234"],
                },
                "serial_records": {
                    "type": "array",
                    "description": "List of credit batch objects ({ serial_id, vintage_year, quantity_tco2e, status: 'issued'|'retired'|'bridged'|'cancelled', beneficiary_commitment? }) checked for duplicate serials, double-retirement, and cross-bridge double counting.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "serial_id": {"type": "string", "minLength": 1},
                            "vintage_year": {"type": "integer", "minimum": 1990, "maximum": 2100},
                            "quantity_tco2e": {"type": "number", "exclusiveMinimum": 0},
                            "status": {"type": "string", "enum": ["issued", "retired", "bridged", "cancelled"]},
                            "beneficiary_commitment": {"type": "string", "description": "Optional salted SHA-256 commitment binding retirement or bridge beneficiary without PII."},
                            "bridge_verified": {"type": "boolean", "description": "Optional explicit verification flag for bridged serials; bridged credits fail closed unless verified."},
                            "parcel_id": {"type": "string", "description": "Optional public parcel/boundary identifier used for overlapping vintage-boundary checks."},
                        },
                        "required": ["serial_id", "vintage_year", "quantity_tco2e", "status"],
                        "additionalProperties": False,
                    },
                },
                "baseline_fit": {
                    "type": "object",
                    "description": "Optional fitted baseline/permanence floor parameters ({ A, B, B_ci_upper, threshold, predicted_B?, anti_tbc_separates, p4_valid }) evaluated under Lean fail-closed floor rules.",
                    "properties": {
                        "A": {"type": "number"},
                        "B": {"type": "number", "minimum": 0},
                        "B_ci_upper": {"type": "number", "minimum": 0},
                        "threshold": {"type": "number", "exclusiveMinimum": 0},
                        "predicted_B": {"type": "number", "minimum": 0},
                        "anti_tbc_separates": {"type": "boolean"},
                        "p4_valid": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                "commitment_sha256": {
                    "type": "string",
                    "pattern": "^[a-fA-F0-9]{64}$",
                    "description": "Optional 64-character hex SHA-256 hash of salted private project/MRV records for zero-PII audit binding.",
                },
            },
            "required": ["audit_direction", "registry_name", "project_id", "serial_records"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "status": {
                    "type": "string",
                    "enum": ["CERTIFIED-PASS", "E233-PREDICTED-OK", "CERTIFIED-NO", "NO-RECEIPT", "DOUBLE-COUNT-REFUSED"],
                },
                "audit_direction": {"type": "string"},
                "registry_name": {"type": "string"},
                "project_id": {"type": "string"},
                "double_count_check": {
                    "type": "object",
                    "properties": {
                        "duplicate_serials": {"type": "array", "items": {"type": "string"}},
                        "double_retired": {"type": "array", "items": {"type": "string"}},
                        "net_valid_tco2e": {"type": "number"},
                        "offending_serials": {"type": "array", "items": {"type": "string"}},
                        "bridge_anomalies": {"type": "array", "items": {"type": "string"}},
                        "overlapping_boundaries": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["duplicate_serials", "double_retired", "net_valid_tco2e"],
                },
                "backward_audit": {"type": "object"},
                "forward_certification": {"type": "object"},
                "lean_modules": {"type": "array", "items": {"type": "string"}},
                "findings": {"type": "array", "items": {"type": "string"}},
                "commitment_sha256": {"type": "string"},
            },
            "required": [
                "ok", "status", "audit_direction", "double_count_check",
                "backward_audit", "forward_certification", "lean_modules", "findings",
            ],
        },
    },
    {
        "name": "ledgerwell_run_pipeline",
        "title": "Execute 8-Module Prediction-Validation Pipeline",
        "description": "Execute the complete 8-module prediction-execution-validation pipeline locally with zero disk writes or network calls. Chains optimizer_plan, batch_planner, cost_ledger, mode_card, zirconolite_floor, optional carbon_audit, receipt_inspect, and verify_bundle in deterministic sequence, applying closed-loop feedback rules (halting or routing when quota drops below renewal_guard, floor bounds breach tau, carbon audit detects double-counting or baseline failure, or bundle verification fails). Use this to run the full end-to-end verification cycle in one call; use individual tools when inspecting or gating single steps.",
        "annotations": {
            "title": "Execute 8-Module Prediction-Validation Pipeline",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Existing proof-bundle root; relative paths resolve from CWD. Step 2 reads seals/ and receipts/, Step 3 scans receipts/ only, Step 7 defaults to the first sorted *.json there, and Step 8 checks exit_code == 0."
                },
                "objective": {
                    "type": "string",
                    "enum": [
                        "inference-guardrail",
                        "security-hardening",
                        "hyperparameter-floor",
                        "multi-channel-mvi",
                        "cross-family-transfer"
                    ],
                    "default": "security-hardening",
                    "description": "Step 1 default-order selector (default security-hardening, unlike optimizer_plan's inference-guardrail default). Ignored whenever mode_ids is a non-empty list."
                },
                "mode_ids": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    },
                    "description": "Non-empty list replaces Step 1's objective default order wholesale; unknown IDs become UNKNOWN stages. Step 4 picks the mode-card ID from the first planned candidate, else mode_ids[0], else objective's first mode."
                },
                "candidates": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    },
                    "description": "Non-empty list passed to Step 2; each object needs a known json_callable mode and a seal_name. Ranked by A/(w^2*cost) when w>0 and cost>0; seal_hash matches in receipts are reused, and planned length is capped by max_index_spend and fresh cert_left."
                },
                "floor_params": {
                    "type": "object",
                    "description": "Step 5 boundary inputs {domain, A>=0, B, B_ci_upper>=0, tau>0, w_current?, anti_tbc_separates?}. tau takes precedence over threshold; B is clamped to max(0,B); w_star = A/(tau^2 - max(0,B)) and budget_remaining = max(0, 1 - w_star). Both w_star finite and zirconolite_floor.floor_pass (B_ci_upper <= tau, tau > sqrt(max(0,B)), anti_tbc_separates=true) are required or the pipeline returns FLOOR-BREACH.",
                    "properties": {
                        "domain": {
                            "type": "string"
                        },
                        "A": {
                            "type": "number"
                        },
                        "B": {
                            "type": "number"
                        },
                        "B_ci_upper": {
                            "type": "number"
                        },
                        "tau": {
                            "type": "number"
                        },
                        "threshold": {
                            "type": "number"
                        },
                        "w_current": {
                            "type": "number"
                        },
                        "anti_tbc_separates": {
                            "type": "boolean"
                        }
                    },
                    "required": [
                        "A",
                        "B",
                        "B_ci_upper",
                        "tau"
                    ]
                },
                "carbon_audit_params": {
                    "type": "object",
                    "description": "Optional standalone Step 6 payload for carbon_audit ({audit_direction, registry_name, project_id, serial_records, baseline_fit?, commitment_sha256?}); independent of floor_params, so supply its own baseline_fit for forward/E233 checks. E233-PREDICTED-OK appends E233-CONFIRMED; double-count/baseline refusal returns PIPELINE-REFUSED."
                },
                "receipt_path": {
                    "type": "string",
                    "description": "Step 7 receipt file; when omitted the first sorted *.json in <bundle_path>/receipts/ is used. A missing or invalid receipt halts with PIPELINE-HALTED (RECEIPT-UNAVAILABLE/RECEIPT-REFUSED), not PIPELINE-REFUSED."
                },
                "pulse_path": {
                    "type": "string",
                    "description": "Shared telemetry input for Step 2 (cert_left cap on planned runs) and Step 3 (cert_left vs renewal_guard). Accepts JSON object/array or JSONL with ISO-8601 `at`; stale >90 min or missing telemetry yields no headroom and no QUOTA-WARNING."
                },
                "max_index_spend": {
                    "type": "integer",
                    "default": 5,
                    "description": "Non-negative integer cap on Step 2 planned candidates (default 5; 0 defers all new index spend). Non-integer or negative values return PIPELINE-REFUSED."
                },
                "renewal_guard": {
                    "type": "integer",
                    "default": 10,
                    "description": "Non-negative integer minimum cert_left headroom (default 10). Step 3 compares cert_left < renewal_guard and appends non-halting QUOTA-WARNING: defer non-essential runs until renewal; raising it warns earlier, setting 0 suppresses the warning."
                }
            },
            "required": [
                "bundle_path",
                "candidates",
                "floor_params"
            ],
            "additionalProperties": False
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {
                    "type": "boolean"
                },
                "status": {
                    "type": "string",
                    "enum": [
                        "PIPELINE-CERTIFIED",
                        "PIPELINE-REFUSED",
                        "PIPELINE-HALTED"
                    ]
                },
                "stages_executed": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    }
                },
                "handoffs": {
                    "type": "object"
                },
                "feedback_actions": {
                    "type": "array",
                    "items": {
                        "type": "string"
                    }
                },
                "final_verdict": {
                    "type": "string"
                },
                "bundle_valid": {
                    "type": "boolean"
                }
            },
            "required": [
                "ok",
                "status",
                "stages_executed",
                "handoffs",
                "feedback_actions",
                "final_verdict",
                "bundle_valid"
            ]
        }
    },
]

# ---------------- protocol plumbing ----------------

def text_content(payload: dict[str, Any]) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "structuredContent": payload, "isError": not bool(payload.get("ok", False)) and payload.get("status") not in ("NO-RECEIPT",)}


def handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "notifications/initialized" or method is None:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        handler = TOOL_HANDLERS.get(name)
        if handler is None:
            return {"jsonrpc": "2.0", "id": req_id, "result": text_content(err(f"unknown tool: {name}", "unknown_tool"))}
        try:
            payload = handler(arguments)
        except Exception as e:  # fail closed
            payload = err(f"tool error: {e}", "tool_error")
        return {"jsonrpc": "2.0", "id": req_id, "result": text_content(payload)}

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def send(msg: dict[str, Any]) -> None:
    data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except AttributeError:
        sys.stdout.write(data.decode("utf-8"))
        sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}})
            continue
        if not isinstance(msg, dict):
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Parse error"}})
            continue
        resp = handle_request(msg)
        if resp is not None:
            send(resp)
    return 0


# ---------------- catalog ----------------

def load_catalog() -> dict[str, Any]:
    global CATALOG
    if CATALOG is None:
        if not CATALOG_PATH.is_file():
            raise FileNotFoundError(f"mode catalog not found: {CATALOG_PATH}")
        CATALOG = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return CATALOG


def _find_mode_entries(mode_id: str) -> list[dict[str, Any]]:
    return [e for e in load_catalog()["modes"] if e["mode_id"] == mode_id]


# ---------------- existing handlers ----------------

def tool_verify_bundle(args: dict[str, Any]) -> dict[str, Any]:
    bundle_path = args.get("bundle_path")
    if not isinstance(bundle_path, str) or not bundle_path.strip():
        return err("bundle_path is required")
    root = Path(bundle_path).expanduser().resolve()
    if not root.is_dir():
        return err(f"bundle_path is not a directory: {root}", "not_found")
    verifier = root / "verifier" / "verify_bundle.py"
    if not verifier.is_file():
        verifier = BUNDLE_VERIFIER
    if not verifier.is_file():
        return err(f"verifier not found: {verifier}", "not_found")

    cmd = [sys.executable, "-B", str(verifier), "--bundle", str(root)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
    files: list[dict[str, Any]] = []
    passes = fails = 0
    for raw in (proc.stdout or "").splitlines():
        line = raw.strip()
        if line.startswith("[seal]") or line.startswith("[receipt]"):
            parts = line.split(None, 3)
            if len(parts) >= 3:
                kind = parts[0].strip("[]")
                name = parts[1]
                status = parts[2]
                message = parts[3] if len(parts) > 3 else ""
                ok = status == "PASS"
                passes += 1 if ok else 0
                fails += 0 if ok else 1
                files.append({"kind": kind, "name": name, "status": status, "ok": ok, "message": message})

    result = {
        "ok": proc.returncode == 0,
        "status": "VALID" if proc.returncode == 0 else "INVALID",
        "exit_code": proc.returncode,
        "bundle_path": str(root),
        "verifier": str(verifier),
        "summary": {"pass": passes, "fail": fails, "total": passes + fails},
        "files": files,
        "output": (proc.stdout or "").strip(),
    }
    if proc.stderr and proc.stderr.strip():
        result["stderr"] = proc.stderr.strip()
    return result


def tool_create_seal(args: dict[str, Any]) -> dict[str, Any]:
    name = args.get("name")
    if not isinstance(name, str) or not name.strip():
        return err("name is required")
    file_path = args.get("file_path")
    hypothesis = args.get("hypothesis")
    data = args.get("data")
    output_dir = args.get("output_dir")

    if not file_path and not hypothesis:
        return err("provide file_path and/or hypothesis")

    body: dict[str, Any] = {
        "name": name.strip(),
        "sealed_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    if isinstance(data, str) and data.strip():
        body["data"] = data.strip()
    elif isinstance(file_path, str) and file_path.strip():
        body["data"] = Path(file_path).name
    else:
        body["data"] = "hypothesis"

    prediction: dict[str, Any] = {}
    if isinstance(hypothesis, str) and hypothesis.strip():
        prediction["expectation"] = hypothesis.strip()
    if isinstance(file_path, str) and file_path.strip():
        p = Path(file_path).expanduser().resolve()
        if not p.is_file():
            return err(f"file_path not found: {p}", "not_found")
        file_bytes = p.read_bytes()
        prediction["file"] = p.name
        prediction["file_sha256"] = hashlib.sha256(file_bytes).hexdigest()
        prediction["file_bytes"] = len(file_bytes)
        if "data" not in body or body["data"] == "hypothesis":
            body["data"] = p.name
    if prediction:
        body["prediction"] = prediction

    digest = hashlib.sha256(canon(body).encode("utf-8")).hexdigest()
    seal = dict(body)
    seal["sha256"] = digest

    if isinstance(output_dir, str) and output_dir.strip():
        out_dir = Path(output_dir).expanduser().resolve()
    else:
        out_dir = Path("./seals")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{sanitize_name(name.strip())}.seal.json"
    if os.path.exists(out_path):
        return {"ok": False, "error": f"Seal file already exists (refusing to overwrite pre-run commitment): {out_path}"}
    out_path.write_text(json.dumps(seal, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "status": "SEALED",
        "seal_path": str(out_path),
        "sha256": digest,
        "seal": seal,
    }


def tool_request_certification(args: dict[str, Any]) -> dict[str, Any]:
    api_key = os.environ.get("LEDGERWELL_API_KEY", "").strip()
    bundle_path = args.get("bundle_path")
    claim = args.get("claim")
    mode = args.get("mode")
    if mode is None or (isinstance(mode, str) and not mode.strip()):
        mode = "certify"
    if not isinstance(mode, str) or mode not in {e["mode_id"] for e in load_catalog()["modes"]}:
        return {
            "ok": False,
            "status": "NO-RECEIPT",
            "verdict": "NO-RECEIPT",
            "reason": f"unknown mode: {mode}",
            "fail_closed": True,
            "request": {"bundle_path": bundle_path, "claim": claim, "mode": mode},
            "next_steps": [
                "Set mode to a valid mode id from ledgerwell_mode_card (default: certify).",
                "Set LEDGERWELL_API_KEY to a valid LedgerWell Pro API key to request live certification.",
            ],
        }
    if not api_key:
        return {
            "ok": False,
            "status": "NO-RECEIPT",
            "verdict": "NO-RECEIPT",
            "reason": "LEDGERWELL_API_KEY is not set; live Lean-kernel certification is unavailable in fail-closed mode.",
            "fail_closed": True,
            "request": {"bundle_path": bundle_path, "claim": claim, "mode": mode},
            "next_steps": [
                "Set LEDGERWELL_API_KEY to a valid LedgerWell Pro API key to request live certification.",
                "Or run offline bundle verification with ledgerwell_verify_bundle for existing signed receipts.",
                "Contact: https://github.com/trustzeledgers/ledgerwell-proof-bundle (open an issue for certification access).",
            ],
        }
    # Fail closed: we do not fabricate a live endpoint call in this zero-dependency local MCP.
    return {
        "ok": False,
        "status": "NO-RECEIPT",
        "verdict": "NO-RECEIPT",
        "reason": "LEDGERWELL_API_KEY is present, but this local MCP server does not perform remote certification calls. Use the LedgerWell certification endpoint with your key.",
        "fail_closed": True,
        "request": {"bundle_path": bundle_path, "claim": claim, "mode": mode},
        "next_steps": [
            "Use the official LedgerWell certification endpoint with the provided API key.",
            "Do not treat this response as certification; it is an explicit NO-RECEIPT.",
        ],
    }


# ---------------- new helpers for offline tools ----------------

def _seal_sha256_from_file(path: Path) -> str:
    data = json.loads(path.read_text(encoding="utf-8"))
    body = {k: v for k, v in data.items() if k != "sha256"}
    want = data.get("sha256")
    compact = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    default = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    h1 = hashlib.sha256(compact).hexdigest()
    h2 = hashlib.sha256(default).hexdigest()
    if want in (h1, h2):
        return want
    return h1


def _bundle_receipts(root: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    rdir = root / "receipts"
    if not rdir.is_dir():
        return out
    for p in sorted(rdir.glob("*.receipt.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        rec = data.get("receipt") if isinstance(data.get("receipt"), dict) else data
        entry = {"_file": p.name, "receipt": rec, "seal": (rec or {}).get("seal") or {}}
        out.append(entry)
    return out


def _load_pulse(path: str | None) -> dict[str, Any] | None:
    if not isinstance(path, str) or not path.strip():
        return None
    p = Path(path)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        # try jsonl
        rows = []
        try:
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        except (OSError, json.JSONDecodeError):
            return None
        if not rows:
            return None
        data = rows[-1]
    if isinstance(data, list):
        if not data:
            return None
        data = data[-1]
    return data if isinstance(data, dict) else None


def _pulse_info(pulse: dict[str, Any] | None) -> dict[str, Any]:
    info: dict[str, Any] = {
        "read": pulse is not None,
        "at": None,
        "stale": False,
        "errors": 0,
        "health_status": None,
        "docker_healthy": None,
        "cert_left": None,
        "ca_left": None,
        "token_minutes_left": None,
        "disk_free_gb": {},
        "disk_floor_gb": {},
    }
    if pulse is None:
        return info
    at = pulse.get("at")
    info["at"] = at if isinstance(at, str) else None
    if isinstance(at, str) and at:
        try:
            t = datetime.fromisoformat(at.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            info["stale"] = (now - t).total_seconds() > 90 * 60
        except ValueError:
            info["stale"] = True
    h = pulse.get("health") or {}
    if isinstance(h, dict):
        info["health_status"] = h.get("status")
        c = h.get("container")
        if isinstance(c, dict):
            info["docker_healthy"] = c.get("docker_health")
    errs = pulse.get("errors")
    info["errors"] = len(errs) if isinstance(errs, list) else 0
    idx = pulse.get("indices") or {}
    for rail in ("certificate_rail", "ca_rail"):
        r = idx.get(rail) or {}
        if isinstance(r, dict):
            if rail == "certificate_rail":
                info["cert_left"] = r.get("left_before_renewal")
            else:
                info["ca_left"] = r.get("left_before_renewal")
    tk = pulse.get("tokens") or {}
    exps = tk.get("live_expiries") or []
    if isinstance(exps, list) and exps:
        mins = [e.get("expires_in_min") for e in exps if isinstance(e, dict) and isinstance(e.get("expires_in_min"), (int, float))]
        if mins:
            info["token_minutes_left"] = min(mins)
    df = pulse.get("disk_free_gb") or {}
    dfl = pulse.get("disk_floor_gb") or {}
    if isinstance(df, dict):
        info["disk_free_gb"] = df
    if isinstance(dfl, dict):
        info["disk_floor_gb"] = dfl
    return info


def _budget_reasons(info: dict[str, Any], renewal_guard: int = RENEWAL_GUARD_DEFAULT) -> list[str]:
    reasons: list[str] = []
    if not info.get("read"):
        return reasons
    if info.get("stale"):
        reasons.append(f"L1 pulse is stale (>90 min, last at {info.get('at')})")
    if info.get("errors"):
        reasons.append(f"{info['errors']} read error(s) in newest pulse")
    if info.get("health_status") not in (None, "ok"):
        reasons.append(f"rail health status: {info.get('health_status')}")
    if info.get("docker_healthy") is not None and info["docker_healthy"] != "healthy":
        reasons.append(f"container docker_health: {info.get('docker_healthy')}")
    cl = info.get("cert_left")
    if isinstance(cl, int) and cl < renewal_guard:
        reasons.append(f"certificate rail {cl} signatures before renewal (renewal needs approval; guard {renewal_guard})")
    tml = info.get("token_minutes_left")
    if isinstance(tml, (int, float)) and tml < 15:
        reasons.append(f"token expires in {tml} min (mint spends 1 CA index; needs approval)")
    for drive, free in (info.get("disk_free_gb") or {}).items():
        floor = (info.get("disk_floor_gb") or {}).get(drive)
        if isinstance(free, (int, float)) and isinstance(floor, (int, float)) and free < floor:
            reasons.append(f"disk {drive} {free} GB below floor {floor} GB")
    return reasons


# ---------------- new tool handlers ----------------

def tool_mode_card(args: dict[str, Any]) -> dict[str, Any]:
    mode_id = args.get("mode_id")
    family = args.get("family", "all")
    query = args.get("query")
    catalog = load_catalog()
    entries = catalog["modes"]
    matched: list[dict[str, Any]] = []
    if isinstance(mode_id, str) and mode_id.strip():
        matched = [e for e in entries if e["mode_id"] == mode_id.strip()]
        if not matched:
            return err(f"unknown mode_id: {mode_id}", "not_found")
    else:
        matched = list(entries)
    if isinstance(family, str) and family.strip() and family != "all":
        matched = [e for e in matched if e["family"] == family]
    if isinstance(query, str) and query.strip():
        q = query.strip().lower()

        def hit(e: dict[str, Any]) -> bool:
            hay = " ".join([e["mode_id"], e["title"], e["theory_anchor"], e["channel_switch_route"], e["family"], str(e["stop_rules"]), str(e["lean_modules"]), str(e["example_call"]), str(e["plant_verdict"])])
            return q in hay.lower()

        matched = [e for e in matched if hit(e)]
    if not matched:
        return err("no catalog entries match the filter", "not_found")
    return {"ok": True, "status": "OK", "count": len(matched), "modes": matched}


def _gate_payload(decision: str, reasons: list[str], **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": True,
        "status": decision,
        "decision": decision,
        "estimated_index_spend": 0,
        "seal_sha256": None,
        "reuse_receipt": None,
        "checks": [],
        "reasons": reasons,
        "bundle_verification": None,
        "budget": None,
        "no_engine_calls": True,
        "no_token_mint": True,
        "no_disk_writes": True,
    }
    payload.update(extra)
    return payload


def tool_preflight_gate(args: dict[str, Any]) -> dict[str, Any]:
    bundle_path = args.get("bundle_path")
    mode = args.get("mode")
    seal_name = args.get("seal_name")
    claim = args.get("claim")
    threshold = args.get("threshold")
    kwargs = args.get("kwargs")
    max_index_spend = args.get("max_index_spend", 1)
    pulse_path = args.get("pulse_path")

    if not isinstance(bundle_path, str) or not bundle_path.strip():
        return err("bundle_path is required")
    root = Path(bundle_path).expanduser().resolve()
    if not root.is_dir():
        return err(f"bundle_path is not a directory: {root}", "not_found")
    if not isinstance(mode, str) or not mode.strip():
        return err("mode is required")
    if not isinstance(seal_name, str) or not seal_name.strip():
        return err("seal_name is required")

    # claim is required for a decision
    if not isinstance(claim, str) or not claim.strip():
        return _gate_payload("OFFLINE-ONLY", ["claim is required"])

    # mode must be known
    entries = _find_mode_entries(mode.strip())
    if not entries:
        return _gate_payload("OFFLINE-ONLY", [f"unknown mode_id: {mode}"])
    entry = entries[0]
    if not entry["json_callable"]:
        return _gate_payload("OFFLINE-ONLY", [f"mode is not JSON-callable: {mode} (cannot be planned for a live HTTP call)"])

    # threshold requirement
    if entry["threshold_required"]:
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or threshold <= 0:
            return _gate_payload("OFFLINE-ONLY", ["mode is threshold-gated; threshold (>0) is required"])

    # bundle verification
    vres = tool_verify_bundle({"bundle_path": str(root)})
    if not vres.get("ok"):
        return _gate_payload("OFFLINE-ONLY", [f"bundle verification failed: {vres.get('status')}"])
    payload_extra: dict[str, Any] = {"bundle_verification": {"status": vres["status"], "pass": vres["summary"]["pass"], "fail": vres["summary"]["fail"]}}

    # seal
    seal_path = root / "seals" / f"{seal_name.strip()}.seal.json"
    if not seal_path.is_file():
        return _gate_payload("OFFLINE-ONLY", [f"pre-run seal missing: seals/{seal_name.strip()}.seal.json"])
    try:
        seal_sha = _seal_sha256_from_file(seal_path)
    except (OSError, json.JSONDecodeError):
        return _gate_payload("OFFLINE-ONLY", ["pre-run seal is malformed JSON"])

    # dedupe against existing signed receipts
    receipts = _bundle_receipts(root)
    reuse = None
    for r in receipts:
        if r.get("seal", {}).get("sha256") == seal_sha:
            reuse = r
            break
    if reuse is not None:
        return _gate_payload("OFFLINE-ONLY", [f"reuse: a signed receipt already covers seal {seal_sha}"], seal_sha256=seal_sha,
                               reuse_receipt={"name": (reuse.get("receipt") or {}).get("name"), "file": reuse.get("_file"),
                                              "created": (reuse.get("receipt") or {}).get("created")})

    estimated = 1
    reasons: list[str] = []
    budget = None
    if pulse_path:
        pulse = _load_pulse(pulse_path)
        if pulse is not None:
            info = _pulse_info(pulse)
            budget = info
            reasons.extend(_budget_reasons(info))
    if estimated > max_index_spend:
        reasons.append(f"estimated spend {estimated} exceeds max_index_spend {max_index_spend}")
    if reasons:
        return _gate_payload("WAIT", reasons, seal_sha256=seal_sha, bundle_verification=payload_extra["bundle_verification"], budget=budget, estimated_index_spend=estimated)
    return _gate_payload("GO", [], seal_sha256=seal_sha, bundle_verification=payload_extra["bundle_verification"], budget=budget, estimated_index_spend=estimated)


def tool_batch_planner(args: dict[str, Any]) -> dict[str, Any]:
    bundle_path = args.get("bundle_path")
    candidates = args.get("candidates")
    max_index_spend = args.get("max_index_spend", 5)
    pulse_path = args.get("pulse_path")
    if not isinstance(bundle_path, str) or not bundle_path.strip():
        return err("bundle_path is required")
    if not isinstance(candidates, list) or not candidates:
        return err("candidates is required (non-empty list)")
    root = Path(bundle_path).expanduser().resolve()
    receipts = _bundle_receipts(root) if root.is_dir() else []
    receipt_shas = {r.get("seal", {}).get("sha256") for r in receipts if r.get("seal", {}).get("sha256")}

    planned: list[dict[str, Any]] = []
    deferred: list[dict[str, Any]] = []
    reuse_count = 0
    new_items: list[dict[str, Any]] = []
    for c in candidates:
        if not isinstance(c, dict):
            deferred.append({"reason": "candidate is not an object", "candidate": c})
            continue
        mode = c.get("mode")
        entries = _find_mode_entries(mode) if isinstance(mode, str) else []
        if not entries:
            deferred.append({"candidate": c, "reason": f"unknown mode: {mode}"})
            continue
        if not entries[0]["json_callable"]:
            deferred.append({"candidate": c, "reason": f"mode is not JSON-callable: {mode}"})
            continue
        seal_name = c.get("seal_name")
        reuse = False
        if isinstance(seal_name, str) and seal_name.strip():
            seal_path = root / "seals" / f"{seal_name.strip()}.seal.json"
            if seal_path.is_file():
                try:
                    sha = _seal_sha256_from_file(seal_path)
                    if sha in receipt_shas:
                        reuse = True
                except (OSError, json.JSONDecodeError):
                    pass
        if reuse:
            reuse_count += 1
            continue
        new_items.append(c)

    # MVI ranking: A/(w^2*cost) when available
    def mvi(c: dict[str, Any]) -> float | None:
        A = c.get("A"); w = c.get("w"); cost = c.get("cost")
        if isinstance(A, (int, float)) and isinstance(w, (int, float)) and w > 0 and isinstance(cost, (int, float)) and cost > 0:
            return A / (w ** 2 * cost)
        return None

    def sort_key(c: dict[str, Any]) -> tuple:
        v = mvi(c)
        if v is None:
            return (1, 0)  # after MVI ones
        return (0, -v)

    new_items.sort(key=sort_key)
    for c in new_items:
        if len(planned) < max_index_spend:
            planned.append(c)
        else:
            deferred.append({"candidate": c, "reason": f"index cap max_index_spend={max_index_spend} exceeded"})
    # budget check from pulse
    if pulse_path:
        pulse = _load_pulse(pulse_path)
        if pulse is not None:
            info = _pulse_info(pulse)
            cl = info.get("cert_left")
            if isinstance(cl, int) and len(planned) > cl:
                for c in planned[cl:]:
                    deferred.append({"candidate": c, "reason": f"certificate rail has only {cl} indices left"})
                planned = planned[:cl] if isinstance(cl, int) and cl >= 0 else planned

    return {
        "ok": True,
        "status": "OK",
        "planned": planned,
        "deferred": deferred,
        "reuse_count": reuse_count,
        "estimated_index_spend": len(planned),
    }


def _verdict_route(verdict: str) -> str:
    table = {
        "RESOLVED": "SURFACE",
        "SPEND": "SPEND",
        "CALIBRATE": "RECALIBRATE",
        "THRESHOLD-REQUIRED": "SUPPLY-THRESHOLD",
        "CERTIFIED-NO": "SURFACE + SWITCH (channel)",
        "INDETERMINATE": "SUPPLY-DECLARATION",
        "GREEN-LIGHT": "SURFACE",
        "WELD-DETECTED": "SURFACE (then certify_legitimacy)",
        "NO-WELD": "SURFACE + SWITCH (counts only when powered)",
        "NOT-TESTABLE": "add a distinct axis value",
        "FORM-SPLIT": "report both forms (at most one is true)",
        "PER-FORM": "report each form side by side",
        "EDGE": "withdrawn (every form with an interval is at the fit edge)",
    }
    return table.get(verdict, "operator routes by the mode's own verdict")


def tool_receipt_inspect(args: dict[str, Any]) -> dict[str, Any]:
    receipt_path = args.get("receipt_path")
    if not isinstance(receipt_path, str) or not receipt_path.strip():
        return err("receipt_path is required")
    p = Path(receipt_path)
    if not p.is_file():
        return err(f"receipt file not found: {p}", "not_found")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        return err(f"receipt is not valid JSON: {e}", "bad_json")
    if isinstance(data, dict) and isinstance(data.get("receipt"), dict):
        data = data["receipt"]
    elif not isinstance(data, dict):
        return err("receipt JSON must be an object", "bad_json")

    name = data.get("name") or data.get("kind") or "unknown"
    engine = data.get("engine") or {}
    evidence_tier = "KERNEL-PROVEN" if engine.get("lean_commit") else "PROVENANCE"
    result = data.get("result") or {}
    verdicts: list[str] = []
    terminal: list[str] = []
    routes: list[str] = []
    next_actions: list[str] = []
    for call, payload in result.items():
        if not isinstance(payload, dict):
            continue
        v = payload.get("verdict")
        if isinstance(v, str) and v not in verdicts:
            verdicts.append(v)
        if v in TERMINAL_VERDICTS:
            terminal.append(v)
        routes.append(f"{call}: {_verdict_route(v) if v else 'no verdict'}")
        if v in TERMINAL_VERDICTS:
            if v == "CERTIFIED-NO" and payload.get("anti_tbc_separates") is False:
                next_actions.append(f"{call}: axis does not convert; stop spending on this axis (anti_TBC_separates=false)")
            elif v in ("CERTIFIED-NO", "CALIBRATE", "THRESHOLD-REQUIRED", "NOT-TESTABLE", "EDGE"):
                next_actions.append(f"{call}: terminal non-retry verdict ({v}); follow route {_verdict_route(v)}")
    return {
        "ok": True,
        "status": "OK",
        "receipt_name": name,
        "verdicts": verdicts,
        "routes": routes,
        "terminal_non_retry": terminal,
        "evidence_tier": evidence_tier,
        "next_actions": next_actions,
    }


def tool_cost_ledger(args: dict[str, Any]) -> dict[str, Any]:
    bundle_path = args.get("bundle_path")
    pulse_path = args.get("pulse_path")
    renewal_guard = args.get("renewal_guard", RENEWAL_GUARD_DEFAULT)
    if not isinstance(bundle_path, str) or not bundle_path.strip():
        return err("bundle_path is required")
    root = Path(bundle_path).expanduser().resolve()
    receipts: list[dict[str, Any]] = []
    if root.is_dir():
        receipts = _bundle_receipts(root)

    pulse = None
    if pulse_path:
        pulse = _load_pulse(pulse_path)
    info = _pulse_info(pulse)

    cert_left = info.get("cert_left")
    ca_left = info.get("ca_left")
    cert_delta = None
    ca_delta = None
    terminal: list[str] = []
    for r in receipts:
        data = r.get("receipt") or r
        res = data.get("result") or {}
        if isinstance(res, dict):
            for call, payload in res.items():
                if isinstance(payload, dict) and payload.get("verdict") in TERMINAL_VERDICTS:
                    terminal.append(f"{r.get('_file') or data.get('name')}/{call}:{payload['verdict']}")

    disk_headroom: dict[str, Any] = {}
    for drive, free in (info.get("disk_free_gb") or {}).items():
        floor = (info.get("disk_floor_gb") or {}).get(drive, 0)
        if isinstance(free, (int, float)):
            disk_headroom[drive] = round(free - floor, 2)

    notes: list[str] = []
    if not info.get("read"):
        notes.append("no pulse supplied; index headroom unknown")
    if isinstance(cert_left, int) and cert_left < renewal_guard:
        notes.append(f"certificate rail {cert_left} < renewal guard {renewal_guard}")
    return {
        "ok": True,
        "status": "OK",
        "cert_left": cert_left,
        "ca_left": ca_left,
        "renewal_guard": renewal_guard,
        "cert_index_delta": cert_delta,
        "ca_index_delta": ca_delta,
        "receipts": {"on_disk_total": len(receipts), "terminal_verdicts": terminal},
        "disk_headroom_gb": disk_headroom,
        "notes": notes,
    }



def tool_privacy_attest(args: dict[str, Any]) -> dict[str, Any]:
    commitment = args.get("commitment_sha256")
    predicates = args.get("predicates")
    receipt_path = args.get("receipt_path")
    if not isinstance(commitment, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", commitment.strip()):
        return err("commitment_sha256 must be a 64-character hex SHA-256 hash")
    commitment = commitment.lower().strip()
    if not isinstance(predicates, list) or not predicates:
        return err("predicates is required (non-empty list)")
    checks = []
    all_pass = True
    for i, pr in enumerate(predicates):
        if not isinstance(pr, dict):
            return err(f"predicate {i} must be an object")
        metric = pr.get("metric")
        op = pr.get("op")
        bound = pr.get("bound")
        observed = pr.get("observed_or_committed")
        if not isinstance(metric, str) or not metric.strip():
            return err(f"predicate {i} missing metric")
        if op not in (">=", "<=", "==", ">", "<"):
            return err(f"predicate {i} has invalid op")
        if not isinstance(bound, (int, float)) or isinstance(bound, bool) or not isinstance(observed, (int, float)) or isinstance(observed, bool):
            return err(f"predicate {i} requires numeric bound and observed_or_committed")
        ok = False
        if op == ">=": ok = observed >= bound
        elif op == "<=": ok = observed <= bound
        elif op == "==": ok = observed == bound
        elif op == ">": ok = observed > bound
        elif op == "<": ok = observed < bound
        checks.append({"metric": metric, "op": op, "bound": bound, "observed_or_committed": observed, "pass": ok, "status": "PASS" if ok else "REFUSE"})
        if not ok:
            all_pass = False
    receipt_binding = {"checked": False, "match": None, "receipt_path": None, "reason": None}
    notes = ["No raw PII or underlying records were read; evaluation used provided aggregates only."]
    if isinstance(receipt_path, str) and receipt_path.strip():
        p = Path(receipt_path).expanduser().resolve()
        receipt_binding["checked"] = True
        receipt_binding["receipt_path"] = str(p)
        if not p.is_file():
            receipt_binding["match"] = False
            receipt_binding["reason"] = "receipt file not found"
            all_pass = False
            notes.append("Receipt binding failed: receipt file not found.")
        else:
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                rec = data.get("receipt") if isinstance(data, dict) and isinstance(data.get("receipt"), dict) else data
                # look for common commitment field names
                found = None
                if isinstance(rec, dict):
                    for k in ("input_commitment", "commitment_sha256", "commitment", "salted_commitment", "aggregate_commitment"):
                        v = rec.get(k)
                        if isinstance(v, str) and re.fullmatch(r"[a-fA-F0-9]{64}", v.strip()):
                            found = v.lower().strip()
                            break
                    # also check nested seal/result hints
                    if found is None:
                        seal = rec.get("seal") or {}
                        if isinstance(seal, dict):
                            v = seal.get("sha256")
                            if isinstance(v, str) and re.fullmatch(r"[a-fA-F0-9]{64}", v.strip()):
                                found = v.lower().strip()
                receipt_binding["match"] = (found == commitment) if found is not None else False
                if found is None:
                    receipt_binding["reason"] = "no commitment field found in receipt"
                    notes.append("Receipt loaded but no commitment field was found to bind; binding marked false (fail-closed).")
                    all_pass = False
                elif not receipt_binding["match"]:
                    receipt_binding["reason"] = "commitment mismatch"
                    notes.append("Receipt commitment does not match provided commitment_sha256.")
                    all_pass = False
                else:
                    notes.append("Receipt commitment matches provided commitment_sha256.")
            except (OSError, json.JSONDecodeError) as e:
                receipt_binding["match"] = False
                receipt_binding["reason"] = f"receipt parse error: {e}"
                all_pass = False
                notes.append("Receipt binding failed: receipt could not be parsed.")
    return {
        "ok": True,
        "status": "PASS" if all_pass else "REFUSE",
        "commitment_sha256": commitment,
        "all_pass": all_pass,
        "checks": checks,
        "receipt_binding": receipt_binding,
        "notes": notes,
    }


def tool_zirconolite_floor(args: dict[str, Any]) -> dict[str, Any]:
    domain = args.get("domain", "zirconolite-durability")
    A = args.get("A")
    B = args.get("B")
    B_ci_upper = args.get("B_ci_upper")
    threshold = args.get("threshold")
    w_current = args.get("w_current")
    anti = args.get("anti_tbc_separates", True)
    allowed_domains = {"zirconolite-durability", "certificate-longevity", "sensor-observability", "general-floor"}
    if domain not in allowed_domains:
        return err(f"domain must be one of {sorted(allowed_domains)}")
    for name, val in [("A", A), ("B", B), ("B_ci_upper", B_ci_upper), ("threshold", threshold)]:
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            return err(f"{name} is required and must be numeric")
    if A < 0 or B < 0 or B_ci_upper < 0 or threshold <= 0:
        return err("A,B,B_ci_upper must be >= 0 and threshold must be > 0")
    if w_current is not None and (not isinstance(w_current, (int, float)) or isinstance(w_current, bool) or w_current <= 0):
        return err("w_current must be > 0 when provided")
    if not isinstance(anti, bool):
        return err("anti_tbc_separates must be boolean")
    reasons = []
    verdict = "RESOLVED"
    floor_pass = True
    w_star = None
    budget_remaining = None
    if not anti:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append("anti_tbc_separates is false: axis does not convert (fail-closed, stop spending on this axis)")
    elif B_ci_upper > threshold:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append(f"B_ci_upper {B_ci_upper} exceeds threshold {threshold}: irreducible floor breach (fail-closed)")
    elif B > threshold:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append(f"B {B} exceeds threshold {threshold}: irreducible floor breach (fail-closed)")
    else:
        denom = (threshold * threshold - B)
        if denom <= 0:
            verdict = "THRESHOLD-REQUIRED"
            floor_pass = False
            reasons.append("threshold^2 <= B: no admissible budget (fail-closed)")
        else:
            w_star = A / denom
            reasons.append(f"admissible if w >= w_star ({w_star:.6g}); B below threshold")
            if w_current is not None:
                budget_remaining = w_current - w_star
                if w_current < w_star:
                    verdict = "SPEND"
                    floor_pass = False
                    reasons.append(f"w_current {w_current} below w_star {w_star:.6g}: more exposure/resource needed")
                else:
                    verdict = "RESOLVED"
                    floor_pass = True
                    reasons.append(f"w_current {w_current} meets or exceeds w_star {w_star:.6g}")
    return {
        "ok": True,
        "status": "OK",
        "domain": domain,
        "verdict": verdict,
        "floor_pass": floor_pass,
        "w_star": w_star,
        "budget_remaining": budget_remaining,
        "reasons": reasons,
        "anti_tbc_separates": anti,
        "inputs": {"A": A, "B": B, "B_ci_upper": B_ci_upper, "threshold": threshold, "w_current": w_current},
        "notes": ["Deterministic local floor evaluation only; no disk writes, no network calls, no certification issued."],
    }


def tool_optimizer_plan(args: dict[str, Any]) -> dict[str, Any]:
    objective = args.get("objective", "inference-guardrail")
    mode_ids = args.get("mode_ids")
    include_benchmarks = args.get("include_benchmarks", True)
    allowed = {"inference-guardrail", "security-hardening", "hyperparameter-floor", "multi-channel-mvi", "cross-family-transfer"}
    if objective not in allowed:
        return err(f"objective must be one of {sorted(allowed)}")
    catalog = load_catalog()
    by_id = {}
    for e in catalog["modes"]:
        by_id.setdefault(e["mode_id"], e)
    defaults = {
        "inference-guardrail": ["certify", "certify_selection", "certify_provenance", "certify_tail"],
        "security-hardening": ["certify", "certify_provenance", "certify_selection", "mvi"],
        "hyperparameter-floor": ["certify", "certify_channel_selection", "certify_dose", "mvi"],
        "multi-channel-mvi": ["mvi", "certify_channel_selection", "certify_conjugacy", "certify_equilibrium"],
        "cross-family-transfer": ["certify_conjugacy", "certify_equilibrium", "certify_transfer", "certify_tail"],
    }
    selected = defaults[objective][:]
    if isinstance(mode_ids, list) and mode_ids:
        cleaned = []
        for m in mode_ids:
            if isinstance(m, str) and m.strip():
                cleaned.append(m.strip())
        if cleaned:
            selected = cleaned
    stages = []
    unknown = []
    for idx, mid in enumerate(selected, start=1):
        e = by_id.get(mid)
        if not e:
            unknown.append(mid)
            stages.append({"step": idx, "mode_id": mid, "status": "UNKNOWN", "action": "Select a valid mode_id from ledgerwell_mode_card."})
            continue
        stage = {
            "step": idx,
            "mode_id": mid,
            "title": e.get("title"),
            "family": e.get("family"),
            "action": "seal -> preflight(sign=false) -> inspect verdict -> certify only on explicit approval",
            "threshold_required": e.get("threshold_required"),
            "json_callable": e.get("json_callable"),
            "channel_switch_route": e.get("channel_switch_route"),
            "stop_rules": e.get("stop_rules"),
            "lean_modules": e.get("lean_modules", []),
        }
        if include_benchmarks:
            stage["benchmark_wiring"] = e.get("benchmark_wiring")
            stage["recorded_values"] = e.get("recorded_values")
            stage["security_defense_mapping"] = e.get("security_defense_mapping")
        stages.append(stage)
    checkpoints = [
        "Create additive pre-run seal before any execution or optimization step.",
        "Run preflight gate with max_index_spend=0 for planning, then 1 only on approved live call.",
        "Reject tampered inputs: if bundle verification or receipt binding fails, stop (fail-closed).",
        "Never retry terminal non-retry verdicts (CERTIFIED-NO, CALIBRATE, THRESHOLD-REQUIRED, NO-RECEIPT, NOT-TESTABLE, EDGE, FORM-SPLIT).",
        "Use signed receipts only as evidence; unsigned rail checks are previews, not certification.",
    ]
    return {
        "ok": True,
        "status": "OK",
        "objective": objective,
        "selected_mode_ids": selected,
        "unknown_mode_ids": unknown,
        "stages": stages,
        "anti_tampering_checkpoints": checkpoints,
        "notes": ["Plan is local and deterministic; no disk writes, no network calls, no index spend."],
    }


CARBON_LEAN_MODULES = [
    "EngineRules",
    "FloorValidity",
    "Receipt",
    "Spatial",
    "Conservation",
    "ConservationCheck",
]
CARBON_STATUSES = {"issued", "retired", "bridged", "cancelled"}


def tool_carbon_audit(args: dict[str, Any]) -> dict[str, Any]:
    direction = args.get("audit_direction", "back-and-forward")
    registry_name = args.get("registry_name")
    project_id = args.get("project_id")
    serial_records = args.get("serial_records")
    baseline_fit = args.get("baseline_fit")
    commitment = args.get("commitment_sha256")

    findings: list[str] = []
    lean_modules = list(CARBON_LEAN_MODULES)

    def result(status: str, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": status in ("CERTIFIED-PASS", "E233-PREDICTED-OK"),
            "status": status,
            "audit_direction": direction,
            "registry_name": registry_name,
            "project_id": project_id,
            "lean_modules": lean_modules,
            "findings": findings,
        }
        payload.update(extra)
        return payload

    if direction not in ("backward", "forward", "back-and-forward"):
        return err("audit_direction must be backward, forward, or back-and-forward")
    if not isinstance(registry_name, str) or not registry_name.strip():
        return err("registry_name is required")
    if not isinstance(project_id, str) or not project_id.strip():
        return err("project_id is required")
    if not isinstance(serial_records, list) or not serial_records:
        return err("serial_records is required (non-empty list)")
    if commitment is not None:
        if not isinstance(commitment, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", commitment.strip()):
            return err("commitment_sha256 must be a 64-character hex SHA-256 hash")
        commitment = commitment.strip().lower()
    if baseline_fit is not None and not isinstance(baseline_fit, dict):
        return err("baseline_fit must be an object when provided")

    empty_dc = {
        "duplicate_serials": [],
        "double_retired": [],
        "net_valid_tco2e": 0.0,
        "offending_serials": [],
        "bridge_anomalies": [],
        "overlapping_boundaries": [],
    }
    empty_back = {"checked": False, "serial_continuity": None, "baseline_separation": None}
    empty_fwd = {"checked": False, "floor_boundary": None, "predicted_boundary_transfer": None}

    # 1) Strict double-count & registry integrity gate (fail-closed)
    seen_serials: dict[str, list[dict[str, Any]]] = {}
    retired_serials: set[str] = set()
    double_retired: list[str] = []
    invalid_status_serials: list[str] = []
    bridge_anomalies: list[str] = []
    invalid_records: list[str] = []
    for i, rec in enumerate(serial_records):
        if not isinstance(rec, dict):
            invalid_records.append(f"record[{i}]")
            continue
        sid = rec.get("serial_id")
        status = rec.get("status")
        qty = rec.get("quantity_tco2e")
        vyear = rec.get("vintage_year")
        if not isinstance(sid, str) or not sid.strip():
            invalid_records.append(f"record[{i}].serial_id")
            continue
        sid = sid.strip()
        if status not in CARBON_STATUSES:
            invalid_status_serials.append(sid)
        if not isinstance(qty, (int, float)) or isinstance(qty, bool) or qty <= 0:
            invalid_records.append(sid)
        if not isinstance(vyear, int) or isinstance(vyear, bool) or vyear < 1990 or vyear > 2100:
            invalid_records.append(sid)
        seen_serials.setdefault(sid, []).append(rec)
        if status == "retired":
            if sid in retired_serials:
                if sid not in double_retired:
                    double_retired.append(sid)
            retired_serials.add(sid)
        if status == "bridged":
            verified = rec.get("bridge_verified")
            ben_commit = rec.get("beneficiary_commitment")
            has_lock = verified is True or (
                isinstance(ben_commit, str) and bool(re.fullmatch(r"[a-fA-F0-9]{64}", ben_commit.strip()))
            )
            if verified is False or not has_lock:
                bridge_anomalies.append(sid)
                findings.append(f"unverified registry bridge or missing lock/cancellation commitment for serial {sid}")

    duplicate_serials = sorted(sid for sid, recs in seen_serials.items() if len(recs) > 1)
    status_conflicts: list[str] = []
    for sid, recs in seen_serials.items():
        statuses = {r.get("status") for r in recs if isinstance(r, dict)}
        if "bridged" in statuses and ("issued" in statuses or "retired" in statuses):
            has_lock = any(
                r.get("bridge_verified") is True or
                (isinstance(r.get("beneficiary_commitment"), str) and
                 bool(re.fullmatch(r"[a-fA-F0-9]{64}", str(r.get("beneficiary_commitment")).strip())))
                for r in recs if isinstance(r, dict)
            )
            if not has_lock:
                status_conflicts.append(sid)

    # overlapping vintage / parcel boundary check (public identifiers only)
    overlapping_boundaries: list[dict[str, Any]] = []
    parcel_vintages: dict[str, list[tuple[int, str]]] = {}
    for rec in serial_records:
        if not isinstance(rec, dict):
            continue
        parcel = rec.get("parcel_id")
        vyear = rec.get("vintage_year")
        sid = rec.get("serial_id")
        if isinstance(parcel, str) and parcel.strip() and isinstance(vyear, int) and isinstance(sid, str):
            parcel_vintages.setdefault(parcel.strip(), []).append((vyear, sid.strip()))
    for parcel, entries in sorted(parcel_vintages.items()):
        by_year: dict[int, set[str]] = {}
        for vyear, sid in entries:
            by_year.setdefault(vyear, set()).add(sid)
        for vyear, sids in sorted(by_year.items()):
            if len(sids) > 1:
                overlapping_boundaries.append({"parcel_id": parcel, "vintage_year": vyear, "serial_ids": sorted(sids)})
                findings.append(f"overlapping parcel/vintage boundary on parcel {parcel} vintage {vyear}: multiple serials")

    net_valid = 0.0
    for sid, recs in seen_serials.items():
        if len(recs) == 1:
            rec = recs[0]
            qty = rec.get("quantity_tco2e")
            st = rec.get("status")
            if isinstance(qty, (int, float)) and not isinstance(qty, bool) and qty > 0:
                # issued and bridged (verified) represent outstanding/active credits; retired and cancelled do not
                if st in ("issued", "bridged") and sid not in bridge_anomalies and sid not in invalid_status_serials:
                    net_valid += float(qty)

    offending = sorted(set(duplicate_serials + double_retired + status_conflicts + invalid_status_serials + bridge_anomalies + invalid_records))
    dc_check = {
        "duplicate_serials": duplicate_serials,
        "double_retired": double_retired,
        "net_valid_tco2e": net_valid,
        "offending_serials": offending,
        "bridge_anomalies": sorted(set(bridge_anomalies)),
        "status_conflicts": sorted(set(status_conflicts)),
        "invalid_status_serials": sorted(set(invalid_status_serials)),
        "invalid_records": sorted(set(invalid_records)),
        "overlapping_boundaries": overlapping_boundaries,
    }

    if offending or overlapping_boundaries:
        if duplicate_serials:
            findings.append("DOUBLE-COUNT-REFUSED: duplicate serial IDs " + ", ".join(duplicate_serials))
        if double_retired:
            findings.append("DOUBLE-COUNT-REFUSED: double-retired serial IDs " + ", ".join(double_retired))
        if status_conflicts:
            findings.append("DOUBLE-COUNT-REFUSED: issued/bridged lock conflicts " + ", ".join(status_conflicts))
        if bridge_anomalies:
            findings.append("CERTIFIED-NO: unverified bridge serial IDs " + ", ".join(sorted(set(bridge_anomalies))))
        if invalid_status_serials:
            findings.append("CERTIFIED-NO: invalid status serial IDs " + ", ".join(sorted(set(invalid_status_serials))))
        if invalid_records:
            findings.append("CERTIFIED-NO: invalid record fields " + ", ".join(sorted(set(invalid_records))))
        return result(
            "DOUBLE-COUNT-REFUSED" if (duplicate_serials or double_retired or status_conflicts) else "CERTIFIED-NO",
            double_count_check=dc_check,
            backward_audit=empty_back,
            forward_certification=empty_fwd,
            commitment_sha256=commitment,
        )

    # 2) Backward audit (historical verification)
    backward_audit: dict[str, Any] = {"checked": direction in ("backward", "back-and-forward")}
    baseline_failure = False
    if backward_audit["checked"]:
        vintages = [r.get("vintage_year") for r in serial_records if isinstance(r, dict)]
        backward_audit["serial_continuity"] = {
            "total_records": len(serial_records),
            "unique_serials": len(seen_serials),
            "quantity_positive": all(
                isinstance(r.get("quantity_tco2e"), (int, float)) and not isinstance(r.get("quantity_tco2e"), bool) and r["quantity_tco2e"] > 0
                for r in serial_records if isinstance(r, dict)
            ),
            "vintage_years": sorted(set(v for v in vintages if isinstance(v, int))),
            "retired_tco2e": sum(
                float(r["quantity_tco2e"]) for r in serial_records
                if isinstance(r, dict) and r.get("status") == "retired" and isinstance(r.get("quantity_tco2e"), (int, float))
            ),
        }
        findings.append("backward audit: serial continuity and positive quantities verified; no duplicate or double-retired serials")
        if baseline_fit is not None:
            anti = baseline_fit.get("anti_tbc_separates")
            p4 = baseline_fit.get("p4_valid")
            backward_audit["baseline_separation"] = {
                "anti_tbc_separates": anti,
                "p4_valid": p4,
                "pass": anti is True and p4 is True,
            }
            if anti is not True or p4 is not True:
                baseline_failure = True
                findings.append("CERTIFIED-NO: baseline separation failed (anti_tbc_separates and p4_valid must both be true)")

    # 3) Forward certification (ex-ante issuance & permanence gate)
    forward_cert: dict[str, Any] = {"checked": direction in ("forward", "back-and-forward")}
    forward_no_receipt = False
    forward_failure = False
    e233_ok = False
    if forward_cert["checked"]:
        if baseline_fit is None:
            forward_no_receipt = True
            forward_cert["floor_boundary"] = "NO-RECEIPT"
            findings.append("NO-RECEIPT: baseline_fit is required for forward ex-ante certification")
        else:
            B = baseline_fit.get("B")
            B_ci_upper = baseline_fit.get("B_ci_upper")
            threshold = baseline_fit.get("threshold")
            predicted_B = baseline_fit.get("predicted_B")
            anti = baseline_fit.get("anti_tbc_separates")
            p4 = baseline_fit.get("p4_valid")
            for name, val in (("B", B), ("B_ci_upper", B_ci_upper), ("threshold", threshold)):
                if not isinstance(val, (int, float)) or isinstance(val, bool):
                    forward_no_receipt = True
                    findings.append(f"NO-RECEIPT: baseline_fit.{name} is required and must be numeric")
            if not forward_no_receipt:
                if threshold <= 0 or B < 0 or B_ci_upper < 0:
                    forward_failure = True
                    findings.append("CERTIFIED-NO: threshold must be > 0 and B/B_ci_upper >= 0")
                elif anti is not True or p4 is not True:
                    baseline_failure = True
                    forward_failure = True
                    findings.append("CERTIFIED-NO: failed baseline separation on forward gate (anti_tbc_separates and p4_valid must both be true)")
                elif B_ci_upper > threshold or B > threshold:
                    forward_failure = True
                    forward_cert["floor_boundary"] = "NO-RECEIPT"
                    findings.append(f"CERTIFIED-NO: permanence floor B_ci_upper {B_ci_upper} exceeds threshold {threshold}")
                else:
                    forward_cert["floor_boundary"] = "OK"
                    if predicted_B is not None:
                        if not isinstance(predicted_B, (int, float)) or isinstance(predicted_B, bool) or predicted_B < 0:
                            forward_failure = True
                            findings.append("CERTIFIED-NO: predicted_B must be numeric and >= 0 when provided")
                        else:
                            denom = abs(float(B)) if B != 0 else 1.0
                            rel_gap = abs(float(predicted_B) - float(B)) / denom
                            forward_cert["predicted_boundary_transfer"] = {
                                "predicted_B": predicted_B,
                                "B": B,
                                "relative_gap": rel_gap,
                                "within_25_percent": rel_gap <= 0.25,
                            }
                            if rel_gap <= 0.25:
                                e233_ok = True
                                findings.append(f"E233-PREDICTED-OK: predicted_B rel gap {rel_gap:.4f} <= 0.25 boundary transfer")
                            else:
                                forward_failure = True
                                findings.append(f"CERTIFIED-NO: predicted_B rel gap {rel_gap:.4f} exceeds 0.25 band")
                    else:
                        findings.append("forward certification: B_ci_upper within threshold; no predicted_B boundary transfer")

    if forward_no_receipt:
        status = "NO-RECEIPT"
    elif baseline_failure or forward_failure:
        status = "CERTIFIED-NO"
    elif e233_ok:
        status = "E233-PREDICTED-OK"
    elif direction == "backward" and baseline_fit is not None and baseline_fit.get("anti_tbc_separates") is True and baseline_fit.get("p4_valid") is True:
        status = "CERTIFIED-PASS"
    else:
        status = "CERTIFIED-PASS"

    return result(
        status,
        double_count_check=dc_check,
        backward_audit=backward_audit,
        forward_certification=forward_cert,
        commitment_sha256=commitment,
        notes=["Deterministic local audit only; no disk writes, no network calls, no certification issued."],
    )


def tool_run_pipeline(args: dict[str, Any]) -> dict[str, Any]:
    """Deterministic 8-module prediction-execution-validation cycle with closed-loop feedback."""
    stages: list[str] = []
    handoffs: dict[str, Any] = {}
    feedback: list[str] = []

    def finish(status: str, final_verdict: str, bundle_valid: bool = False) -> dict[str, Any]:
        return {
            "ok": status == "PIPELINE-CERTIFIED",
            "status": status,
            "stages_executed": stages,
            "handoffs": handoffs,
            "feedback_actions": feedback,
            "final_verdict": final_verdict,
            "bundle_valid": bundle_valid,
        }

    bundle_path = args.get("bundle_path")
    candidates = args.get("candidates")
    floor_params = args.get("floor_params")
    if not isinstance(bundle_path, str) or not bundle_path.strip():
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: bundle_path is required")
    if not isinstance(candidates, list) or not candidates:
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: candidates must be a non-empty list")
    if not isinstance(floor_params, dict):
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: floor_params must be an object")

    objective = args.get("objective", "security-hardening")
    mode_ids = args.get("mode_ids")
    pulse_path = args.get("pulse_path")
    receipt_path = args.get("receipt_path")
    carbon_params = args.get("carbon_audit_params")
    max_index_spend = args.get("max_index_spend", 5)
    renewal_guard = args.get("renewal_guard", RENEWAL_GUARD_DEFAULT)

    if not isinstance(objective, str) or objective not in {
        "inference-guardrail", "security-hardening", "hyperparameter-floor",
        "multi-channel-mvi", "cross-family-transfer",
    }:
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: invalid objective")
    if mode_ids is not None and (not isinstance(mode_ids, list) or not all(isinstance(m, str) for m in mode_ids)):
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: mode_ids must be a list of strings")
    if not isinstance(max_index_spend, int) or isinstance(max_index_spend, bool) or max_index_spend < 0:
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: max_index_spend must be a non-negative integer")
    if not isinstance(renewal_guard, int) or isinstance(renewal_guard, bool) or renewal_guard < 0:
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: renewal_guard must be a non-negative integer")
    if pulse_path is not None and (not isinstance(pulse_path, str) or not pulse_path.strip()):
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: pulse_path must be a non-empty string")
    if receipt_path is not None and (not isinstance(receipt_path, str) or not receipt_path.strip()):
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: receipt_path must be a non-empty string")
    if carbon_params is not None and not isinstance(carbon_params, dict):
        return finish("PIPELINE-REFUSED", "INPUT-REFUSED: carbon_audit_params must be an object")

    try:
        # Step 1: optimizer_plan
        opt = tool_optimizer_plan({"objective": objective, "mode_ids": mode_ids})
        if not opt.get("ok"):
            return finish("PIPELINE-REFUSED", f"OPTIMIZER-REFUSED: {opt.get('error', 'invalid plan')}")
        stages.append("optimizer_plan")
        handoffs["optimizer_plan"] = {
            "objective": opt.get("objective"),
            "selected_mode_ids": opt.get("selected_mode_ids"),
            "stages": opt.get("stages"),
            "anti_tampering_checkpoints": opt.get("anti_tampering_checkpoints"),
        }

        # Step 2: batch_planner
        batch_args: dict[str, Any] = {
            "bundle_path": bundle_path,
            "candidates": candidates,
            "max_index_spend": max_index_spend,
        }
        if pulse_path:
            batch_args["pulse_path"] = pulse_path
        batch = tool_batch_planner(batch_args)
        if not batch.get("ok"):
            return finish("PIPELINE-REFUSED", f"BATCH-REFUSED: {batch.get('error', 'invalid candidates')}")
        stages.append("batch_planner")
        handoffs["batch_planner"] = {
            "planned": batch.get("planned"),
            "deferred": batch.get("deferred"),
            "reuse_count": batch.get("reuse_count"),
            "estimated_index_spend": batch.get("estimated_index_spend"),
        }

        # Step 3: cost_ledger (quota warning is non-halting)
        cost_args: dict[str, Any] = {"bundle_path": bundle_path, "renewal_guard": renewal_guard}
        if pulse_path:
            cost_args["pulse_path"] = pulse_path
        cost = tool_cost_ledger(cost_args)
        if not cost.get("ok"):
            return finish("PIPELINE-REFUSED", f"COST-REFUSED: {cost.get('error', 'quota check failed')}")
        stages.append("cost_ledger")
        cert_left = cost.get("cert_left")
        handoffs["cost_ledger"] = {
            "cert_left": cert_left,
            "ca_left": cost.get("ca_left"),
            "renewal_guard": renewal_guard,
            "cert_index_delta": cost.get("cert_index_delta"),
            "ca_index_delta": cost.get("ca_index_delta"),
            "receipts": cost.get("receipts"),
            "notes": cost.get("notes"),
        }
        if isinstance(cert_left, int) and cert_left < renewal_guard:
            feedback.append("QUOTA-WARNING: defer non-essential runs until renewal")

        # Step 4: mode_card (primary planned mode)
        planned = batch.get("planned") or []
        primary = None
        if planned and isinstance(planned[0], dict):
            primary = planned[0].get("mode") or planned[0].get("mode_id")
        if not primary and isinstance(mode_ids, list) and mode_ids:
            primary = mode_ids[0]
        if not primary:
            selected = opt.get("selected_mode_ids") or []
            primary = selected[0] if selected else "certify"
        card = tool_mode_card({"mode_id": primary})
        if not card.get("ok"):
            return finish("PIPELINE-REFUSED", f"MODE-CARD-REFUSED: {card.get('error', 'unknown mode')}")
        stages.append("mode_card")
        handoffs["mode_card"] = {
            "mode_id": primary,
            "count": card.get("count"),
            "modes": card.get("modes"),
        }

        # Step 5: zirconolite_floor (exact pipeline math, fail-closed)
        domain = floor_params.get("domain", "general-floor")
        A = floor_params.get("A")
        B = floor_params.get("B")
        B_ci_upper = floor_params.get("B_ci_upper")
        tau = floor_params.get("tau") if floor_params.get("tau") is not None else floor_params.get("threshold")
        w_current = floor_params.get("w_current")
        anti = floor_params.get("anti_tbc_separates", True)
        for name, val in (("A", A), ("B", B), ("B_ci_upper", B_ci_upper), ("tau", tau)):
            if not isinstance(val, (int, float)) or isinstance(val, bool):
                return finish("PIPELINE-REFUSED", f"FLOOR-BREACH: {name} is required and must be numeric")
        if A < 0 or B_ci_upper < 0 or tau <= 0 or not isinstance(anti, bool):
            return finish("PIPELINE-REFUSED", "FLOOR-BREACH: invalid floor parameters (A>=0, B_ci_upper>=0, tau>0, boolean anti_tbc_separates)")
        if w_current is not None and (not isinstance(w_current, (int, float)) or isinstance(w_current, bool) or w_current <= 0):
            return finish("PIPELINE-REFUSED", "FLOOR-BREACH: w_current must be > 0 when provided")

        max_b = max(0.0, float(B))
        denom = float(tau) ** 2 - max_b
        w_star = float(A) / denom if denom > 0 else None
        budget_remaining = max(0.0, 1.0 - w_star) if w_star is not None else 0.0
        floor = tool_zirconolite_floor({
            "domain": domain,
            "A": A,
            "B": max_b,
            "B_ci_upper": B_ci_upper,
            "threshold": tau,
            "w_current": w_current,
            "anti_tbc_separates": anti,
        })
        if not floor.get("ok"):
            return finish("PIPELINE-REFUSED", f"FLOOR-BREACH: {floor.get('error', 'invalid floor')}")
        stages.append("zirconolite_floor")
        floor_pass = bool(floor.get("floor_pass")) and w_star is not None
        handoffs["zirconolite_floor"] = {
            "domain": domain,
            "A": A,
            "B": B,
            "B_ci_upper": B_ci_upper,
            "tau": tau,
            "w_star": round(w_star, 6) if w_star is not None else None,
            "budget_remaining": round(budget_remaining, 6),
            "verdict": floor.get("verdict"),
            "floor_pass": floor_pass,
            "reasons": floor.get("reasons"),
        }
        if not floor_pass:
            feedback.append("FLOOR-BREACH: recalibrate tau or switch channel")
            return finish("PIPELINE-REFUSED", f"FLOOR-BREACH: {floor.get('verdict')}")

        # Step 6: carbon_audit (optional, closed-loop E233 / double-count gate)
        if carbon_params is not None:
            carbon = tool_carbon_audit(carbon_params)
            if not carbon.get("ok") and carbon.get("status") not in ("E233-PREDICTED-OK", "CERTIFIED-PASS"):
                feedback.append(f"CARBON-AUDIT-REFUSED: {carbon.get('status', carbon.get('error', 'refused'))}")
                return finish("PIPELINE-REFUSED", f"CARBON-AUDIT-REFUSED: {carbon.get('status', carbon.get('error', 'refused'))}")
            stages.append("carbon_audit")
            fwd = carbon.get("forward_certification") or {}
            transfer = fwd.get("predicted_boundary_transfer") if isinstance(fwd, dict) else None
            handoffs["carbon_audit"] = {
                "status": carbon.get("status"),
                "registry_name": carbon.get("registry_name"),
                "project_id": carbon.get("project_id"),
                "double_count_check": carbon.get("double_count_check"),
                "predicted_boundary_transfer": transfer,
                "findings": carbon.get("findings"),
            }
            if carbon.get("status") == "E233-PREDICTED-OK":
                feedback.append("E233-CONFIRMED: hyperparameter within 25% band")
            elif carbon.get("status") == "CERTIFIED-PASS":
                feedback.append("CARBON-AUDIT-PASS: registry and baseline certified")

        # Step 7: receipt_inspect
        resolved_receipt = receipt_path
        if not resolved_receipt:
            receipts_dir = Path(bundle_path).expanduser().resolve() / "receipts"
            if receipts_dir.is_dir():
                candidates_files = sorted(p for p in receipts_dir.glob("*.json") if p.is_file())
                if candidates_files:
                    resolved_receipt = str(candidates_files[0])
        if not resolved_receipt:
            feedback.append("RECEIPT-UNAVAILABLE: no receipt_path and no receipts found in bundle")
            return finish("PIPELINE-HALTED", "RECEIPT-UNAVAILABLE")
        receipt = tool_receipt_inspect({"receipt_path": resolved_receipt})
        if not receipt.get("ok"):
            feedback.append(f"RECEIPT-REFUSED: {receipt.get('error', 'invalid receipt')}")
            return finish("PIPELINE-HALTED", "RECEIPT-REFUSED")
        stages.append("receipt_inspect")
        handoffs["receipt_inspect"] = {
            "receipt_name": receipt.get("receipt_name"),
            "verdicts": receipt.get("verdicts"),
            "routes": receipt.get("routes"),
            "terminal_non_retry": receipt.get("terminal_non_retry"),
            "evidence_tier": receipt.get("evidence_tier"),
            "next_actions": receipt.get("next_actions"),
        }

        # Step 8: verify_bundle (final cryptographic gate)
        verified = tool_verify_bundle({"bundle_path": bundle_path})
        stages.append("verify_bundle")
        bundle_valid = verified.get("exit_code") == 0 and bool(verified.get("ok"))
        handoffs["verify_bundle"] = {
            "status": verified.get("status"),
            "exit_code": verified.get("exit_code"),
            "summary": verified.get("summary"),
        }
        if not bundle_valid:
            feedback.append("BUNDLE-VERIFICATION-FAILED: halt pipeline and recalibrate mode card")
            return finish("PIPELINE-HALTED", "BUNDLE-VERIFICATION-FAILED", False)
        carbon_status = (handoffs.get("carbon_audit") or {}).get("status")
        if "E233-CONFIRMED: hyperparameter within 25% band" in feedback:
            final_verdict = "E233-CONFIRMED"
        elif carbon_status:
            final_verdict = carbon_status
        else:
            final_verdict = "FLOOR-SAFE"
        return finish("PIPELINE-CERTIFIED", final_verdict, True)
    except Exception as exc:  # fail closed
        feedback.append(f"PIPELINE-ERROR: {type(exc).__name__}")
        return finish("PIPELINE-HALTED", f"PIPELINE-ERROR: {exc}")


TOOL_HANDLERS = {
    "ledgerwell_verify_bundle": tool_verify_bundle,
    "ledgerwell_create_seal": tool_create_seal,
    "ledgerwell_request_certification": tool_request_certification,
    "ledgerwell_mode_card": tool_mode_card,
    "ledgerwell_preflight_gate": tool_preflight_gate,
    "ledgerwell_batch_planner": tool_batch_planner,
    "ledgerwell_receipt_inspect": tool_receipt_inspect,
    "ledgerwell_cost_ledger": tool_cost_ledger,
    "ledgerwell_privacy_attest": tool_privacy_attest,
    "ledgerwell_zirconolite_floor": tool_zirconolite_floor,
    "ledgerwell_optimizer_plan": tool_optimizer_plan,
    "ledgerwell_carbon_audit": tool_carbon_audit,
    "ledgerwell_run_pipeline": tool_run_pipeline,
}


if __name__ == "__main__":
    raise SystemExit(main())
