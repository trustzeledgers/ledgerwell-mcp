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
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SERVER_NAME = "ledgerwell-mcp"
SERVER_VERSION = "0.2.1"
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


# ---------------- tool definitions (8 tools) ----------------

TOOLS = [
    {
        "name": "ledgerwell_verify_bundle",
        "title": "Verify Proof Bundle Offline",
        "description": "Run read-only cryptographic verification on a LedgerWell proof bundle with zero disk writes or network calls. Set bundle_path to a directory root containing seals/, receipts/, and keys/ subdirectories; validates SHA-256 seal hashes, Ed25519 signatures, seal-to-receipt cross-references, and schema rules, reporting per-file errors for missing paths or malformed JSON without throwing uncaught exceptions. Use this to audit existing artifacts; use ledgerwell_receipt_inspect afterward to interpret verdict routing, or ledgerwell_create_seal to create a new pre-run commitment.",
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
        "description": "Create an immutable pre-run SHA-256 seal file before executing an experiment or model run, with zero network calls or authentication. Pass a filesystem-safe slug for name, supply file_path (to hash an input file), hypothesis (to lock a text claim), or both, and optionally pass data as a human-readable dataset label recorded inside the seal metadata. Writes additively to output_dir (defaulting to ./seals/<name>.seal.json) and fails without overwriting if the target file already exists. Use this before execution; use ledgerwell_preflight_gate before live certification, or ledgerwell_verify_bundle afterward to audit artifacts.",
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
        "description": "Request live Lean 4.36 kernel certification for a boundary claim or sealed proof bundle. Set mode to any JSON-callable mode ID from ledgerwell_mode_card (defaulting to certify), pass claim as the target predicate string, optionally set bundle_path to scope evaluation to pre-sealed artifacts, and keep sign=false for unsigned preview unless explicitly authorized to spend a signature index. Fails closed with NO-RECEIPT when LEDGERWELL_API_KEY is unset or invalid without disk writes, index spend, or fabricated certificates. Run ledgerwell_create_seal and ledgerwell_preflight_gate first; use ledgerwell_verify_bundle instead when validating already-signed receipts locally without credentials.",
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
        "description": "Look up verification modes and theoretical couplings locally from the bundled 41-mode (42-row) catalog with zero network calls or index spend. Pass mode_id to inspect a single mode's parameters, stop conditions, channel-switch route, and cost drivers, or omit mode_id and filter by family (all, core, modes, grounded, materials) and keyword query (returning all matching rows up to 42 entries). Use this first to select the right mode before sealing; use ledgerwell_preflight_gate afterward to validate parameter completeness and budget.",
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
        "description": "Run a zero-spend, read-only Stage-0 preflight check before any live certification call. Pass bundle_path, mode, seal_name (matching seals/<seal_name>.seal.json), and claim; optionally supply positive threshold (> 0), kwargs for canonical SHA-256 deduplication against existing receipts, pulse_path for cached rail health, and max_index_spend (default 1; 0 forces WAIT/OFFLINE-ONLY). Blocks non-JSON-callable modes and missing thresholds, returning GO, WAIT, or OFFLINE-ONLY with zero disk writes. Run after ledgerwell_create_seal and before ledgerwell_request_certification; skip for offline-only verification (use ledgerwell_verify_bundle) or multi-call ordering (use ledgerwell_batch_planner).",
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
        "description": "Order and filter a multi-mode verification batch offline with zero disk writes or index spend. Pass bundle_path for receipt deduplication and candidates as a list of run specs ({ mode, seal_name, threshold?, w?, A?, cost?, kwargs? }), capped at max_index_spend (default 5) and checked against optional pulse_path telemetry (enforcing a 10-index renewal guard). Removes duplicates and invalid specs, prioritizes runs by marginal value of information (A divided by w-squared times cost) or cheapest-first bootstrap cost, and returns an ordered execution queue. Use this for two or more runs; use ledgerwell_preflight_gate for single-call gating.",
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
        "description": "Parse a single .receipt.json file locally (zero disk writes or network calls) to extract its decision verdict, evidence tier, and recommended next action. Pass receipt_path as a valid path to an existing receipt JSON file; the tool checks signal-vs-shuffle separation, residual validity, confidence bounds against threshold, and prediction-match status in canonical order, distinguishing real-floor refusals (switch channel) from non-converting axis refusals (stop spend on axis). Use this after ledgerwell_verify_bundle passes; skip it if bundle verification fails (INVALID) or if you only need multi-receipt index accounting via ledgerwell_cost_ledger.",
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
        "description": "Audit verification quota usage, token-issuance spend, and pass-versus-refusal yield locally with zero disk writes or network calls. Pass bundle_path as a proof bundle directory root; scans receipts/ to count certified passes against terminal refusals (reporting empty counts or per-file parse warnings without throwing if receipts/ is missing or contains invalid JSON), optionally reads pulse_path telemetry JSON (ignoring snapshots older than 90 minutes), and flags a quota warning when remaining signatures drop below renewal_guard (default 10). Use this after execution to account for quota spend; skip before running tools (use ledgerwell_preflight_gate instead).",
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


TOOL_HANDLERS = {
    "ledgerwell_verify_bundle": tool_verify_bundle,
    "ledgerwell_create_seal": tool_create_seal,
    "ledgerwell_request_certification": tool_request_certification,
    "ledgerwell_mode_card": tool_mode_card,
    "ledgerwell_preflight_gate": tool_preflight_gate,
    "ledgerwell_batch_planner": tool_batch_planner,
    "ledgerwell_receipt_inspect": tool_receipt_inspect,
    "ledgerwell_cost_ledger": tool_cost_ledger,
}


if __name__ == "__main__":
    raise SystemExit(main())
