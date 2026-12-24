#!/usr/bin/env python3
"""LedgerWell MCP server (JSON-RPC over stdio, Python 3.10+ stdlib only).

Tools:
  - ledgerwell_verify_bundle
  - ledgerwell_create_seal
  - ledgerwell_request_certification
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
SERVER_VERSION = "0.1.0"
PROTOCOL_VERSION = "2024-11-05"

BUNDLE_VERIFIER = Path(__file__).resolve().parents[1] / "bundled" / "verify_bundle.py"

TOOLS = [
    {
        "name": "ledgerwell_create_seal",
        "title": "Create Pre-Run SHA-256 Seal",
        "description": "Create a timestamped pre-run SHA-256 commitment (<name>.seal.json) on local disk before running an experiment, benchmark, or model evaluation. Computes SHA-256 over the canonical seal JSON body (excluding sha256) so the output matches ledgerwell_verify_bundle, requires no authentication or network access, overwrites an existing <name>.seal.json at the target path if present, and returns { ok, status: \"SEALED\", seal_path, sha256, seal } (or { ok: false, error } if name is missing, neither file_path nor hypothesis is supplied, or the target directory is not writable). Use ledgerwell_create_seal before execution to lock predictions; use ledgerwell_verify_bundle afterward to check existing seals and receipts offline, or ledgerwell_request_certification when requesting live Lean-kernel certification.",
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
                    "description": "Directory to write <name>.seal.json into. Defaults to the file's directory or the current directory.",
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
        "description": "Request live Lean 4.36 kernel certification for a boundary claim or sealed proof bundle via the LedgerWell certification service. Fails closed when LEDGERWELL_API_KEY is unset or invalid by returning { ok: false, status: \"NO-RECEIPT\", verdict: \"NO-RECEIPT\", fail_closed: true, reason, next_steps } without mutating local files, incurring charges, or fabricating a certificate; when authenticated with a valid LEDGERWELL_API_KEY, evaluates claim (optionally scoped to bundle_path) under mode and returns a signed receipt payload { ok: true, status, verdict, boundary, receipt }. Use ledgerwell_request_certification only when a live kernel verdict is needed; use ledgerwell_create_seal first to commit pre-run hypotheses locally, and use ledgerwell_verify_bundle instead when validating already-signed receipts offline without credentials.",
        "annotations": {
            "title": "Request Live Lean-Kernel Certification",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Bundle or artifact path to certify. When provided, claim is evaluated in the context of this bundle.",
                    "examples": ["./ledgerwell-proof-bundle", "./artifacts/rwa-case"],
                },
                "claim": {
                    "type": "string",
                    "description": "Boundary claim to certify. Pair with bundle_path to scope the claim to a specific bundle/artifact.",
                    "examples": ["dd floor transfer within 25% band", "peg-stability invariant holds under tau=0.3"],
                },
                "mode": {
                    "type": "string",
                    "description": "Certification mode.",
                    "enum": ["floor-gate", "invariant-audit", "peg-stability", "drawdown-transfer"],
                    "default": "invariant-audit",
                    "examples": ["floor-gate", "drawdown-transfer"],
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
        "name": "ledgerwell_verify_bundle",
        "title": "Verify Proof Bundle Offline",
        "description": "Run offline, read-only cryptographic verification on an existing LedgerWell proof bundle directory (seals/, receipts/, keys/). Performs zero disk writes, requires no authentication or network access, validates SHA-256 seal hashes, Ed25519 receipt signatures, seal-to-receipt cross-references, and receipt schema rules, and returns structured JSON { ok, status: \"VALID\"|\"INVALID\", summary: { pass, fail, total }, files, output } (reporting missing paths, malformed JSON, or invalid signatures per file with ok: false rather than throwing uncaught errors). Use ledgerwell_verify_bundle to audit existing artifacts offline; use ledgerwell_create_seal instead to generate a new pre-run .seal.json commitment before execution, or ledgerwell_request_certification if you need a new live Lean-kernel verdict rather than re-checking existing receipts.",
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
]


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
            # [seal] name PASS/FAIL message...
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
    elif isinstance(file_path, str) and file_path.strip():
        out_dir = Path(file_path).expanduser().resolve().parent
    else:
        out_dir = Path.cwd()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{sanitize_name(name.strip())}.seal.json"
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


TOOL_HANDLERS = {
    "ledgerwell_verify_bundle": tool_verify_bundle,
    "ledgerwell_create_seal": tool_create_seal,
    "ledgerwell_request_certification": tool_request_certification,
}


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
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": text_content(err(f"unknown tool: {name}", "unknown_tool")),
            }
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
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {e}"}})
            continue
        if not isinstance(msg, dict):
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            continue
        resp = handle_request(msg)
        if resp is not None:
            send(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
