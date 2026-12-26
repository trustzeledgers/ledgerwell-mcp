#!/usr/bin/env python3
"""End-to-end integration test for ledgerwell_run_pipeline (Tool #13).

Exercises the real MCP JSON-RPC rail (tools/list + tools/call) against the
public proof bundle. Zero network calls, zero writes to the bundle; the only
temporary file is a synthetic pulse telemetry JSON in the OS temp directory.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MCP_PATH = Path(__file__).resolve().parents[1] / "mcp" / "ledgerwell_mcp.py"
BUNDLE_PATH = ROOT / "public-proof-bundle"

spec = importlib.util.spec_from_file_location("ledgerwell_mcp", MCP_PATH)
mcp = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(mcp)


def call_rail(name: str, arguments: dict) -> dict:
    resp = mcp.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None and "result" in resp, resp
    result = resp["result"]
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


def write_pulse(dirpath: Path) -> Path:
    pulse = {
        "at": datetime.now(timezone.utc).isoformat(),
        "health": {"status": "ok", "container": {"docker_health": "healthy"}},
        "errors": [],
        "indices": {
            "certificate_rail": {"left_before_renewal": 6},
            "ca_rail": {"left_before_renewal": 15},
        },
        "tokens": {"live_expiries": []},
        "disk_free_gb": {},
        "disk_floor_gb": {},
    }
    path = dirpath / "pulse_telemetry.json"
    path.write_text(json.dumps(pulse), encoding="utf-8")
    return path


def case_a(pulse_path: Path) -> dict:
    args = {
        "bundle_path": str(BUNDLE_PATH),
        "objective": "hyperparameter-floor",
        "mode_ids": ["certify", "certify_tail"],
        "candidates": [
            {"mode": "certify", "seal_name": "pipeline_case_a", "A": 0.1, "w": 0.2, "cost": 1},
            {"mode": "certify_tail", "seal_name": "pipeline_case_a_tail", "A": 0.05, "w": 0.3, "cost": 1},
        ],
        "floor_params": {
            "domain": "general-floor",
            "A": 0.1,
            "B": -0.05,
            "B_ci_upper": 0.15,
            "tau": 0.8,
        },
        "carbon_audit_params": {
            "audit_direction": "back-and-forward",
            "registry_name": "GCC-OffsetsDB",
            "project_id": "PROJECT-001",
            "serial_records": [
                {"serial_id": "GCC-001", "vintage_year": 2024, "quantity_tco2e": 100.0, "status": "issued", "parcel_id": "P-001"},
                {"serial_id": "GCC-002", "vintage_year": 2025, "quantity_tco2e": 80.0, "status": "retired", "parcel_id": "P-002"},
            ],
            "baseline_fit": {
                "A": 0.1,
                "B": 0.10,
                "B_ci_upper": 0.15,
                "threshold": 0.5,
                "predicted_B": 0.12,
                "anti_tbc_separates": True,
                "p4_valid": True,
            },
        },
        "pulse_path": str(pulse_path),
        "max_index_spend": 5,
        "renewal_guard": 10,
    }
    payload = call_rail("ledgerwell_run_pipeline", args)
    assert payload["status"] == "PIPELINE-CERTIFIED", payload
    assert payload["bundle_valid"] is True, payload
    assert payload["final_verdict"] == "E233-CONFIRMED", payload
    assert "QUOTA-WARNING: defer non-essential runs until renewal" in payload["feedback_actions"], payload
    assert "E233-CONFIRMED: hyperparameter within 25% band" in payload["feedback_actions"], payload
    floor = payload["handoffs"]["zirconolite_floor"]
    assert floor["floor_pass"] is True, floor
    assert abs(floor["w_star"] - 0.15625) < 1e-6, floor
    assert abs(floor["budget_remaining"] - 0.84375) < 1e-6, floor
    transfer = payload["handoffs"]["carbon_audit"]["predicted_boundary_transfer"]
    assert transfer is not None and abs(transfer["relative_gap"] - 0.20) < 1e-9, transfer
    assert transfer["within_25_percent"] is True, transfer
    assert payload["handoffs"]["cost_ledger"]["cert_left"] == 6, payload
    assert payload["handoffs"]["verify_bundle"]["exit_code"] == 0, payload
    assert len(payload["stages_executed"]) == 8, payload["stages_executed"]
    return payload


def case_b(pulse_path: Path) -> dict:
    args = {
        "bundle_path": str(BUNDLE_PATH),
        "objective": "security-hardening",
        "mode_ids": ["certify", "certify_tail"],
        "candidates": [
            {"mode": "certify", "seal_name": "pipeline_case_b", "A": 0.1, "w": 0.2, "cost": 1},
        ],
        "floor_params": {
            "domain": "general-floor",
            "A": 0.1,
            "B": -0.05,
            "B_ci_upper": 0.15,
            "tau": 0.1,
        },
        "pulse_path": str(pulse_path),
        "max_index_spend": 5,
        "renewal_guard": 10,
    }
    # A closed-loop refusal is an expected, valid outcome: call the handler
    # directly so the assertion is on the structured verdict, not isError.
    payload = mcp.tool_run_pipeline(args)
    assert payload["status"] == "PIPELINE-REFUSED", payload
    assert payload["bundle_valid"] is False, payload
    assert "FLOOR-BREACH: recalibrate tau or switch channel" in payload["feedback_actions"], payload
    assert "QUOTA-WARNING: defer non-essential runs until renewal" in payload["feedback_actions"], payload
    assert payload["handoffs"]["zirconolite_floor"]["floor_pass"] is False, payload
    assert payload["stages_executed"] == [
        "optimizer_plan", "batch_planner", "cost_ledger", "mode_card", "zirconolite_floor",
    ], payload["stages_executed"]
    return payload


def main() -> int:
    tools = mcp.handle_request({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})["result"]["tools"]
    names = [t["name"] for t in tools]
    assert len(names) == 13, names
    assert "ledgerwell_run_pipeline" in names, names
    print(f"tools/list: {len(names)} tools, ledgerwell_run_pipeline present")

    with tempfile.TemporaryDirectory() as tmp:
        pulse_path = write_pulse(Path(tmp))
        a = case_a(pulse_path)
        print(
            "CASE A: PIPELINE-CERTIFIED | "
            f"w_star={a['handoffs']['zirconolite_floor']['w_star']} | "
            f"budget_remaining={a['handoffs']['zirconolite_floor']['budget_remaining']} | "
            f"rel_gap={a['handoffs']['carbon_audit']['predicted_boundary_transfer']['relative_gap']} | "
            "final_verdict=E233-CONFIRMED | bundle_valid=True | stages=8"
        )
        b = case_b(pulse_path)
        print(
            "CASE B: PIPELINE-REFUSED | "
            f"feedback={b['feedback_actions']} | "
            f"stages={len(b['stages_executed'])}"
        )
    print("PIPELINE INTEGRATION TEST: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
