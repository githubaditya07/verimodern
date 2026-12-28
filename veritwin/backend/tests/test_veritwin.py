"""Pytest verification suite for VeriTwin backend engines, harness, and repair."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ast_analyzer import compute_static_metrics
from diff_harness import run_differential_harness, run_load_test
from gemini_pipeline import COUPONS_FILE, repair_modern_service
from schemas import PluginConfig


def test_static_metrics_real() -> None:
    metrics = compute_static_metrics()
    assert metrics["legacy"]["max_cyclomatic_complexity"] > metrics["modern"]["max_cyclomatic_complexity"]
    assert metrics["legacy"]["security"]["total_findings"] >= 2
    assert metrics["modern"]["security_findings"] == 0


def test_seeded_bug_detected_and_repaired() -> None:
    from gemini_pipeline import reset_demo_bug

    original_coupons = COUPONS_FILE.read_text(encoding="utf-8")
    try:
        reset_demo_bug()
        before = run_differential_harness(PluginConfig())
        assert before["mismatches"] > 0

        repair_modern_service("BANK_OFFER_03", use_live_gemini=False)
        after = run_differential_harness(PluginConfig())
        assert after["mismatches"] == 0
        assert after["parity_pct"] == 100.0
    finally:
        # Restore seeded state so demo starts with live repairable bug
        COUPONS_FILE.write_text(original_coupons, encoding="utf-8")
        reset_demo_bug()


def test_load_test_real() -> None:
    res = run_load_test(40, PluginConfig())
    assert res.total_requests == 40
    assert res.legacy_rps > 0
    assert res.modern_rps > 0


def test_reset_demo_bug_endpoint_idempotent() -> None:
    from fastapi.testclient import TestClient
    from main import app

    client = TestClient(app)

    # First repair so modern engine reaches 100% parity
    repair_modern_service("BANK_OFFER_03", use_live_gemini=False)
    repaired = run_differential_harness(PluginConfig())
    assert repaired["mismatches"] == 0
    assert repaired["parity_pct"] == 100.0

    # Reset via POST /api/demo/reset-bug (call twice to prove idempotency)
    for _ in range(2):
        resp = client.post("/api/demo/reset-bug")
        assert resp.status_code == 200
        body = resp.json()
        assert body["mismatch_count"] > 0
        assert body["parity_pct"] < 100.0
        bank_node = next(
            n for n in body["graph"]["nodes"] if n["id"] == "mod-BANK_OFFER_03"
        )
        assert bank_node["data"]["parity_status"] == "crimson"


def test_phase1_honest_isolation_status() -> None:
    from verimodern_bridge import get_runtime_isolation, seal_proof_manifest

    iso = get_runtime_isolation()
    assert iso["execution_mode"] in {"docker", "local_fallback"}
    if iso["execution_mode"] == "local_fallback":
        assert iso["isolation_status"] == "NOT ISOLATED"

    m = seal_proof_manifest({"module_name": "test.c", "passed": 1, "failed": 0})
    assert m["execution_mode"] == iso["execution_mode"]
    assert m["isolation_status"] == iso["isolation_status"]


def test_phase2_ubsan_signed_integer_overflow_traps_and_continues() -> None:
    from verimodern_bridge import check_signed_overflow_ub

    tax_c = (
        "int tax(int monthly, int adj) {\n"
        "    int taxable = monthly * 12 - 300000;\n"
        "    if (taxable <= 0) return 0;\n"
        "    return taxable / 10 + (adj / 3) * 100;\n"
        "}\n"
    )
    res = check_signed_overflow_ub(
        tax_c,
        "tax",
        "int",
        [{"name": "monthly", "c_type": "int"}, {"name": "adj", "c_type": "int"}],
        [[25000, -7], [200000000, 0], [50000, -7]],
    )
    assert res["compile_error"] is None
    assert len(res["ub_examples"]) == 1
    assert res["ub_examples"][0]["inputs"]["monthly"] == 200000000
    assert res["ub_examples"][0]["verdict"] == "NO_RELIABLE_ANSWER"
    assert len(res["safe_results"]) == 2


def test_phase3_mutable_state_detection_and_fresh_process_isolation() -> None:
    from verimodern_bridge import detect_mutable_state, run_fresh_process_oracle

    stateful_c = (
        "int stateful_add(int x) {\n"
        "    static int acc = 0;\n"
        "    acc += x;\n"
        "    return acc;\n"
        "}\n"
    )
    findings = detect_mutable_state(stateful_c)
    assert "static:acc" in findings

    py_stateless = "def stateful_add(x: int) -> int:\n    return x\n"
    res = run_fresh_process_oracle(
        stateful_c,
        py_stateless,
        "stateful_add",
        "int",
        [{"name": "x", "c_type": "int"}],
        [[5], [7], [11]],
    )
    assert res["compile_error"] is None
    assert res["passed"] == 3
    assert res["failed"] == 0


def test_phase5_proof_manifest_tamper_detection() -> None:
    from verimodern_bridge import seal_proof_manifest, verify_proof_manifest

    manifest = seal_proof_manifest({
        "module_name": "payroll_tax.c",
        "source_sha256": "abc123",
        "translation_sha256": "def456",
        "total_cases_run": 50,
        "passed": 50,
        "failed": 0,
    })
    ok, _ = verify_proof_manifest(manifest)
    assert ok is True

    tampered = dict(manifest)
    tampered["passed"] = 51
    bad_ok, reason = verify_proof_manifest(tampered)
    assert bad_ok is False
    assert "mismatch" in reason.lower() or "failed" in reason.lower()


def test_phase6a_legacy_checkout_c_real_pipeline_and_manifest_call() -> None:
    from fastapi.testclient import TestClient
    from main import app

    client = TestClient(app)
    resp = client.post(
        "/api/checkout/run-from-c-manifest",
        json={
            "subtotal_paise": 989700,
            "bbd20": True,
            "hdfc10": True,
            "supercoins_paise": 50000,
            "test_count": 500,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["module_name"] == "legacy_checkout.c"
    assert body["verdict"] == "MATCH"
    assert body["passed"] == 500
    assert body["total"] == 500
    assert body["retries_used"] == 1
    assert len(body["scrubbed_secrets"]) >= 1
    assert len(body["manifest_sha256"]) == 64
    # 989700 - 150000 (BBD20 cap) = 839700; - 83970 (HDFC10 10%) = 755730; - 49485 (5% SuperCoins cap) = 706245
    assert body["payable_paise"] == 706245
