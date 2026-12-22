"""Workbench HTTP surface: page loads, JSON APIs respond, bad input → 400."""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from qshield.ui.server import WorkbenchHandler, _is_loopback_host, run_workbench

REPO = Path(__file__).resolve().parents[2]
ANCILLA = REPO / "tests" / "fixtures" / "malicious_circuits" / "ancilla_leakage.qasm"

BELL = (
    'OPENQASM 2.0; include "qelib1.inc"; qreg q[2]; creg c[2];\n'
    "h q[0]; cx q[0],q[1]; measure q -> c;"
)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), WorkbenchHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_remote_bind_requires_explicit_opt_in():
    assert _is_loopback_host("127.0.0.1")
    assert _is_loopback_host("::1")
    assert _is_loopback_host("localhost")
    assert not _is_loopback_host("0.0.0.0")  # noqa: S104 - asserting the remote-bind guard
    assert not _is_loopback_host("192.168.1.20")
    with pytest.raises(ValueError, match="--allow-remote"):
        run_workbench(host="0.0.0.0", port=0)  # noqa: S104 - must be rejected before binding


def _get(url):
    with urllib.request.urlopen(url, timeout=15) as r:
        return r.status, r.read().decode()


def _post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, r.read().decode()


def _post_raw(url, raw: bytes):
    req = urllib.request.Request(url, data=raw, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.read().decode()


def test_post_allows_same_origin_request(server):
    req = urllib.request.Request(
        server + "/api/scan",
        data=json.dumps({"qasm": BELL}).encode(),
        headers={
            "Content-Type": "application/json",
            "Origin": server,
            "Sec-Fetch-Site": "same-origin",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as response:
        assert response.status == 200
        assert json.loads(response.read())["stats"]["qubits"] == 2


def test_post_rejects_simple_form_content_type(server):
    req = urllib.request.Request(
        server + "/api/ai/check",
        data=b"{}",
        headers={"Content-Type": "text/plain"},
    )
    try:
        urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as exc:
        assert exc.code == 400
        assert "Content-Type must be application/json" in exc.read().decode()
    else:
        pytest.fail("simple content types must not reach stateful API routes")


def test_post_rejects_cross_origin_request(server):
    req = urllib.request.Request(
        server + "/api/ai/check",
        data=b"{}",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://attacker.example",
            "Sec-Fetch-Site": "cross-site",
        },
    )
    try:
        urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as exc:
        assert exc.code == 403
        assert "cross-site" in exc.read().decode()
    else:
        pytest.fail("cross-site POST should be rejected")


def test_page_serves(server):
    with urllib.request.urlopen(server + "/", timeout=15) as response:
        status = response.status
        body = response.read().decode()
        headers = response.headers
    assert status == 200 and "QSHIELD" in body and "Workbench" in body
    from qshield import __version__
    assert f"v{__version__}" in body
    assert "0.958" not in body and "runtime proxy p95" not in body.lower()
    csp = headers["Content-Security-Policy"]
    nonce = re.search(r'<script nonce="([^"]+)"', body)
    assert nonce and f"'nonce-{nonce.group(1)}'" in csp
    assert f"script-src 'nonce-{nonce.group(1)}'" in csp
    assert '<script nonce="' + nonce.group(1) + '" src="/assets/workbench.js" defer></script>' in body
    assert "unsafe-inline" not in csp.split("script-src", 1)[1].split(";", 1)[0]
    assert "frame-ancestors 'none'" in csp
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert re.search(r"<[^>]+\bon[a-z]+\s*=", body, flags=re.IGNORECASE) is None
    assert 'role="tablist"' in body
    assert 'id="scan-file" type="file"' in body
    assert 'accept=".qasm,.qasm2,.qasm3"' in body
    assert 'id="scan-file-status"' in body
    assert "File contents stay in this browser" in body
    assert "trust-banner" not in body
    assert "Know your trust boundary" not in body
    assert "Opt-in cloud feature" not in body
    assert "Findings summary is sent" not in body
    assert "OFFLINE · NO NETWORK" not in body
    with urllib.request.urlopen(server + "/", timeout=15) as second_response:
        second_body = second_response.read().decode()
    second_nonce = re.search(r'<script nonce="([^"]+)"', second_body)
    assert second_nonce and second_nonce.group(1) != nonce.group(1)


def test_serves_compiled_workbench_asset(server):
    with urllib.request.urlopen(server + "/assets/workbench.js", timeout=15) as response:
        assert response.status == 200
        assert response.headers.get_content_type() == "text/javascript"
        script = response.read().decode()
    assert "function buildTabs" in script
    assert '"About"' in script
    assert "About & limits" not in script
    assert "function loadPolicies" in script
    assert "function loadCircuitFile" in script
    assert "MAX_LOCAL_QASM_BYTES" in script
    assert "new TextDecoder('utf-8', { fatal: true })" in script
    assert "file.arrayBuffer()" in script
    assert "Analysis warning" in script
    assert "addEventListener" in script
    with urllib.request.urlopen(server + "/", timeout=15) as response:
        page = response.read().decode()
    assert "<h3>About</h3>" in page
    assert "honest limits" not in page


def test_overview_and_policies(server):
    status, body = _get(server + "/api/overview")
    overview = json.loads(body)
    assert status == 200 and overview["corpus"]["malicious"] == 215
    assert "metrics" not in overview
    assert "capabilities" in overview and "limits" not in overview
    status, body = _get(server + "/api/policies")
    data = json.loads(body)
    policies = data["policies"]
    assert len(policies) >= 6 and all("id" in p for p in policies)
    assert data["corpus_available"] is True


def test_policy_endpoint_reports_missing_fixture_corpus(server, monkeypatch, tmp_path):
    import qshield.ui.server as ui_server

    monkeypatch.setattr(ui_server, "FIXTURE_ROOT", tmp_path / "missing")
    status, body = _get(server + "/api/policies")
    assert status == 200 and json.loads(body)["corpus_available"] is False
    code, body = _post_raw(server + "/api/policy-eval", json.dumps({"ids": ["POL-001"]}).encode())
    assert code == 400
    assert "fixture corpus unavailable" in body
    assert "QSHIELD_FIXTURES_DIR" in body


def test_default_fixture_root_falls_back_to_packaged_corpus(monkeypatch, tmp_path):
    import qshield.ui.server as ui_server

    packaged = ui_server._PACKAGED_FIXTURE_ROOT
    monkeypatch.delenv("QSHIELD_FIXTURES_DIR", raising=False)
    monkeypatch.setattr(ui_server, "_REPO_FIXTURE_ROOT", tmp_path / "no-repo-fixtures")
    assert ui_server._default_fixture_root() == packaged
    for kind, expected_count in (("clean_circuits", 202), ("malicious_circuits", 215)):
        source_files = {path.name: path.read_bytes() for path in (REPO / "tests" / "fixtures" / kind).glob("*.qasm")}
        packaged_files = {path.name: path.read_bytes() for path in (packaged / kind).glob("*.qasm")}
        assert len(packaged_files) == expected_count
        assert packaged_files == source_files


def test_fixture_root_environment_override(monkeypatch, tmp_path):
    import qshield.ui.server as ui_server

    custom = tmp_path / "my-corpus"
    monkeypatch.setenv("QSHIELD_FIXTURES_DIR", str(custom))
    assert ui_server._default_fixture_root() == custom


def test_scan_endpoint_bell_is_clean_ish(server):
    status, body = _post(server + "/api/scan", {"qasm": BELL})
    assert status == 200
    data = json.loads(body)
    assert data["stats"]["qubits"] == 2 and data["stats"]["gates"] >= 2  # gates exclude position-less measurements
    assert isinstance(data["findings"], list)
    assert data["assessment"]["status"] == "inconclusive"
    assert data["assessment"]["coverage_complete"] is False
    assert data["coverage"]["overall_status"] == "inconclusive"


def test_scan_accepts_user_supplied_qasm_not_in_bundled_examples(server):
    custom_qasm = (
        'OPENQASM 2.0;\ninclude "qelib1.inc";\nqreg my_register[3];\n'
        'x my_register[2];\nh my_register[0];\ncx my_register[0], my_register[2];\n'
    )
    status, body = _post(server + "/api/scan", {"qasm": custom_qasm})
    assert status == 200
    data = json.loads(body)
    assert data["stats"] == {"qubits": 3, "gates": 3, "depth": 2}
    assert isinstance(data["findings"], list)
    assert isinstance(data["warnings"], list)


def test_scan_accepts_user_supplied_qasm3(server):
    custom_qasm3 = "OPENQASM 3.0;\nqubit[3] my_qubits;\nh my_qubits[0];\ncx my_qubits[0], my_qubits[2];\n"
    status, body = _post(server + "/api/scan", {"qasm": custom_qasm3})
    assert status == 200
    data = json.loads(body)
    assert data["stats"] == {"qubits": 3, "gates": 2, "depth": 2}


def test_ai_check_endpoint_runs_on_explicit_request(server, monkeypatch):
    import qshield.ai as qai

    monkeypatch.setattr(qai, "test_connection", lambda: {"ok": True, "model": "test-model"})
    code, body = _post_raw(server + "/api/ai/check", b"{}")
    assert code == 200
    assert json.loads(body) == {"ok": True, "model": "test-model"}


def test_ai_triage_provider_errors_are_helpful_without_leaking_upstream_body(server, monkeypatch):
    import qshield.ai as qai

    class APIError(Exception):
        status_code = 401

        def __str__(self):
            return "authorization failed with secret token do_not_leak"

    def fail_triage(_payload):
        raise APIError()

    monkeypatch.setattr(qai, "triage", fail_triage)
    code, body = _post_raw(server + "/api/ai/triage", json.dumps({"qasm": BELL}).encode())
    assert code == 503
    assert "HTTP 401" in body
    assert "server-side credentials" in body
    assert "do_not_leak" not in body


def test_scan_warns_when_user_circuit_contains_unmodeled_gate(server):
    custom_qasm = "OPENQASM 2.0;\nqreg q[1];\nuser_defined_external_gate q[0];\n"
    status, body = _post(server + "/api/scan", {"qasm": custom_qasm})
    assert status == 200
    data = json.loads(body)
    assert any("unmodeled gate" in warning.lower() for warning in data["warnings"])
    assert any("user_defined_external_gate" in warning for warning in data["warnings"])


def test_scan_malformed_user_qasm_is_client_error(server):
    invalid_qasm = "OPENQASM 2.0;\nqreg q[2];\nthis is not valid\n"
    code, body = _post_raw(server + "/api/scan", json.dumps({"qasm": invalid_qasm}).encode())
    assert code == 400
    assert "invalid input" in body


@pytest.mark.skipif(not ANCILLA.exists(), reason="fixture not present")
def test_scan_endpoint_flags_ancilla_leakage(server):
    status, body = _post(server + "/api/scan", {"qasm": ANCILLA.read_text()})
    assert status == 200
    findings = json.loads(body)["findings"]
    assert any(f.get("severity") in ("critical", "high") for f in findings)


def test_compare_identical_circuits_equivalent(server):
    status, body = _post(server + "/api/compare", {"a": BELL, "b": BELL, "engine": "unitary"})
    assert status == 200
    data = json.loads(body)
    assert data["verdict"] == "EQUIVALENT"
    assert all(r["match"] for r in data["rows"])


def test_compare_rejects_bad_engine(server):
    code, body = _post_raw(server + "/api/compare", json.dumps({"a": BELL, "b": BELL, "engine": "wat"}).encode())
    assert code in (400, 422, 500)
    assert "engine" in body


def test_robustness_requires_qasm(server):
    code, body = _post_raw(server + "/api/robustness", json.dumps({}).encode())
    assert code == 400 and "qasm" in body


def test_invalid_json_body_is_400(server):
    code, body = _post_raw(server + "/api/scan", b"{not json")
    assert code == 400
    assert "invalid JSON" in body


@pytest.mark.skipif(not (REPO / "tests" / "fixtures" / "clean_circuits").exists(), reason="corpus not present")
def test_policy_eval_small_sample(server):
    status, body = _post(server + "/api/policy-eval", {"ids": ["POL-001", "POL-002"], "sample": 8})
    assert status == 200
    data = json.loads(body)
    assert len(data["per_policy"]) == 2
    assert 0.0 <= data["any_policy"]["tpr"] <= 1.0


def test_policy_eval_unknown_id_is_400(server):
    code, body = _post_raw(server + "/api/policy-eval", json.dumps({"ids": ["NOPE-1"]}).encode())
    assert code == 400 and "unknown policy" in body
