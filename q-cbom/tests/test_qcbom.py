"""Automated test suite for Q-CBOM v3 (compatible with both `pytest` and `python3 test_qcbom.py`).

Covers:
1. Health & API version check (v3.0.0)
2. Ground-truth Precision / Recall check (AST detection vs. docstring/comment false positives)
3. Full pipeline integration on demo_target.zip (16 records, coverage telemetry, rescore shift,
   CBOM JSON, CSV, PDF, and delete cascade)
4. CycloneDX 1.6 structural conformance (exact 4 defined crypto assetTypes + valid bom-ref graph;
   plus optional official JSON Schema validation if `cyclonedx_bom_1.6.schema.json` is placed alongside)
5. Security hardening tests:
   - Zip Slip path traversal blocked (HTTP 400)
   - ZIP-bomb compression ratio blocked (HTTP 400)
   - Symlink archive entry blocked (HTTP 400)
   - Secret PEM private-key redaction in normalized evidence
   - CSV formula injection neutralization
   - Temporary SQLite database isolation (never mutates qcbom.db)
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import zipfile
from pathlib import Path

from fastapi import HTTPException

# Support both structured `backend.*` imports and flat directory execution
try:
    from backend import database, main as qmain
    from backend.engine.cbom_builder import build_cbom
    from backend.inventory.normalizer import normalize_findings
    from backend.scanners.source_scanner import scan_source_with_coverage
    from backend.schemas import NormalizedFinding
except ImportError:
    import database  # type: ignore[no-redef]
    import main as qmain  # type: ignore[no-redef]
    from cbom_builder import build_cbom  # type: ignore[no-redef]
    from normalizer import normalize_findings  # type: ignore[no-redef]
    from schemas import NormalizedFinding  # type: ignore[no-redef]
    from source_scanner import scan_source_with_coverage  # type: ignore[no-redef]

CYCLONEDX_CRYPTO_ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
CYCLONEDX_COMPONENT_TYPES = {"cryptographic-asset", "library", "application", "framework", "container"}


def _with_temp_db(fn):
    """Run a callable against an isolated temporary SQLite database."""
    orig_db = database.DEFAULT_DB_PATH
    with tempfile.TemporaryDirectory(prefix="qcbom_test_db_") as td:
        database.DEFAULT_DB_PATH = Path(td) / "isolated.db"
        database.init_db()
        try:
            return fn(Path(td))
        finally:
            database.DEFAULT_DB_PATH = orig_db


def test_health_v3() -> None:
    info = qmain.health()
    assert info["status"] == "ok"
    assert info["version"] == "3.0.0"
    assert isinstance(info["pq_probe_capable"], bool)
    assert info["tls_client"]


def test_detection_smoke_test() -> None:
    """Measure Precision/Recall on a controlled Python fixture with docstrings & comments."""
    sample_py = '''"""
    Docstring mentioning RSA-2048, MD5, SHA-1, and AES-128 that MUST NOT be flagged.
    """
# Comment mentioning rsa.generate_private_key(public_exponent=65537, key_size=2048)
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec

def sign_legacy():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    digest = hashlib.md5(b"payload").hexdigest()
    return key, digest

def sign_ec():
    return ec.generate_private_key(ec.SECP256R1())
'''
    expected_algos = {"RSA-2048", "MD5", "ECC"}
    with tempfile.TemporaryDirectory(prefix="qcbom_gt_") as td:
        p = Path(td) / "fixture.py"
        p.write_text(sample_py, encoding="utf-8")
        findings, cov = scan_source_with_coverage(td)

    detected_names = {f.name.upper() for f in findings}
    matched = set()
    for exp in expected_algos:
        if any(exp == name or (exp == "ECC" and name == "ECC (ECDSA/ECDH)") for name in detected_names):
            matched.add(exp)

    tp = len(matched)
    fn = len(expected_algos - matched)
    # Count any SHA-1 / AES-128 docstring mentions as false positives
    fp = sum(1 for name in detected_names if "SHA-1" in name or "SHA1" in name or "AES-128" in name)
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)

    assert cov["files_discovered"] == 1
    assert cov["files_scanned"] == 1
    assert cov["parse_failures"] == 0
    assert fp == 0, f"Unexpected docstring/comment false positives: {detected_names}"
    assert precision == 1.0, f"Expected precision 1.0, got {precision:.2f} (detected={detected_names})"
    assert recall == 1.0, f"Expected recall 1.0, got {recall:.2f} (detected={detected_names})"


def test_full_pipeline_and_db_isolation() -> None:
    here = Path(__file__).resolve().parent
    candidates = [
        here / "demo_target.zip",
        here.parent / "demo_target.zip",
        here.parent / "backend" / "demo_target.zip",
    ]
    demo_zip = next((c for c in candidates if c.exists()), candidates[0])
    assert demo_zip.exists(), f"demo_target.zip not found in {[str(c) for c in candidates]}"

    def _run(tmp: Path) -> None:
        extract_dir = tmp / "src"
        extract_dir.mkdir()
        qmain._safe_extract_zip(demo_zip, extract_dir)
        src_f, cov = scan_source_with_coverage(extract_dir)
        res = qmain._build_pipeline_response(
            "test-scan-01",
            "demo_target.zip",
            "zip",
            src_f + qmain.scan_dependencies(extract_dir),
            mosca_x=5.0,
            mosca_y=2.0,
            mosca_z=10.0,
            business_criticality="HIGH",
            coverage=cov,
        )
        assert res["summary"]["total_assets"] == 15
        assert res["coverage"]["files_discovered"] == 4
        assert res["coverage"]["files_scanned"] == 2
        assert res["coverage"]["files_skipped"] == 2
        assert res["coverage"]["parse_failures"] == 0
        assert res["severity_counts"] == {"HIGH": 1, "MEDIUM": 3, "REVIEW": 6, "SAFE": 5}
        assert all("severity_label" in f["risk"] for f in res["findings"])
        assert all(f["risk"]["severity_label"] != "SAFE" for f in res["findings"])

        # Verify rescore shifts baseline -> overdue
        rescored = qmain.rescore_scan(
            "test-scan-01",
            qmain.RescoreRequest(mosca_x=8.0, mosca_y=4.0, mosca_z=10.0, business_criticality="CRITICAL"),
        )
        assert rescored["mosca"]["overdue"] is True
        assert rescored["mosca"]["margin_years"] == -2.0
        assert rescored["severity_counts"]["CRITICAL"] == 1

        # Verify exports
        csv_resp = qmain.download_csv("test-scan-01")
        csv_text = csv_resp.body.decode("utf-8")
        assert "Status Label" in csv_text.splitlines()[0]
        assert "No quantum vulnerability identified in scanned evidence" in csv_text

        pdf_resp = qmain.download_pdf("test-scan-01")
        assert pdf_resp.body.startswith(b"%PDF-")

        # Verify CycloneDX 1.6 structure & dependency graph integrity
        cbom_resp = qmain.download_cbom("test-scan-01")
        cbom = json.loads(cbom_resp.body.decode("utf-8"))
        _assert_cyclonedx_structure(cbom)

        # Verify delete cascade
        assert qmain.remove_scan("test-scan-01")["deleted"] is True
        assert all(s["scan_id"] != "test-scan-01" for s in qmain.list_scan_history()["scans"])

    _with_temp_db(_run)


def _assert_cyclonedx_structure(cbom: dict) -> None:
    assert cbom.get("bomFormat") == "CycloneDX"
    assert cbom.get("specVersion") == "1.6"
    assert str(cbom.get("serialNumber", "")).startswith("urn:uuid:")

    valid_refs = set()
    meta_comp = (cbom.get("metadata") or {}).get("component") or {}
    if meta_comp.get("bom-ref"):
        valid_refs.add(meta_comp["bom-ref"])

    for comp in cbom.get("components", []):
        ctype = comp.get("type")
        assert ctype in CYCLONEDX_COMPONENT_TYPES, f"Unexpected component.type: {ctype}"
        if comp.get("bom-ref"):
            valid_refs.add(comp["bom-ref"])
        if ctype == "cryptographic-asset":
            cp = comp.get("cryptoProperties") or {}
            assert cp.get("assetType") in CYCLONEDX_CRYPTO_ASSET_TYPES, (
                f"Invalid CycloneDX 1.6 cryptoProperties.assetType: {cp.get('assetType')}"
            )

    for dep in cbom.get("dependencies", []):
        assert dep.get("ref") in valid_refs, f"Dangling dependency ref: {dep.get('ref')}"
        for target_ref in dep.get("dependsOn", []):
            assert target_ref in valid_refs, f"Dangling dependsOn ref: {target_ref}"

    # Optional official JSON Schema validation if the user downloads CycloneDX bom-1.6.schema.json
    schema_file = Path(__file__).resolve().parent / "bom-1.6.schema.json"
    if schema_file.exists():
        import jsonschema
        schema = json.loads(schema_file.read_text(encoding="utf-8"))
        jsonschema.validate(instance=cbom, schema=schema)


def test_security_zip_slip_blocked() -> None:
    with tempfile.TemporaryDirectory() as td:
        zpath = Path(td) / "slip.zip"
        dest = Path(td) / "extract"
        dest.mkdir()
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr("../evil.py", "print('escape')")
        try:
            qmain._safe_extract_zip(zpath, dest)
            raise AssertionError("Expected HTTPException for Zip Slip")
        except HTTPException as exc:
            assert exc.status_code == 400
            assert "Unsafe path" in str(exc.detail)


def test_security_zip_bomb_blocked() -> None:
    with tempfile.TemporaryDirectory() as td:
        zpath = Path(td) / "bomb.zip"
        dest = Path(td) / "extract"
        dest.mkdir()
        payload = b"A" * (2 * 1024 * 1024)  # 2 MB of zeros/A compresses >1000:1
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.txt", payload)
        try:
            qmain._safe_extract_zip(zpath, dest)
            raise AssertionError("Expected HTTPException for high compression ratio")
        except HTTPException as exc:
            assert exc.status_code == 400
            assert "compression ratio" in str(exc.detail).lower()


def test_security_zip_symlink_blocked() -> None:
    with tempfile.TemporaryDirectory() as td:
        zpath = Path(td) / "sym.zip"
        dest = Path(td) / "extract"
        dest.mkdir()
        zi = zipfile.ZipInfo("link_to_etc")
        zi.create_system = 3
        zi.external_attr = (0o120777 << 16)
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr(zi, "/etc/passwd")
        try:
            qmain._safe_extract_zip(zpath, dest)
            raise AssertionError("Expected HTTPException for symlink inside ZIP")
        except HTTPException as exc:
            assert exc.status_code == 400
            assert "symlink" in str(exc.detail).lower() or "symbolic link" in str(exc.detail).lower()


def test_security_csv_formula_neutralization() -> None:
    for payload in ("=SUM(A1:A2)", "+cmd|' /C calc'!A0", "-1+2", "@evil"):
        out = qmain._csv_safe(payload)
        assert out.startswith("'"), f"Failed to neutralize CSV formula: {payload!r} -> {out!r}"
    assert qmain._csv_safe("RSA-2048") == "RSA-2048"


def test_security_secret_redaction() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtoken1234567890\n-----END RSA PRIVATE KEY-----"
    finding = NormalizedFinding(
        id="secret-01",
        asset_type="algorithm",
        name="RSA-2048",
        location="app/keys.py:10",
        purpose="digital-signature",
        quantum_status="quantum-vulnerable",
        scanner="source",
        detector="python-ast",
        confidence="HIGH",
        evidence=pem,
        source_type="zip",
    )
    normalized = normalize_findings([finding])
    assert len(normalized) == 1
    ev = normalized[0].evidence or ""
    assert "MIIEowIBAAKCAQEAtoken1234567890" not in ev
    assert "REDACTED" in ev.upper() or "BEGIN" not in ev




def test_phase1_ast_purpose_rsa_and_aes_resolution() -> None:
    try:
        from backend.scanners.source_scanner import scan_source_directory
    except ImportError:
        from source_scanner import scan_source_directory
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "adv.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "def trap():\n"
            "    \"\"\"key.sign(data, padding.PSS(...)) key.encrypt(data)\"\"\"\n"
            "    k = rsa.generate_private_key(65537, 2048)\n"
            "    return k\n"
            "def weak():\n"
            "    k = rsa.generate_private_key(65537, 1024)\n"
            "    return k.sign(b'm', padding.PKCS1v15(), hashes.SHA256())\n"
            "a256 = AESGCM(b'0' * 32)\n"
            "a128 = AESGCM(b'0' * 16)\n"
            "adyn = AESGCM(load_key())\n"
        )
        findings = scan_source_directory(t)
        by_line = {int(f.location.split(":")[1]): f for f in findings}
        assert by_line[6].name == "RSA-2048" and by_line[6].purpose == "unknown" and by_line[6].needs_human_review is True
        assert by_line[9].name == "RSA-1024" and by_line[9].quantum_status == "broken-classical" and by_line[9].purpose == "digital-signature"
        assert by_line[11].name == "AES-256-GCM" and by_line[11].quantum_status == "quantum-safe"
        assert by_line[12].name == "AES-128-GCM" and by_line[12].quantum_status == "partially-vulnerable"
        assert by_line[13].name == "AES-GCM" and by_line[13].needs_human_review is True


def test_phase1_risk_recommender_pycrypto_and_normalizer() -> None:
    try:
        from backend.engine.risk_scorer import assess_finding
        from backend.engine.recommender import recommend_for_finding
        from backend.scanners.container_scanner import parse_syft_json
    except ImportError:
        from risk_scorer import assess_finding
        from recommender import recommend_for_finding
        from container_scanner import parse_syft_json

    low_vuln = NormalizedFinding(
        id="L1", name="RSA-2048", asset_type="algorithm", purpose="key-establishment",
        scanner="source", detector="heuristic", confidence="LOW", location="x.py:1",
        quantum_status="quantum-vulnerable",
    )
    assert assess_finding(low_vuln, x=8, y=4, z=10, business_criticality="CRITICAL").risk.severity == "REVIEW"

    # HNDL vs signature forgery separation
    ecdh = low_vuln.model_copy(update={"name": "ECDH", "confidence": "HIGH", "purpose": "key-establishment"})
    ecdsa = low_vuln.model_copy(update={"name": "ECDSA", "confidence": "HIGH", "purpose": "digital-signature"})
    assert assess_finding(ecdh, x=8, y=4, z=10, business_criticality="HIGH").risk.severity == "CRITICAL"
    assert assess_finding(ecdsa, x=8, y=4, z=10, business_criticality="HIGH").risk.severity != "CRITICAL"

    # Non-TLS unknown asset must not recommend openssl s_client
    unk_lib = NormalizedFinding(
        id="U1", name="mystery-lib", asset_type="library", purpose="dependency",
        scanner="dependency", detector="test", confidence="LOW", location="req.txt:1",
        quantum_status="unknown",
    )
    rec = recommend_for_finding(assess_finding(unk_lib))
    assert "TLS" not in rec.alternatives[0].algorithm

    # Exact pycrypto vs pycryptodome + capability-only liboqs/OpenSSL 3.5+
    sbom = {
        "artifacts": [
            {"name": "pycrypto", "version": "2.6.1", "type": "python"},
            {"name": "pycryptodome", "version": "3.20.0", "type": "python"},
            {"name": "liboqs", "version": "0.12.0", "type": "deb"},
            {"name": "openssl", "version": "3.5.0", "type": "deb"},
        ]
    }
    by_lib = {f.library: f for f in parse_syft_json(sbom, "img:latest")}
    assert by_lib["pycrypto"].quantum_status == "broken-classical"
    assert by_lib["pycryptodome"].quantum_status == "quantum-vulnerable"
    assert by_lib["liboqs"].quantum_status == "unknown" and by_lib["liboqs"].metadata["usage_status"] == "capability-only"
    assert by_lib["openssl"].quantum_status == "unknown" and by_lib["openssl"].metadata["usage_status"] == "capability-only"

    # Recursive redaction + observations[] + sha256 digest preservation
    hx = "a" * 64
    f1 = NormalizedFinding(
        id="D1", name="RSA-2048", asset_type="algorithm", purpose="digital-signature",
        scanner="source", detector="ast", confidence="HIGH", location="s.py:1",
        quantum_status="quantum-vulnerable", evidence="priv = rsa.generate_private_key(65537, 2048)",
        metadata={"nested": {"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijkl", "digest": f"sha256:{hx}"}},
    )
    f2 = f1.model_copy(update={"detector": "regex", "confidence": "LOW", "evidence": f"raw={hx}"})
    merged = normalize_findings([f1, f2])
    assert len(merged) == 1
    assert len(merged[0].metadata["observations"]) == 2
    assert "eyJhbGciOiJIUzI1NiJ9" not in str(merged[0].metadata)
    assert hx in merged[0].metadata["nested"]["digest"]


def test_phase2_cbom_semantics_and_tls_ipv6() -> None:
    try:
        from backend.engine.cbom_builder import build_cbom
        from backend.scanners.tls_scanner import _extract_host_port
    except ImportError:
        from cbom_builder import build_cbom
        from tls_scanner import _extract_host_port

    items = [
        NormalizedFinding(id="1", name="ECDH", asset_type="algorithm", purpose="key-establishment",
                          scanner="source", detector="t", confidence="HIGH", location="a:1",
                          quantum_status="quantum-vulnerable", metadata={"asset_ref": "algorithm:ecdh"}),
        NormalizedFinding(id="2", name="ML-KEM-768", asset_type="algorithm", purpose="key-establishment",
                          scanner="source", detector="t", confidence="HIGH", location="a:2",
                          quantum_status="quantum-safe", metadata={"asset_ref": "algorithm:mlkem"}),
        NormalizedFinding(id="3", name="SHA-256", asset_type="algorithm", purpose="hashing",
                          scanner="source", detector="t", confidence="HIGH", location="a:3",
                          quantum_status="quantum-safe", metadata={"asset_ref": "algorithm:sha256"}),
    ]
    comps = {c["name"]: c for c in build_cbom(items, "t").model_dump(by_alias=True, exclude_none=True)["components"]}
    assert comps["ECDH"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "key-agree"
    assert comps["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    assert comps["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert "nistQuantumSecurityLevel" not in comps["SHA-256"]["cryptoProperties"]["algorithmProperties"]
    assert _extract_host_port("https://[::1]:8443/path") == ("::1", 8443)


def test_security_csv_leading_whitespace_and_control_chars() -> None:
    for payload in ("=1+1", "   =CMD|' /C calc'!A0", "\t+SUM(A1)", "\r@evil", "  -10"):
        assert qmain._csv_safe(payload).startswith("'"), f"Failed to neutralize {payload!r}"




def test_ground_truth_benchmark() -> None:
    """Strict multi-file benchmark matching (file, line, name, purpose, quantum_status, review)."""
    try:
        from backend.scanners.source_scanner import scan_source_with_coverage
    except ImportError:
        from source_scanner import scan_source_with_coverage

    with tempfile.TemporaryDirectory(prefix="qcbom_gt_strict_") as td:
        root = Path(td)
        (root / "rsa_sign.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "k = rsa.generate_private_key(65537, 2048)\n"
            "sig = k.sign(b'm', padding.PKCS1v15(), hashes.SHA256())\n",
            encoding="utf-8",
        )
        (root / "ecdh_client.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import x25519\n"
            "sk = x25519.X25519PrivateKey.generate()\n"
            "ss = sk.exchange(peer_pub)\n",
            encoding="utf-8",
        )
        (root / "aes128.py").write_text(
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "cipher = AESGCM(b'0' * 16)\n",
            encoding="utf-8",
        )
        (root / "aes_unknown.py").write_text(
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "cipher = AESGCM(fetch_key())\n",
            encoding="utf-8",
        )
        (root / "comments_only.py").write_text(
            '"""RSA-2048 ECDSA MD5 SHA-1 AES-128-GCM"""\n'
            "# rsa.generate_private_key(65537, 2048)\n",
            encoding="utf-8",
        )
        findings, _ = scan_source_with_coverage(root)

    actual_by_key = {}
    for f in findings:
        fname = Path(f.location.split(":", 1)[0]).name
        line = int(f.location.split(":")[1])
        actual_by_key[(fname, line, f.name)] = (f.purpose, f.quantum_status, f.needs_human_review)

    expected = {
        ("rsa_sign.py", 3, "RSA-2048"): ("digital-signature", "quantum-vulnerable", False),
        ("ecdh_client.py", 2, "X25519"): ("key-establishment", "quantum-vulnerable", False),
        ("aes128.py", 2, "AES-128-GCM"): ("encryption", "partially-vulnerable", False),
        ("aes_unknown.py", 2, "AES-GCM"): ("encryption", "partially-vulnerable", True),
    }

    # Note: rsa_sign.py line 4 also calls hashes.SHA256(); allow ONLY known exact SHA-256 hash observation
    allowed_extra = {("rsa_sign.py", 4, "SHA-256")}
    unexpected = set(actual_by_key.keys()) - set(expected.keys()) - allowed_extra
    assert not unexpected, f"Unexpected false-positive observations: {unexpected} | all={actual_by_key}"

    tp = 0
    for key, exp_vals in expected.items():
        got = actual_by_key.get(key)
        assert got is not None, f"Missing expected finding {key}; got={actual_by_key}"
        assert got == exp_vals, f"Mismatch for {key}: got {got}, expected {exp_vals}"
        tp += 1

    precision = tp / max(tp + len(unexpected), 1)
    recall = tp / max(len(expected), 1)
    assert precision == 1.0 and recall == 1.0


def test_regression_ast_dataflow_batch4() -> None:
    try:
        from backend.scanners.source_scanner import scan_source_directory
    except ImportError:
        from source_scanner import scan_source_directory

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        (t / "flow.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "def reassign():\n"
            "    key = rsa.generate_private_key(65537, 2048)\n"
            "    key = ec.generate_private_key(ec.SECP256R1())\n"
            "    return key.sign(b'm', ec.ECDSA(hashes.SHA256()))\n"
            "def invalidated():\n"
            "    bits = 2048\n"
            "    bits = get_dynamic_bits()\n"
            "    return rsa.generate_private_key(65537, bits)\n"
            "def x25519_only():\n"
            "    return x25519.X25519PrivateKey.generate()\n",
            encoding="utf-8",
        )
        findings = scan_source_directory(t)
        by_line = {}
        for f in findings:
            ln = int(f.location.split(":")[1])
            by_line.setdefault(ln, []).append(f)

        # 4.1 RSA stays unknown/REVIEW; signing attaches strictly to EC on line 5
        rsa_l4 = [f for f in by_line[4] if "RSA" in f.name][0]
        ec_l5 = [f for f in by_line[5] if "EC" in f.name or "SECP" in f.name][0]
        assert rsa_l4.purpose == "unknown" and rsa_l4.needs_human_review is True
        assert ec_l5.purpose == "digital-signature" and ec_l5.needs_human_review is False

        # 4.3 ec.ECDSA() constructor does not emit a duplicate finding row on line 6
        assert all("ECDSA" not in f.name for f in by_line.get(6, [])), f"Duplicate ECDSA row: {by_line.get(6)}"

        # 4.2 Invalidated bits must not stick to 2048
        rsa_l10 = [f for f in by_line[10] if "RSA" in f.name][0]
        assert rsa_l10.name != "RSA-2048" and rsa_l10.needs_human_review is True

        # 4.4 X25519 without .exchange() stays unknown/REVIEW
        x_l12 = [f for f in by_line[12] if "X25519" in f.name][0]
        assert x_l12.purpose == "unknown" and x_l12.needs_human_review is True


def test_regression_risk_and_capability_batch5_6() -> None:
    try:
        from backend.engine.risk_scorer import assess_finding
        from backend.scanners.dependency_scanner import scan_dependencies
    except ImportError:
        from risk_scorer import assess_finding
        from dependency_scanner import scan_dependencies

    # 5.1 HIGH-confidence unresolved-purpose RSA-2048 -> REVIEW (potential=CRITICAL)
    unk_rsa = NormalizedFinding(
        id="R1", name="RSA-2048", asset_type="algorithm", purpose="unknown",
        scanner="source", detector="python-ast", confidence="HIGH", location="a.py:1",
        quantum_status="quantum-vulnerable", needs_human_review=True,
    )
    res_rsa = assess_finding(unk_rsa, x=8, y=4, z=10, business_criticality="CRITICAL")
    assert res_rsa.risk.severity == "REVIEW"
    assert res_rsa.metadata.get("potential_severity") == "CRITICAL"

    # 5.2 Unknown AES-GCM key size -> REVIEW
    unk_aes = NormalizedFinding(
        id="A1", name="AES-GCM", asset_type="algorithm", purpose="encryption",
        scanner="source", detector="python-ast", confidence="HIGH", location="a.py:2",
        quantum_status="partially-vulnerable", needs_human_review=True,
    )
    assert assess_finding(unk_aes, x=8, y=4, z=10, business_criticality="CRITICAL").risk.severity == "REVIEW"

    # 5.3 Signature has no HNDL bonus & records signature_migration_margin_years
    sig = NormalizedFinding(
        id="S1", name="ECDSA", asset_type="algorithm", purpose="digital-signature",
        scanner="source", detector="python-ast", confidence="HIGH", location="a.py:3",
        quantum_status="quantum-vulnerable",
    )
    res_sig = assess_finding(sig, x=8, y=4, z=10, business_criticality="HIGH")
    assert "signature_migration_margin_years" in res_sig.metadata

    # 6.1 Capability-only dependency routes to REVIEW, never SAFE
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "requirements.txt").write_text("liboqs-python==0.10.0\n", encoding="utf-8")
        deps = scan_dependencies(td)
        assert deps[0].quantum_status == "unknown"
        assert deps[0].metadata.get("usage_status") == "capability-only"
        assert assess_finding(deps[0]).risk.severity == "REVIEW"


def test_regression_tls_ssrf_and_syft_batch9_11() -> None:
    try:
        from backend.scanners.container_scanner import parse_syft_json_with_warnings
        from backend.scanners.tls_scanner import parse_s_client_output
        from backend.engine.risk_scorer import assess_finding
        from backend.engine.cbom_builder import validate_cbom_against_schema
    except ImportError:
        from container_scanner import parse_syft_json_with_warnings
        from tls_scanner import parse_s_client_output
        from risk_scorer import assess_finding
        from cbom_builder import validate_cbom_against_schema

    # 9: Draft Kyber -> unknown/REVIEW; Classical observed -> REVIEW; cert verify separate
    draft = parse_s_client_output(
        "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519Kyber768Draft00, 1216 bits\nVerify return code: 0 (ok)\n",
        "example.com:443", client_label="OpenSSL 3.5.0", pq_probe_capable=True,
    )
    assert draft.quantum_status == "unknown" and draft.needs_human_review is True
    assert draft.metadata["pq_standard_status"] == "draft-legacy"
    assert draft.metadata["certificate_verification"] == "verified"

    classical = parse_s_client_output(
        "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nPeer Temp Key: X25519, 253 bits\nVerify return code: 20 (err)\n",
        "example.com:443", client_label="OpenSSL 3.5.0", pq_probe_capable=True,
    )
    assert classical.needs_human_review is True
    assert classical.metadata["observation_scope"] == "single-handshake"
    assert classical.metadata["certificate_verification"] == "failed"
    assert assess_finding(classical, x=8, y=4, z=10, business_criticality="CRITICAL").risk.severity == "REVIEW"

    # 11.1 & 11.2: API SSRF & container target restrictions
    for bad_tls in ("127.0.0.1:443", "169.254.169.254:443", "localhost:443"):
        try:
            qmain.scan_tls(qmain.TLSScanRequest(target=bad_tls))
            raise AssertionError(f"Expected HTTP 400 for {bad_tls}")
        except HTTPException as exc:
            assert exc.status_code == 400
    for bad_img in ("-ojson", "dir:/etc", "127.0.0.1:5000/app:latest"):
        try:
            qmain.scan_container(qmain.ContainerScanRequest(image_ref=bad_img))
            raise AssertionError(f"Expected HTTP 400 for {bad_img}")
        except HTTPException as exc:
            assert exc.status_code == 400

    # 11.4: Malformed Syft JSON returns warnings cleanly
    findings, warns = parse_syft_json_with_warnings(
        {"artifacts": ["bad", {"version": "1"}, {"name": "openssl", "version": "3.5.0", "locations": "nope"}]},
        "img:latest",
    )
    assert len(findings) == 1 and len(warns) == 3

    # 8.1: Official schema hook reports honestly when bom-1.6.schema.json is absent
    valid, msg = validate_cbom_against_schema({"bomFormat": "CycloneDX"})
    assert valid is None or valid is False
    assert isinstance(msg, str) and msg


def test_regression_secret_redaction_all_exports() -> None:
    import sqlite3
    fp = "a1b2c3d4" * 8
    sec = "deadbeef" * 8
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA_SYNTH_SECRET_99\n-----END RSA PRIVATE KEY-----"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aCJ9.SYNTH_JWT_SIG_88"
    item = NormalizedFinding(
        id="EXP-SEC", name="RSA-2048", asset_type="algorithm", purpose="digital-signature",
        scanner="source", detector="python-ast", confidence="HIGH", location="app/keys.py:9",
        quantum_status="quantum-vulnerable",
        evidence=f"{pem}\n{jwt}\napi_key='SYNTH_API_77777777'\nSHA256 Fingerprint: {fp}",
        metadata={"nested": {"hex": sec, "fp": f"SHA256 Fingerprint: {fp}"}},
    )
    secrets = ["MIIEowIBAAKCAQEA_SYNTH_SECRET_99", "SYNTH_JWT_SIG_88", "SYNTH_API_77777777", sec]

    def _run(tmp: Path) -> None:
        api_res = qmain._build_pipeline_response(
            "sec-all-01", "synth.zip", "zip", [item],
            mosca_x=5.0, mosca_y=2.0, mosca_z=10.0, business_criticality="HIGH",
        )
        conn = sqlite3.connect(database.DEFAULT_DB_PATH)
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        db_dump = json.dumps({t: conn.execute(f"SELECT * FROM {t}").fetchall() for t in tables}, default=str)
        conn.close()
        surfaces = {
            "SQLite": db_dump,
            "CBOM": qmain.download_cbom("sec-all-01").body.decode("utf-8"),
            "CSV": qmain.download_csv("sec-all-01").body.decode("utf-8"),
            "PDF": qmain.download_pdf("sec-all-01").body.decode("latin-1", errors="ignore"),
            "API": json.dumps(api_res),
        }
        for label, content in surfaces.items():
            for s in secrets:
                assert s not in content, f"Secret leaked in {label}: {s}"
        assert fp in db_dump and fp in json.dumps(api_res)

    _with_temp_db(_run)




def test_fixture_matrix_round2_multiset() -> None:
    """Strict 8-group fixture matrix using Counter (multisets) so duplicates count as FPs."""
    from collections import Counter
    try:
        from backend.scanners.source_scanner import scan_source_with_coverage
        from backend.scanners.dependency_scanner import scan_dependencies
        from backend.engine.risk_scorer import assess_finding, assess_findings
        from backend.engine.cbom_builder import build_cbom
    except ImportError:
        from source_scanner import scan_source_with_coverage
        from dependency_scanner import scan_dependencies
        from risk_scorer import assess_finding, assess_findings
        from cbom_builder import build_cbom

    with tempfile.TemporaryDirectory(prefix="qcbom_matrix_") as td:
        root = Path(td)
        # RSA: sign + PKE + reassignment
        (root / "rsa_ops.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "def f_sign():\n"
            "    k = rsa.generate_private_key(65537, 2048)\n"
            "    return k.sign(b'm', padding.PKCS1v15(), hashes.SHA256())\n"
            "def f_pke():\n"
            "    k = rsa.generate_private_key(65537, 2048)\n"
            "    return k.public_key().encrypt(b'data', padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))\n",
            encoding="utf-8",
        )
        # ECC: ECDSA, ECDH, X25519
        (root / "ecc_ops.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import ec, x25519\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "def f_ecdsa():\n"
            "    k = ec.generate_private_key(ec.SECP256R1())\n"
            "    return k.sign(b'm', ec.ECDSA(hashes.SHA256()))\n"
            "def f_ecdh():\n"
            "    k = ec.generate_private_key(ec.SECP256R1())\n"
            "    return k.exchange(ec.ECDH(), peer_pub)\n"
            "def f_x25519():\n"
            "    k = x25519.X25519PrivateKey.generate()\n"
            "    return k.exchange(peer_pub)\n",
            encoding="utf-8",
        )
        # Ambiguous branch (If/Else)
        (root / "branch_ambig.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "if cond:\n"
            "    key = rsa.generate_private_key(65537, 2048)\n"
            "else:\n"
            "    key = ec.generate_private_key(ec.SECP256R1())\n"
            "sig = key.sign(b'm', ec.ECDSA(hashes.SHA256()))\n",
            encoding="utf-8",
        )
        # AES: 128, 192, 256, unknown, branch-dependent
        (root / "aes_matrix.py").write_text(
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "a128 = AESGCM(b'0' * 16)\n"
            "a192 = AESGCM(b'0' * 24)\n"
            "a256 = AESGCM(b'0' * 32)\n"
            "aunk = AESGCM(get_key())\n"
            "if flag:\n"
            "    k = b'0' * 16\n"
            "else:\n"
            "    k = b'0' * 32\n"
            "abranch = AESGCM(k)\n",
            encoding="utf-8",
        )
        # Comments / docstrings / string literals only
        (root / "noise_only.py").write_text(
            '"""rsa.generate_private_key(65537, 2048) hashlib.md5(b"x")"""\n'
            's = "AESGCM(b\x270\x27 * 16) ECDSA SHA-1"\n'
            "# ec.generate_private_key(ec.SECP256R1())\n",
            encoding="utf-8",
        )
        src_findings, _ = scan_source_with_coverage(root)

        # Lockfiles matrix
        (root / "pnpm-lock.yaml").write_text(
            "lockfileVersion: '9.0'\n\npackages:\n  jsonwebtoken@9.0.2:\n    resolution: {}\n",
            encoding="utf-8",
        )
        (root / "go.sum").write_text("github.com/cloudflare/circl v1.3.9 h1:abc=\n", encoding="utf-8")
        dep_findings = scan_dependencies(root)

    actual = Counter(
        (Path(f.location.split(":", 1)[0]).name, int(f.location.split(":")[1]), f.name, f.purpose, f.quantum_status, f.needs_human_review)
        for f in src_findings
    )
    expected = Counter({
        ("rsa_ops.py", 4, "RSA-2048", "digital-signature", "quantum-vulnerable", False): 1,
        ("rsa_ops.py", 5, "SHA-256", "hashing", "quantum-safe", False): 1,
        ("rsa_ops.py", 7, "RSA-2048", "public-key-encryption", "quantum-vulnerable", True): 1,
        ("rsa_ops.py", 8, "SHA-256", "hashing", "quantum-safe", False): 1,
        ("ecc_ops.py", 4, "ECDSA", "digital-signature", "quantum-vulnerable", False): 1,
        ("ecc_ops.py", 5, "SHA-256", "hashing", "quantum-safe", False): 1,
        ("ecc_ops.py", 7, "ECDH", "key-establishment", "quantum-vulnerable", False): 1,
        ("ecc_ops.py", 10, "X25519", "key-establishment", "quantum-vulnerable", False): 1,
        ("branch_ambig.py", 4, "RSA-2048", "digital-signature", "quantum-vulnerable", True): 1,
        ("branch_ambig.py", 6, "ECDSA", "digital-signature", "quantum-vulnerable", True): 1,
        ("branch_ambig.py", 7, "SHA-256", "hashing", "quantum-safe", False): 1,
        ("aes_matrix.py", 2, "AES-128-GCM", "encryption", "partially-vulnerable", False): 1,
        ("aes_matrix.py", 3, "AES-192-GCM", "encryption", "partially-vulnerable", True): 1,
        ("aes_matrix.py", 4, "AES-256-GCM", "encryption", "quantum-safe", False): 1,
        ("aes_matrix.py", 5, "AES-GCM", "encryption", "partially-vulnerable", True): 1,
        ("aes_matrix.py", 10, "AES-GCM", "encryption", "partially-vulnerable", True): 1,
    })

    fp = sum((actual - expected).values())
    fn = sum((expected - actual).values())
    assert fp == 0 and fn == 0, f"Matrix mismatch: FP={actual - expected} | FN={expected - actual}"

    # Verify lockfile detections
    assert {f.detector for f in dep_findings} >= {"lockfile-pnpm-yaml", "lockfile-go-sum"}

    # Verify P0-04 universal REVIEW invariant + AT THRESHOLD + app/asset overrides
    unk = NormalizedFinding(
        id="INV-1", name="RSA-2048", asset_type="algorithm", purpose="unknown",
        scanner="source", detector="ext", confidence="HIGH", location="x:1",
        quantum_status="quantum-vulnerable", needs_human_review=False,
    )
    assert assess_finding(unk, x=8, y=4, z=10, business_criticality="CRITICAL").risk.severity == "REVIEW"
    ecdh = NormalizedFinding(
        id="THR-1", name="ECDH", asset_type="algorithm", purpose="key-establishment",
        scanner="source", detector="ast", confidence="HIGH", location="x:2",
        quantum_status="quantum-vulnerable", metadata={"app_id": "hosp"},
    )
    assert assess_finding(ecdh, x=8, y=2, z=10, business_criticality="HIGH").metadata["timing_status"] == "AT THRESHOLD"
    ov = assess_findings([ecdh], x=1, y=1, z=10, business_criticality="LOW",
                         app_overrides={"hosp": {"x": 15, "y": 2, "z": 10, "business_criticality": "CRITICAL"}})
    assert ov[0].risk.severity == "CRITICAL" and ov[0].metadata["risk_context_source"] == "app-override"

    # Verify CycloneDX 1.6 provides/dependsOn graph semantics
    lib = NormalizedFinding(
        id="L1", name="pyca/cryptography", asset_type="library", purpose="dependency",
        scanner="dependency", detector="req", confidence="HIGH", location="req.txt:1",
        quantum_status="unknown", metadata={"asset_ref": "library:c1"},
    )
    alg = NormalizedFinding(
        id="A1", name="RSA-2048", asset_type="algorithm", purpose="public-key-encryption",
        scanner="source", detector="ast", confidence="HIGH", location="a.py:1",
        quantum_status="quantum-vulnerable", metadata={"asset_ref": "algorithm:r1", "depends_on": "library:c1"},
    )
    cbom = build_cbom([lib, alg], "m").model_dump(by_alias=True, exclude_none=True)
    dmap = {d["ref"]: d for d in cbom["dependencies"]}
    assert dmap["library:c1"]["provides"] == ["algorithm:r1"]
    assert "dependsOn" not in dmap["library:c1"]
    comps = {c["bom-ref"]: c for c in cbom["components"]}
    assert comps["algorithm:r1"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "pke"


if __name__ == "__main__":
    tests = [
        test_health_v3,
        test_detection_smoke_test,
        test_full_pipeline_and_db_isolation,
        test_security_zip_slip_blocked,
        test_security_zip_bomb_blocked,
        test_security_zip_symlink_blocked,
        test_security_csv_formula_neutralization,
        test_security_secret_redaction,
        test_phase1_ast_purpose_rsa_and_aes_resolution,
        test_phase1_risk_recommender_pycrypto_and_normalizer,
        test_phase2_cbom_semantics_and_tls_ipv6,
        test_security_csv_leading_whitespace_and_control_chars,
        test_ground_truth_benchmark,
        test_regression_ast_dataflow_batch4,
        test_regression_risk_and_capability_batch5_6,
        test_regression_tls_ssrf_and_syft_batch9_11,
        test_regression_secret_redaction_all_exports,
        test_fixture_matrix_round2_multiset,
    ]
    for t in tests:
        t()
        print(f"PASS  {t.__name__}")
    print(f"\nAll {len(tests)}/{len(tests)} Q-CBOM v3 tests PASSED.")
