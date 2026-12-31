"""CycloneDX 1.6 CBOM builder for Q-CBOM (Phase 2).

Converts normalized findings (and optional risk/recommendation attachments)
into a CycloneDX 1.6-compatible Cryptography Bill of Materials (CBOM) JSON
covering 4 cryptographic asset types plus software library components (note: dedicated X.509 file scanner is future scope):
  - algorithm             -> type: "cryptographic-asset" (cryptoProperties.assetType="algorithm")
  - certificate           -> type: "cryptographic-asset" (cryptoProperties.assetType="certificate")
  - protocol              -> type: "cryptographic-asset" (cryptoProperties.assetType="protocol")
  - related-crypto-material -> type: "cryptographic-asset" (cryptoProperties.assetType="related-crypto-material")
  - library               -> type: "library"

Also emits a real `dependencies[]` graph linking discovered algorithms/assets
to their underlying library dependencies using the deterministic `asset_ref`
values produced by `normalizer.py`.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable

try:
    from backend.schemas import APP_VERSION, CBOMDocument, NormalizedFinding
except ImportError:
    from schemas import APP_VERSION, CBOMDocument, NormalizedFinding

_PRIMITIVE_BY_PURPOSE: dict[str, str] = {
    "digital-signature": "signature",
    "key-establishment": "kem",
    "public-key-encryption": "pke",
    "encryption": "ae",
    "hashing": "hash",
    "mac": "mac",
    "kdf": "kdf",
    "transport-security": "unknown",
    "dependency": "unknown",
    "unknown": "unknown",
}

_EXACT_NIST_LEVELS: list[tuple[str, int]] = [
    ("ML-KEM-1024", 5),
    ("ML-KEM-768", 3),
    ("ML-KEM-512", 1),
    ("ML-DSA-87", 5),
    ("ML-DSA-65", 3),
    ("ML-DSA-44", 2),
    ("SLH-DSA-SHA2-256", 5),
    ("SLH-DSA-SHAKE-256", 5),
    ("SLH-DSA-256", 5),
    ("SLH-DSA-SHA2-192", 3),
    ("SLH-DSA-SHAKE-192", 3),
    ("SLH-DSA-192", 3),
    ("SLH-DSA-SHA2-128", 1),
    ("SLH-DSA-SHAKE-128", 1),
    ("SLH-DSA-128", 1),
]


def _resolve_primitive(finding: NormalizedFinding) -> str:
    name_up = finding.name.upper()
    if finding.purpose == "key-establishment":
        if any(tok in name_up for tok in ("ML-KEM", "KYBER")):
            return "kem"
        if any(tok in name_up for tok in ("ECDH", "X25519", "X448", "DH")):
            return "key-agree"
        if "RSA" in name_up:
            return "pke"
        return "unknown"
    return _PRIMITIVE_BY_PURPOSE.get(finding.purpose, "unknown")


def _resolve_nist_quantum_security_level(finding: NormalizedFinding) -> int | None:
    name_up = finding.name.upper()
    for token, level in _EXACT_NIST_LEVELS:
        if token in name_up:
            return level
    if finding.quantum_status in ("broken-classical", "quantum-vulnerable"):
        return 0
    return None

_PEM_PRIV_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL | re.IGNORECASE,
)


def _safe_text(value: str) -> str:
    return _PEM_PRIV_RE.sub("[REDACTED PRIVATE KEY MATERIAL]", value or "")


def _clean_version(version: str | None) -> str | None:
    if not version:
        return None
    cleaned = re.sub(r"^[~^=<>!\s]+", "", version.strip())
    return cleaned or None


def _asset_ref(finding: NormalizedFinding) -> str:
    existing = finding.metadata.get("asset_ref")
    if existing:
        return str(existing)
    raw = f"{finding.asset_type}|{finding.name.lower()}|{finding.location.lower()}|{finding.purpose}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"{finding.asset_type.replace('-', '_')}:{digest}"


def _build_crypto_properties(
    finding: NormalizedFinding,
    known_refs: set[str] | None = None,
) -> dict[str, Any]:
    asset_type = finding.asset_type
    props: dict[str, Any] = {"assetType": asset_type}

    if asset_type == "algorithm":
        alg_props: dict[str, Any] = {
            "primitive": _resolve_primitive(finding),
        }
        level = _resolve_nist_quantum_security_level(finding)
        if level is not None:
            alg_props["nistQuantumSecurityLevel"] = level
        mode = finding.metadata.get("mode")
        if mode:
            alg_props["mode"] = str(mode)
        curve = finding.metadata.get("curve")
        if curve:
            alg_props["curve"] = str(curve)
        props["algorithmProperties"] = alg_props

    elif asset_type == "certificate":
        cert_props: dict[str, Any] = {}
        for src_key, dst_key in (
            ("subject", "subjectName"),
            ("issuer", "issuerName"),
            ("not_before", "notValidBefore"),
            ("not_after", "notValidAfter"),
            ("cert_format", "certificateFormat"),
        ):
            if finding.metadata.get(src_key):
                cert_props[dst_key] = str(finding.metadata[src_key])
        sig_ref = finding.metadata.get("signature_algorithm_ref")
        if sig_ref and known_refs and str(sig_ref) in known_refs:
            cert_props["signatureAlgorithmRef"] = str(sig_ref)
        if cert_props:
            props["certificateProperties"] = cert_props

    elif asset_type == "protocol":
        proto_props: dict[str, Any] = {
            "type": str(finding.metadata.get("protocol_type", "tls")),
        }
        if finding.version or finding.metadata.get("protocol_version"):
            proto_props["version"] = str(finding.metadata.get("protocol_version") or finding.version)
        cipher = finding.metadata.get("cipher_suite")
        if cipher:
            proto_props["cipherSuites"] = [{"name": str(cipher)}]
        props["protocolProperties"] = proto_props

    elif asset_type == "related-crypto-material":
        # Do not claim a key is compromised solely due to a weak/obsolete algorithm.
        rcm_props: dict[str, Any] = {
            "type": str(finding.metadata.get("material_type", "private-key")),
            "state": str(finding.metadata.get("key_state", "active")),
        }
        if finding.metadata.get("key_size"):
            rcm_props["size"] = finding.metadata["key_size"]
        props["relatedCryptoMaterialProperties"] = rcm_props

    return props


def _build_properties(
    finding: NormalizedFinding,
    risk_payload: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    props: list[dict[str, str]] = [
        {"name": "qcbom:scanner", "value": finding.scanner},
        {"name": "qcbom:detector", "value": finding.detector},
        {"name": "qcbom:confidence", "value": finding.confidence},
        {"name": "qcbom:purpose", "value": finding.purpose},
        {"name": "qcbom:quantum_status", "value": finding.quantum_status},
        {"name": "qcbom:location", "value": finding.location},
        {"name": "qcbom:needs_human_review", "value": str(finding.needs_human_review).lower()},
    ]
    if finding.library:
        props.append({"name": "qcbom:library", "value": finding.library})
    if finding.review_reason:
        props.append({"name": "qcbom:review_reason", "value": finding.review_reason})
    if finding.asset_type == "certificate" and finding.metadata.get("signature_algorithm"):
        props.append({"name": "qcbom:signature_algorithm", "value": str(finding.metadata["signature_algorithm"])})
    if finding.asset_type == "related-crypto-material" and finding.quantum_status == "broken-classical":
        props.append({"name": "qcbom:key_warning", "value": "Weak/deprecated algorithm; key compromise is not proven by static scan."})
    if finding.evidence:
        props.append({"name": "qcbom:evidence", "value": _safe_text(finding.evidence)[:300]})
    if risk_payload:
        for k in ("severity", "priority_score", "mosca_margin_years"):
            if risk_payload.get(k) is not None:
                props.append({"name": f"qcbom:risk:{k}", "value": str(risk_payload[k])})
    return props


def build_cbom(
    findings: Iterable[NormalizedFinding],
    target: str,
    *,
    risk_by_ref: dict[str, dict[str, Any]] | None = None,
    tool_version: str = APP_VERSION,
) -> CBOMDocument:
    """Build and validate a CycloneDX 1.6 CBOMDocument from normalized findings."""
    items = list(findings)
    risk_map = risk_by_ref or {}
    root_ref = f"app:{hashlib.sha256(target.encode('utf-8')).hexdigest()[:10]}"

    components: list[dict[str, Any]] = []
    dep_edges: dict[str, list[str]] = {root_ref: []}
    known_refs: set[str] = set()

    known_refs = {_asset_ref(f) for f in items}
    for f in items:
        ref = _asset_ref(f)
        dep_edges[root_ref].append(ref)

        is_library = f.asset_type == "library"
        clean_ver = _clean_version(f.version)

        comp: dict[str, Any] = {
            "type": "library" if is_library else "cryptographic-asset",
            "bom-ref": ref,
            "name": f.name,
            "properties": _build_properties(f, risk_map.get(ref)),
        }
        if clean_ver:
            comp["version"] = clean_ver
        if not is_library:
            comp["cryptoProperties"] = _build_crypto_properties(f, known_refs)

        components.append(comp)

    # Emit CycloneDX 1.6 dependency edges distinguishing `dependsOn` (uses) vs `provides`:
    #   application --dependsOn--> observed crypto assets & declared libraries
    #   library     --provides---> crypto algorithms implemented by that library
    provides_edges: dict[str, list[str]] = {}
    for f in items:
        ref = _asset_ref(f)
        linked = f.metadata.get("depends_on")
        if linked and str(linked) in known_refs:
            provides_edges.setdefault(str(linked), []).append(ref)

    all_dep_refs = list(dict.fromkeys(list(dep_edges.keys()) + list(provides_edges.keys())))
    dependencies: list[dict[str, Any]] = []
    for ref in all_dep_refs:
        node: dict[str, Any] = {"ref": ref}
        dep_targets = sorted(set(dep_edges.get(ref, [])))
        prov_targets = sorted(set(provides_edges.get(ref, [])))
        if dep_targets:
            node["dependsOn"] = dep_targets
        if prov_targets:
            node["provides"] = prov_targets
        if dep_targets or prov_targets:
            dependencies.append(node)

    return CBOMDocument(
        bomFormat="CycloneDX",
        specVersion="1.6",
        serialNumber=f"urn:uuid:{uuid.uuid4()}",
        version=1,
        metadata={
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "Q-CBOM",
                        "version": tool_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": target,
            },
        },
        components=components,
        dependencies=dependencies,
    )




def validate_cbom_against_schema(
    cbom_dict: dict[str, Any],
    schema_path: str | Path | None = None,
) -> tuple[bool | None, str]:
    """Validate a CBOM dict against an official local CycloneDX bom-1.6.schema.json.

    Returns (True, msg) on pass, (False, msg) on schema error, or (None, msg)
    when the official schema file or `jsonschema` package is unavailable locally.
    """
    import json as _json
    from pathlib import Path as _Path

    candidates = (
        [_Path(schema_path)]
        if schema_path
        else [
            _Path(__file__).resolve().parent / "schemas" / "bom-1.6.schema.json",
            _Path(__file__).resolve().parent.parent / "schemas" / "bom-1.6.schema.json",
            _Path("bom-1.6.schema.json"),
        ]
    )
    found = next((p for p in candidates if p.is_file()), None)
    if found is None:
        return None, "Official bom-1.6.schema.json not present locally; only structural checks were performed."
    try:
        import jsonschema  # type: ignore[import-untyped]
    except ImportError:
        return None, "jsonschema package is not installed; install it to run official schema validation."
    schema = _json.loads(found.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(instance=cbom_dict, schema=schema)
    except jsonschema.ValidationError as exc:
        return False, f"CycloneDX 1.6 schema validation failed: {exc.message}"
    return True, f"Validated against official schema: {found.name}"


if __name__ == "__main__":
    import json
    from collections import Counter
    from pathlib import Path

    demo_dir = Path(__file__).resolve().parent / "demo_target"
    items: list[NormalizedFinding] = []
    if demo_dir.exists():
        from dependency_scanner import scan_dependencies
        from normalizer import normalize_findings
        from source_scanner import scan_source_directory

        items = normalize_findings(
            scan_source_directory(demo_dir) + scan_dependencies(demo_dir)
        )

    # Add synthetic certificate, protocol, and redacted key to verify 4 crypto asset types + library components
    items.extend(
        [
            NormalizedFinding(
                id="CERT-X509-RSA",
                name="demo.example.com X.509 Cert",
                asset_type="certificate",
                purpose="digital-signature",
                scanner="certificate",
                detector="x509-parser",
                confidence="HIGH",
                location="certs/demo.pem:1",
                quantum_status="quantum-vulnerable",
                metadata={"subject": "CN=demo.example.com", "cert_format": "X.509"},
            ),
            NormalizedFinding(
                id="NET-TLS13",
                name="TLSv1.3 (TLS_AES_256_GCM_SHA384)",
                asset_type="protocol",
                purpose="transport-security",
                scanner="network",
                detector="openssl-probe",
                confidence="HIGH",
                location="demo.example.com:443",
                version="1.3",
                quantum_status="unknown",
                needs_human_review=True,
                review_reason="Verify PQ key exchange group support with OpenSSL 3.5+.",
                metadata={"protocol_type": "tls", "cipher_suite": "TLS_AES_256_GCM_SHA384"},
            ),
            NormalizedFinding(
                id="CERT-PRIVKEY",
                name="RSA Private Key",
                asset_type="related-crypto-material",
                purpose="digital-signature",
                scanner="certificate",
                detector="pem-scanner",
                confidence="HIGH",
                location="certs/demo.key:1",
                quantum_status="quantum-vulnerable",
                evidence="-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----",
            ),
        ]
    )

    cbom = build_cbom(items, target="demo_target.zip")
    data = cbom.model_dump()
    comp_types = Counter(c["type"] for c in data["components"])
    crypto_asset_types = Counter(
        c["cryptoProperties"]["assetType"]
        for c in data["components"]
        if c["type"] == "cryptographic-asset"
    )
    print(f"CycloneDX {data['specVersion']} | components={len(data['components'])} | dep_nodes={len(data['dependencies'])}")
    print("Component types:", dict(comp_types))
    print("Crypto assetTypes:", dict(crypto_asset_types))
    assert "SECRET" not in json.dumps(data), "Private key leaked into CBOM!"
    assert set(crypto_asset_types.keys()) == {"algorithm", "certificate", "protocol", "related-crypto-material"}
    assert comp_types["library"] >= 1
    print("Structural checks passed; official schema validation not performed.")
