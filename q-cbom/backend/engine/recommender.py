"""Purpose-aware PQC recommendation engine for Q-CBOM (Phase 4).

Maps each detected cryptographic asset + purpose to standardized NIST
post-quantum alternatives (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205
SLH-DSA) and hybrid transition options, with concrete engineering trade-offs
(key/signature sizes, performance, library compatibility, protocol support,
and migration complexity).
"""

from __future__ import annotations

import re

from typing import Iterable

try:
    from backend.schemas import AssessedFinding, RecommendationAlternative, RecommendationDetail
except ImportError:
    from schemas import AssessedFinding, RecommendationAlternative, RecommendationDetail


def _alt(algorithm: str, standard: str, hybrid_option: str | None = None) -> RecommendationAlternative:
    return RecommendationAlternative(
        algorithm=algorithm,
        standard=standard,
        hybrid_option=hybrid_option,
    )


def recommend_for_finding(finding: AssessedFinding) -> RecommendationDetail:
    """Build a structured, purpose-aware RecommendationDetail for one finding."""
    name_up = finding.name.upper()
    purpose = finding.purpose
    status = finding.quantum_status

    # 1. Already quantum-safe
    if status == "quantum-safe":
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose=purpose,
            quantum_risk="No immediate quantum vulnerability identified.",
            alternatives=[_alt("Retain current algorithm", "NIST-aligned / PQC")],
            considerations=[
                "Confirm minimum security level matches data sensitivity (e.g., ML-KEM-768/1024, AES-256, SHA-256+).",
                "Monitor NIST FIPS 203/204/205 library updates for side-channel and interoperability fixes.",
            ],
        )

    # 2. Broken classical packages / hashes (urgent today)
    if re.search(r"\bpycrypto\b", name_up, re.I) and "PYCRYPTODOME" not in name_up:
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose=purpose,
            quantum_risk="Unmaintained library with known classical vulnerabilities (urgent regardless of CRQC timeline).",
            alternatives=[
                _alt("pyca/cryptography (>=44.0.0)", "Active classical baseline", "Pair with liboqs-python for PQC"),
                _alt("liboqs-python (>=0.10.0)", "NIST FIPS 203/204/205"),
            ],
            considerations=[
                "Migration complexity: Medium (API surface differs from PyCrypto).",
                "Library compatibility: pyca/cryptography is widely supported across Python 3.9+.",
                "Audit all cipher modes and hardcoded keys during replacement.",
            ],
            diff_before="# requirements.txt\npycrypto==2.6.1",
            diff_after="# requirements.txt\ncryptography>=44.0.0\n# Optional PQC:\n# liboqs-python>=0.10.0",
        )

    if any(tok in name_up for tok in ("MD5", "SHA-1", "SHA1")):
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose="hashing",
            quantum_risk="Classically broken (collision attacks feasible today), not just quantum-affected.",
            alternatives=[
                _alt("SHA-256 / SHA-384", "FIPS 180-4"),
                _alt("SHA3-256", "FIPS 202"),
            ],
            considerations=[
                "Migration complexity: Low for internal checksums; Medium if verifying external/legacy signatures.",
                "Performance: Minimal overhead; modern CPUs accelerate SHA-256.",
            ],
            diff_before="digest = hashlib.md5(data).hexdigest()",
            diff_after="digest = hashlib.sha256(data).hexdigest()",
        )

    # 3. Unknown / unverified findings — route by asset_type and purpose (do not default everything to TLS)
    if status == "unknown" or (finding.asset_type == "protocol" and finding.confidence == "LOW"):
        if finding.asset_type == "protocol" or purpose == "transport-security":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified — scanner could not confirm PQ group support with current local tooling.",
                alternatives=[
                    _alt("TLS 1.3 with X25519MLKEM768", "FIPS 203 / IETF Hybrid TLS", "X25519MLKEM768:X25519"),
                ],
                considerations=[
                    "Re-probe with OpenSSL 3.5+ before deciding; do not raise CRITICAL from LibreSSL fallback.",
                    "RFC 10024 X25519MLKEM768 key-share payload sizes (not full TLS handshake): client 1,216 B, server 1,120 B, combined 2,336 B — verify middlebox/firewall tolerance.",
                ],
                diff_before="# Probe using default macOS LibreSSL (cannot negotiate PQ groups)",
                diff_after="openssl s_client -connect host:443 -tls1_3 -groups X25519MLKEM768:X25519",
            )
        if finding.asset_type == "library":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified — dependency presence alone does not confirm supported or active PQC/classical algorithms.",
                alternatives=[
                    _alt("Audit package version and linked call sites", "NIST FIPS 203/204/205"),
                ],
                considerations=[
                    "Check installed version release notes and actual runtime imports before classifying risk.",
                    "Link this dependency to concrete source or binary call sites to decide whether migration is required.",
                ],
            )
        if finding.asset_type == "certificate":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified certificate — public-key and signature algorithms were not confirmed.",
                alternatives=[
                    _alt("Inspect X.509 key & signature algorithm", "FIPS 204 / FIPS 205 (if signing)"),
                ],
                considerations=[
                    "Verify subject public key algorithm, key length, signature algorithm, and validity window.",
                    "Plan ML-DSA-65 / SLH-DSA transition paths once CA and client trust-store support is available.",
                ],
            )
        if purpose == "digital-signature":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified signature algorithm — confirm parameters and quantum resistance manually.",
                alternatives=[
                    _alt("ML-DSA-65 (if classical/vulnerable)", "FIPS 204", "Dual-sign classical + ML-DSA-65"),
                    _alt("SLH-DSA (stateless backup)", "FIPS 205"),
                ],
                considerations=[
                    "Verify exact algorithm identifier and parameter set before replacing.",
                    "Check signature size and verifier compatibility across clients/tokens.",
                ],
            )
        if purpose == "key-establishment":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified key-establishment algorithm — confirm parameters and HNDL exposure manually.",
                alternatives=[
                    _alt("ML-KEM-768 (if classical/vulnerable)", "FIPS 203", "X25519MLKEM768"),
                ],
                considerations=[
                    "Verify exact algorithm identifier, parameter set, and peer interoperability.",
                    "Prioritize replacement if protecting long-lived confidential data.",
                ],
            )
        if purpose == "encryption":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified symmetric/encryption primitive — confirm cipher, mode, and key length.",
                alternatives=[
                    _alt("AES-256-GCM", "FIPS 197 / SP 800-38D"),
                    _alt("ChaCha20-Poly1305 (256-bit)", "RFC 8439"),
                ],
                considerations=[
                    "Confirm authenticated encryption mode (GCM/CCM/Poly1305) and 256-bit key length.",
                ],
            )
        if purpose == "hashing":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Unverified hash algorithm — confirm collision and preimage resistance.",
                alternatives=[
                    _alt("SHA-256 / SHA-384", "FIPS 180-4"),
                    _alt("SHA3-256", "FIPS 202"),
                ],
                considerations=[
                    "Confirm output length is at least 256 bits for security-sensitive digests.",
                ],
            )
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose=purpose,
            quantum_risk="Unverified asset — algorithm, parameters, and cryptographic purpose could not be confirmed automatically.",
            alternatives=[
                _alt("Confirm algorithm & purpose before migrating", "NIST FIPS 203/204/205"),
            ],
            considerations=[
                "Inspect the referenced code or configuration site to determine whether this is key exchange, signing, encryption, or hashing.",
                "Select ML-KEM (FIPS 203) for key establishment or ML-DSA/SLH-DSA (FIPS 204/205) for signatures only after confirming usage.",
            ],
        )

    # 4. Asymmetric: RSA (purpose-aware)
    if "RSA" in name_up and finding.asset_type != "library":
        if purpose == "digital-signature":
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Vulnerable to Shor's algorithm (polynomial-time factoring).",
                alternatives=[
                    _alt("ML-DSA-65", "FIPS 204", "Dual-sign RSA/ECDSA + ML-DSA-65"),
                    _alt("SLH-DSA", "FIPS 205", "Conservative stateless hash-based backup"),
                ],
                considerations=[
                    "Signature size: ML-DSA-65 signatures are ~3,309 B (vs ~256 B RSA-2048); SLH-DSA is 7.8–49 KB.",
                    "Verification performance: ML-DSA verification is fast; SLH-DSA signing is slower.",
                    "Protocol support: Check JWT/JOSE, X.509, and client SDK support before cutover.",
                    "Migration complexity: High for externally verified tokens/certificates; Medium for internal services.",
                ],
                diff_before="priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nsig = priv.sign(payload, padding.PSS(...), hashes.SHA256())",
                diff_after="with oqs.Signature('ML-DSA-65') as signer:\n    pub = signer.generate_keypair()\n    sig = signer.sign(payload)",
            )
        if purpose in ("key-establishment", "public-key-encryption", "encryption"):
            return RecommendationDetail(
                detected_asset=finding.name,
                purpose=purpose,
                quantum_risk="Vulnerable to Shor's algorithm and Harvest-Now-Decrypt-Later (HNDL) attacks.",
                alternatives=[
                    _alt("ML-KEM-768", "FIPS 203", "X25519MLKEM768"),
                ],
                considerations=[
                    "RFC 10024 X25519MLKEM768 key-share payloads (not total handshake): client 1,216 B, server 1,120 B, combined 2,336 B.",
                    "ML-KEM is a key encapsulation mechanism (not a direct drop-in for arbitrary RSA payload encryption): derive a key via a standard KDF, then encrypt data with an AEAD cipher (e.g., AES-256-GCM) inside a reviewed protocol/construction.",
                    "Migration complexity: Medium–High depending on peer interoperability.",
                ],
                diff_before="# RSA key transport / encryption (illustrative only)",
                diff_after="# Illustrative pattern only (use a reviewed protocol/library construction, not a custom patch):\n# 1) Establish shared secret with ML-KEM-768\n# 2) Derive symmetric key using a standard KDF\n# 3) Encrypt payload with AES-256-GCM (AEAD) and send KEM ciphertext + nonce + tag"
            )
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose=purpose,
            quantum_risk="Vulnerable to Shor's algorithm; exact usage (signing vs key establishment) needs review.",
            alternatives=[
                _alt("ML-DSA-65 (if signing)", "FIPS 204", "Dual-sign RSA + ML-DSA"),
                _alt("ML-KEM-768 (if key exchange)", "FIPS 203", "X25519MLKEM768"),
            ],
            considerations=[
                "Confirm the exact call site purpose before picking FIPS 203 vs FIPS 204/205.",
                "Plan crypto-agile wrapper APIs so algorithms can be swapped without rewriting business logic.",
            ],
        )

    # 5. Asymmetric: ECDSA
    if "ECDSA" in name_up or "ES256" in name_up:
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose="digital-signature",
            quantum_risk="Vulnerable to Shor's algorithm (discrete logarithm on elliptic curves).",
            alternatives=[
                _alt("ML-DSA-65", "FIPS 204", "Dual-sign ECDSA + ML-DSA-65"),
                _alt("SLH-DSA", "FIPS 205", "Stateless hash-based backup for long-lived roots"),
            ],
            considerations=[
                "Signature size: ML-DSA-65 (~3,309 B) is ~50x larger than ECDSA P-256 (~64 B).",
                "Packet/header impact: Check HTTP header/JWT size limits and embedded storage budgets.",
                "Library compatibility: Supported in liboqs / OpenSSL 3.5+ / Bouncy Castle; limited in older runtimes.",
                "Migration complexity: Medium–High.",
            ],
            diff_before="priv = ec.generate_private_key(ec.SECP256R1())\nsig = priv.sign(payload, ec.ECDSA(hashes.SHA256()))",
            diff_after="with oqs.Signature('ML-DSA-65') as signer:\n    pub = signer.generate_keypair()\n    sig = signer.sign(payload)",
        )

    # 6. Asymmetric: ECDH / X25519
    if "ECDH" in name_up or "X25519" in name_up:
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose="key-establishment",
            quantum_risk="Vulnerable to Shor's algorithm and Harvest-Now-Decrypt-Later (HNDL) traffic capture.",
            alternatives=[
                _alt("ML-KEM-768", "FIPS 203", "X25519MLKEM768"),
            ],
            considerations=[
                "RFC 10024 X25519MLKEM768 key-share payload sizes (not complete TLS handshake): client 1,216 B, server 1,120 B, combined 2,336 B (vs. 32 B classical X25519 key share).",
                "Priority: Migrate HNDL-exposed key exchange before signatures for long-lived confidential data.",
                "Migration complexity: Medium when both ends support OpenSSL 3.5+ or liboqs.",
            ],
            diff_before="const ecdh = crypto.createECDH('prime256v1');\nconst secret = ecdh.computeSecret(peerPubKey);",
            diff_after="// Do NOT invent a custom hybrid combiner.\n// TLS 1.3: enable standardized RFC 10024 groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).\n// Non-TLS: adopt a reviewed, standardized hybrid construction provided by your target library.",
        )

    # 7. Symmetric AES (partially vulnerable / unverified key length)
    if "AES" in name_up:
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose="encryption",
            quantum_risk="Grover's algorithm halves effective symmetric key strength (AES-128 -> ~64-bit quantum margin).",
            alternatives=[
                _alt("AES-256-GCM", "FIPS 197 / SP 800-38D"),
                _alt("ChaCha20-Poly1305 (256-bit)", "RFC 8439"),
            ],
            considerations=[
                "If key length is already 256-bit, no algorithm swap is needed — just confirm statically.",
                "Migration complexity: Low (key-length upgrade + nonce/rotation review).",
            ],
            diff_before="aesgcm = AESGCM(key)  # Verify len(key) == 32 (256-bit)",
            diff_after="assert len(key) == 32, 'Require AES-256 for post-quantum margin'\naesgcm = AESGCM(key)",
        )

    # 8. Crypto libraries requiring call-site audit
    if finding.asset_type == "library":
        return RecommendationDetail(
            detected_asset=finding.name,
            purpose="dependency",
            quantum_risk="Library provides classical quantum-vulnerable primitives; actual risk depends on active call sites.",
            alternatives=[
                _alt("Audit linked call sites + add PQC provider", "NIST FIPS 203/204/205", "liboqs-python / @noble/post-quantum"),
            ],
            considerations=[
                "A dependency entry alone does not prove vulnerable runtime usage.",
                "Prioritize libraries linked to HNDL-exposed key-establishment or long-lived signatures.",
            ],
        )

    # 9. Generic fallback
    return RecommendationDetail(
        detected_asset=finding.name,
        purpose=purpose,
        quantum_risk=f"Status is {status}; review algorithm parameters and NIST FIPS 203/204/205 migration path.",
        alternatives=[
            _alt("ML-KEM-768 (key exchange)", "FIPS 203", "X25519MLKEM768"),
            _alt("ML-DSA-65 (signatures)", "FIPS 204", "SLH-DSA (FIPS 205)"),
        ],
        considerations=["Confirm runtime usage, peer interoperability, and migration complexity manually."],
    )


def attach_recommendations(findings: Iterable[AssessedFinding]) -> list[AssessedFinding]:
    """Return AssessedFindings with `recommendation` populated on every item."""
    return [
        f.model_copy(update={"recommendation": recommend_for_finding(f)})
        for f in findings
    ]


if __name__ == "__main__":
    from pathlib import Path

    base = Path(__file__).resolve().parent
    demo_dir = base / "demo_target"
    if demo_dir.exists():
        from dependency_scanner import scan_dependencies
        from normalizer import normalize_findings
        from risk_scorer import assess_findings
        from source_scanner import scan_source_directory

        raw = scan_source_directory(demo_dir) + scan_dependencies(demo_dir)
        norm = normalize_findings(raw)
        assessed = assess_findings(norm, x=5, y=2, z=10, business_criticality="HIGH")
        final = attach_recommendations(assessed)

        print(f"Recommendations generated for {len(final)} assets:\n")
        for f in final:
            if f.recommendation and f.recommendation.alternatives:
                alt = f.recommendation.alternatives[0]
                hyb = f" [hybrid: {alt.hybrid_option}]" if alt.hybrid_option else ""
                target = f"{alt.algorithm} ({alt.standard}){hyb}"
            else:
                target = "-"
            print(f"  {f.risk.severity:<8} | {f.name:<30} | {f.purpose:<17} -> {target}")
