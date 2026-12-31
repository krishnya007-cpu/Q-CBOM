"""Docker/OCI container image cryptographic scanner for Q-CBOM (Phase 6).

Uses Syft (`syft <image> -o json`) to inventory packages inside container
images and flag cryptographic libraries and versions (e.g., OpenSSL < 3.5 vs
3.5+, liboqs, PyCrypto, BoringSSL, Bouncy Castle).

Design rules:
- Validates image references before invoking Syft (blocks CLI flag injection,
  disallowed local schemes, and private/loopback/metadata registry hosts).
- Defensively validates Syft JSON structure and records parser warnings instead
  of crashing on malformed SBOM inputs.
- If `syft` is not installed locally, returns an honest `unknown` / `REVIEW`
  finding (`confidence="LOW"`) with install instructions rather than inventing
  results or raising false CRITICAL alerts.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

try:
    from backend.schemas import NormalizedFinding, QuantumStatus
except ImportError:
    from schemas import NormalizedFinding, QuantumStatus

MAX_SYFT_ARTIFACTS = 50_000
MAX_SYFT_TIMEOUT_SECONDS = 120

_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
_DISALLOWED_SCHEMES = ("dir:", "file:", "docker-archive:", "oci-dir:", "oci-archive:", "singularity:")
_BLOCKED_REGISTRY_HOSTS = ("localhost", "metadata.google.internal", "metadata.goog")

# Map lowercase substring -> (display label, default quantum status, review_needed)
_CRYPTO_PKG_RULES: list[tuple[str, str, QuantumStatus, bool]] = [
    ("pycryptodomex", "PyCryptodomex", "quantum-vulnerable", True),
    ("pycryptodome", "PyCryptodome", "quantum-vulnerable", True),
    ("pycrypto", "PyCrypto (unmaintained)", "broken-classical", False),
    ("liboqs", "liboqs", "unknown", True),
    ("openssl", "OpenSSL", "quantum-vulnerable", True),
    ("libssl", "libssl / OpenSSL", "quantum-vulnerable", True),
    ("boringssl", "BoringSSL", "quantum-vulnerable", True),
    ("wolfssl", "wolfSSL", "quantum-vulnerable", True),
    ("mbedtls", "Mbed TLS", "quantum-vulnerable", True),
    ("gnutls", "GnuTLS", "quantum-vulnerable", True),
    ("libgcrypt", "libgcrypt", "quantum-vulnerable", True),
    ("bouncycastle", "Bouncy Castle", "quantum-vulnerable", True),
    ("cryptography", "pyca/cryptography", "quantum-vulnerable", True),
    ("nss", "Mozilla NSS", "quantum-vulnerable", True),
]


def _is_disallowed_registry_host(host: str) -> bool:
    low = host.strip().lower().rstrip(".")
    if low in _BLOCKED_REGISTRY_HOSTS or low.endswith(".local") or low.endswith(".internal"):
        return True
    try:
        ip_obj = ipaddress.ip_address(low)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def validate_image_ref(
    image_ref: str,
    *,
    allowed_registries: tuple[str, ...] | None = None,
) -> str:
    """Validate an OCI/Docker image reference and enforce registry restrictions."""
    ref = (image_ref or "").strip()
    if not ref:
        raise ValueError("Image reference cannot be empty.")
    if ref.startswith("-"):
        raise ValueError(f"Image reference cannot start with '-': {ref!r}")
    if any(ref.lower().startswith(scheme) for scheme in _DISALLOWED_SCHEMES):
        raise ValueError(f"Local/archive Syft source schemes are not permitted via API: {ref!r}")
    if not _IMAGE_REF_RE.match(ref):
        raise ValueError(f"Invalid container image reference syntax: {ref!r}")

    # Determine explicit registry host if first slash segment looks like a host/port
    first_seg = ref.split("/", 1)[0]
    has_explicit_registry = "/" in ref and (
        "." in first_seg or ":" in first_seg or first_seg.lower() == "localhost"
    )
    registry_host = first_seg.split(":", 1)[0].lower() if has_explicit_registry else ""

    if registry_host:
        if _is_disallowed_registry_host(registry_host):
            raise ValueError(f"Blocked non-public container registry host: {registry_host}")
        # Resolve hostname and reject any private/loopback/link-local/metadata IP
        try:
            infos = socket.getaddrinfo(registry_host, 443, type=socket.SOCK_STREAM)
        except socket.gaierror:
            infos = []
        for info in infos:
            addr_str = info[4][0]
            if _is_disallowed_registry_host(addr_str):
                raise ValueError(
                    f"Blocked container registry '{registry_host}' resolving to non-public IP {addr_str}."
                )

    env_allow = os.environ.get("QCBOM_ALLOWED_REGISTRIES", "").strip()
    effective_allow = allowed_registries
    if effective_allow is None and env_allow:
        effective_allow = tuple(r.strip().lower() for r in env_allow.split(",") if r.strip())

    if effective_allow:
        effective_registry = registry_host or "docker.io"
        if effective_registry not in {r.lower() for r in effective_allow}:
            raise ValueError(
                f"Registry '{effective_registry}' is not in allowed registries: {sorted(effective_allow)}"
            )
    return ref


def _classify_openssl_version(version: str) -> tuple[QuantumStatus, bool, str]:
    m = re.search(r"(\d+)\.(\d+)", version or "")
    if not m:
        return "quantum-vulnerable", True, "Could not parse OpenSSL version; verify PQ support manually."
    major, minor = int(m.group(1)), int(m.group(2))
    if (major, minor) >= (3, 5):
        return (
            "unknown",
            True,
            f"OpenSSL {major}.{minor} provides native PQC capability (ML-KEM/ML-DSA), "
            "but package presence alone does not confirm active runtime usage.",
        )
    if (major, minor) < (3, 0):
        return "broken-classical", False, ""
    return "quantum-vulnerable", True, f"OpenSSL {major}.{minor} lacks native ML-KEM/ML-DSA support (requires 3.5+)."


def parse_syft_json_with_warnings(
    sbom_data: Any,
    image_ref: str,
) -> tuple[list[NormalizedFinding], list[str]]:
    """Defensively parse a Syft JSON SBOM document and return (findings, warnings)."""
    warnings: list[str] = []
    if not isinstance(sbom_data, dict):
        return [], ["Syft SBOM root must be a JSON object."]

    raw_artifacts = sbom_data.get("artifacts")
    if raw_artifacts is None:
        return [], ["Syft SBOM is missing the 'artifacts' list."]
    if not isinstance(raw_artifacts, list):
        return [], [f"Syft SBOM 'artifacts' must be a list, got {type(raw_artifacts).__name__}."]

    if len(raw_artifacts) > MAX_SYFT_ARTIFACTS:
        warnings.append(
            f"Artifact list truncated from {len(raw_artifacts)} to {MAX_SYFT_ARTIFACTS} entries."
        )
        raw_artifacts = raw_artifacts[:MAX_SYFT_ARTIFACTS]

    findings: list[NormalizedFinding] = []
    seen: set[tuple[str, str]] = set()

    for idx, art in enumerate(raw_artifacts):
        if not isinstance(art, dict):
            warnings.append(f"Skipped malformed artifact entry at index {idx} (expected object, got {type(art).__name__}).")
            continue

        raw_name = art.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            warnings.append(f"Skipped artifact entry at index {idx} (missing or non-string 'name').")
            continue

        pkg_name = raw_name.strip()
        raw_ver = art.get("version")
        pkg_ver = str(raw_ver).strip() if raw_ver is not None and not isinstance(raw_ver, (dict, list)) else None
        pkg_ver = pkg_ver or None
        raw_type = art.get("type")
        pkg_type = str(raw_type).strip() if isinstance(raw_type, str) and raw_type.strip() else "unknown"

        low = pkg_name.lower()
        matched_rule = None
        for needle, label, default_status, default_rev in _CRYPTO_PKG_RULES:
            if needle == "pycrypto":
                matched = low == "pycrypto"
            else:
                matched = needle in low
            if matched:
                matched_rule = (needle, label, default_status, default_rev)
                break
        if matched_rule is None:
            continue

        needle, label, status, needs_review = matched_rule
        review_reason = ""

        pqc_capability = needle == "liboqs"
        if needle in ("openssl", "libssl") and pkg_ver:
            status, needs_review, review_reason = _classify_openssl_version(pkg_ver)
            if "provides native PQC capability" in review_reason:
                pqc_capability = True
        elif needle == "liboqs":
            review_reason = (
                f"Package '{pkg_name}' provides PQC capability, but container presence alone "
                "does not confirm active runtime PQC usage."
            )
        elif needs_review:
            review_reason = f"Library '{pkg_name}' is installed in image; confirm which algorithms are actively used."

        dedupe_key = (label.lower(), (pkg_ver or "").lower())
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        locs = art.get("locations")
        loc_path = ""
        if locs is not None:
            if isinstance(locs, list):
                if locs and isinstance(locs[0], dict):
                    loc_path = str(locs[0].get("path") or "")
            else:
                warnings.append(f"Artifact '{pkg_name}' has non-list 'locations' field; ignored.")
        location = f"{image_ref}:{loc_path}" if loc_path else image_ref

        display = f"{label} ({pkg_ver})" if pkg_ver else label
        findings.append(
            NormalizedFinding(
                id=f"CTR-{needle.upper()}",
                name=display,
                asset_type="library",
                purpose="dependency",
                scanner="container",
                detector="syft-sbom",
                confidence="HIGH",
                location=location,
                library=pkg_name,
                version=pkg_ver,
                quantum_status=status,
                evidence=f"{pkg_type}:{pkg_name}@{pkg_ver or 'unknown'}",
                needs_human_review=needs_review,
                review_reason=review_reason,
                metadata={
                    "image": image_ref,
                    "package_type": pkg_type,
                    "pqc_capability": pqc_capability,
                    "usage_status": "capability-only" if pqc_capability else "installed-package",
                },
            )
        )

    return findings, warnings


def parse_syft_json(sbom_data: dict[str, Any], image_ref: str) -> list[NormalizedFinding]:
    """Extract cryptographic library findings from a Syft JSON SBOM document."""
    findings, _ = parse_syft_json_with_warnings(sbom_data, image_ref)
    return findings


def scan_syft_file(sbom_path: str | Path, image_ref: str | None = None) -> list[NormalizedFinding]:
    """Load an existing Syft JSON SBOM file and return normalized findings."""
    path = Path(sbom_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    source = data.get("source") if isinstance(data, dict) else {}
    target = source.get("target") if isinstance(source, dict) else None
    ref = image_ref or str(target or path.name)
    return parse_syft_json(data, ref)


def scan_container_image(
    image_ref: str,
    timeout: int = 120,
    *,
    allowed_registries: tuple[str, ...] | None = None,
) -> list[NormalizedFinding]:
    """Scan a Docker/OCI image using local Syft CLI, with target checks and honest REVIEW fallback."""
    safe_ref = validate_image_ref(image_ref, allowed_registries=allowed_registries)
    safe_timeout = max(1, min(int(timeout), MAX_SYFT_TIMEOUT_SECONDS))

    syft_bin = shutil.which("syft")
    if not syft_bin:
        return [
            NormalizedFinding(
                id="CTR-SYFT-MISSING",
                name=f"Container scan skipped ({safe_ref})",
                asset_type="library",
                purpose="dependency",
                scanner="container",
                detector="syft-unavailable",
                confidence="LOW",
                location=safe_ref,
                quantum_status="unknown",
                evidence="syft CLI not found in PATH",
                needs_human_review=True,
                review_reason=(
                    "Install Syft (macOS: `brew install syft`; Linux/Windows: anchore/syft releases) to scan container images, "
                    "or upload a pre-generated Syft JSON SBOM via scan_syft_file()."
                ),
                metadata={"image": safe_ref},
            )
        ]

    try:
        proc = subprocess.run(
            [syft_bin, safe_ref, "-o", "json"],
            capture_output=True,
            text=True,
            timeout=safe_timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [
            NormalizedFinding(
                id="CTR-SYFT-ERROR",
                name=f"Container scan failed ({safe_ref})",
                asset_type="library",
                purpose="dependency",
                scanner="container",
                detector="syft-sbom",
                confidence="LOW",
                location=safe_ref,
                quantum_status="unknown",
                evidence=str(exc),
                needs_human_review=True,
                review_reason=f"Syft execution failed ({exc}). Verify Docker daemon and image reference.",
                metadata={"image": safe_ref},
            )
        ]

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:300]
        return [
            NormalizedFinding(
                id="CTR-SYFT-ERROR",
                name=f"Container scan failed ({safe_ref})",
                asset_type="library",
                purpose="dependency",
                scanner="container",
                detector="syft-sbom",
                confidence="LOW",
                location=safe_ref,
                quantum_status="unknown",
                evidence=err,
                needs_human_review=True,
                review_reason="Syft returned a non-zero exit code. Check image tag, registry auth, or local tar path.",
                metadata={"image": safe_ref},
            )
        ]

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [
            NormalizedFinding(
                id="CTR-SYFT-ERROR",
                name=f"Container scan parse error ({safe_ref})",
                asset_type="library",
                purpose="dependency",
                scanner="container",
                detector="syft-sbom",
                confidence="LOW",
                location=safe_ref,
                quantum_status="unknown",
                evidence=f"Invalid JSON from Syft: {exc}",
                needs_human_review=True,
                review_reason="Syft output could not be parsed as valid JSON.",
                metadata={"image": safe_ref},
            )
        ]
    return parse_syft_json(data, safe_ref)


if __name__ == "__main__":
    sample_sbom = {
        "source": {"target": "demo-app:latest"},
        "artifacts": [
            {"name": "curl", "version": "8.7.1", "type": "apk", "locations": [{"path": "/lib/apk/db/installed"}]},
            {"name": "openssl", "version": "3.5.0", "type": "apk", "locations": [{"path": "/lib/apk/db/installed"}]},
            {"name": "libssl1.1", "version": "1.1.1w", "type": "deb", "locations": [{"path": "/var/lib/dpkg/status"}]},
            {"name": "pycrypto", "version": "2.6.1", "type": "python", "locations": [{"path": "/app/requirements.txt"}]},
            {"name": "liboqs-python", "version": "0.10.0", "type": "python", "locations": [{"path": "/app/requirements.txt"}]},
            {"name": "org.bouncycastle:bcprov-jdk18on", "version": "1.78", "type": "java-archive", "locations": [{"path": "/app/lib/bcprov.jar"}]},
        ],
    }

    parsed, warns = parse_syft_json_with_warnings(sample_sbom, "demo-app:latest")
    assert len(parsed) == 5 and warns == []

    bad_sbom = {"artifacts": ["not-a-dict", {"version": "1.0"}, {"name": "openssl", "version": "3.5.0", "locations": "bad"}]}
    bad_parsed, bad_warns = parse_syft_json_with_warnings(bad_sbom, "bad:latest")
    assert len(bad_parsed) == 1 and len(bad_warns) == 3

    for bad_ref in ("-ojson", "dir:/etc", "127.0.0.1:5000/app:latest", "localhost:5000/x"):
        try:
            validate_image_ref(bad_ref)
            raise AssertionError(f"Expected rejection for {bad_ref}")
        except ValueError:
            pass

    print("Container scanner validation & Syft warning tests: OK")
