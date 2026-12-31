"""Cryptographic dependency & library scanner for Q-CBOM (Phase 1).

Parses `requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, and
`pom.xml` to inventory cryptographic libraries, their versions, manifest line
numbers, and basic PQC-readiness status.
"""

from __future__ import annotations

import json
import os
import re
try:
    import tomllib
except ImportError:  # Python 3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from backend.schemas import ConfidenceLevel, NormalizedFinding, QuantumStatus
except ImportError:
    from schemas import ConfidenceLevel, NormalizedFinding, QuantumStatus

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
}

# Canonical lowercase package/artifact -> (display_name, default_status, note, needs_review)
KNOWN_CRYPTO_LIBS: dict[str, tuple[str, QuantumStatus, str, bool]] = {
    # Python
    "cryptography": ("pyca/cryptography", "quantum-vulnerable", "Provides RSA/ECDSA/ECDH/AES; verify OpenSSL backend version (3.5+ for ML-KEM).", True),
    "pycryptodome": ("PyCryptodome", "quantum-vulnerable", "Supports RSA/ECC/AES; no native NIST ML-KEM/ML-DSA yet.", False),
    "pycryptodomex": ("PyCryptodomex", "quantum-vulnerable", "Supports RSA/ECC/AES; no native NIST ML-KEM/ML-DSA yet.", False),
    "pycrypto": ("PyCrypto (unmaintained)", "broken-classical", "Deprecated and unmaintained with known vulnerabilities; replace immediately.", False),
    "pyopenssl": ("pyOpenSSL", "quantum-vulnerable", "Wrapper around OpenSSL; review TLS and key-exchange configuration.", True),
    "liboqs-python": ("liboqs-python", "quantum-safe", "Provides NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA).", False),
    "oqs": ("liboqs-python", "quantum-safe", "Provides NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA).", False),
    "pyjwt": ("PyJWT", "quantum-vulnerable", "Commonly configured with RS256/ES256; check signing algorithm in code.", True),
    "python-jose": ("python-jose", "quantum-vulnerable", "JWT signing library; check RS256/ES256 usage in code.", True),
    "bcrypt": ("bcrypt", "quantum-safe", "Password hashing (symmetric/KDF); not broken by Shor's algorithm.", False),
    "argon2-cffi": ("argon2-cffi", "quantum-safe", "Modern memory-hard password hashing (quantum-resistant).", False),
    "paramiko": ("Paramiko (SSH)", "quantum-vulnerable", "SSH library; review host-key and key-exchange algorithms.", True),
    "tls-client": ("tls-client", "unknown", "Custom TLS client wrapper; inspect negotiated cipher/group manually.", True),
    # JavaScript / TypeScript
    "jsonwebtoken": ("jsonwebtoken", "quantum-vulnerable", "JWT signing; inspect RS256/ES256/HS256 configuration.", True),
    "jose": ("jose", "quantum-vulnerable", "JOSE/JWT/JWE crypto; inspect asymmetric algorithms used.", True),
    "node-forge": ("node-forge", "quantum-vulnerable", "Classical PKI/RSA/TLS library; no native NIST PQC support.", False),
    "crypto-js": ("crypto-js", "partially-vulnerable", "Symmetric/hash library; verify MD5/SHA-1/AES-128 are not used.", True),
    "tweetnacl": ("TweetNaCl", "quantum-vulnerable", "Curve25519/Ed25519; classical-strong but vulnerable to Shor's algorithm.", False),
    "libsodium-wrappers": ("libsodium", "quantum-vulnerable", "Uses Curve25519/Ed25519 for public-key ops; XChaCha20 is symmetric-safe.", True),
    "noble-post-quantum": ("@noble/post-quantum", "quantum-safe", "Pure-JS implementation of NIST PQC (ML-KEM, ML-DSA, SLH-DSA).", False),
    "@noble/post-quantum": ("@noble/post-quantum", "quantum-safe", "Pure-JS implementation of NIST PQC (ML-KEM, ML-DSA, SLH-DSA).", False),
    # Go
    "golang.org/x/crypto": ("golang.org/x/crypto", "quantum-vulnerable", "Extended Go cryptography (SSH, NaCl, Curve25519); check Go stdlib ML-KEM (1.24+).", True),
    "github.com/cloudflare/circl": ("Cloudflare CIRCL", "quantum-safe", "Includes hybrid/PQC schemes (ML-KEM, Kyber, Dilithium).", False),
    # Java (Maven artifactIds)
    "bcprov-jdk18on": ("Bouncy Castle (bcprov)", "partially-vulnerable", "Supports ML-KEM/ML-DSA in 1.79+; verify installed version.", True),
    "bcprov-jdk15on": ("Bouncy Castle (legacy jdk15on)", "quantum-vulnerable", "Older Bouncy Castle line; upgrade to bcprov-jdk18on 1.79+ for PQC.", False),
    "jjwt-api": ("JJWT", "quantum-vulnerable", "Java JWT library; check RS256/ES256 signing configuration.", True),
    "nimbus-jose-jwt": ("Nimbus JOSE+JWT", "quantum-vulnerable", "Java JOSE library; check asymmetric algorithms used.", True),
}

REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-\[\]]+)\s*([=<>!~]{1,2}\s*[^;#\s]+)?")
GO_REQ_RE = re.compile(r"^\s*([A-Za-z0-9.\-_/]+)\s+(v[0-9][^\s/]*)")


def _emit(
    pkg_key: str,
    version: str | None,
    location: str,
    detector: str,
    evidence: str,
    confidence: ConfidenceLevel = "HIGH",
    version_source: str = "declared",
) -> NormalizedFinding | None:
    norm_key = pkg_key.strip().lower().split("[")[0]
    info = KNOWN_CRYPTO_LIBS.get(norm_key)
    if not info:
        return None
    display_name, status, note, review = info
    ver_label = version.strip() if version else None

    pqc_capable_pkgs = {
        "liboqs-python",
        "oqs",
        "noble-post-quantum",
        "@noble/post-quantum",
        "github.com/cloudflare/circl",
    }
    pqc_capability = norm_key in pqc_capable_pkgs
    if norm_key == "bcprov-jdk18on" and ver_label:
        m = re.match(r"(\d+)\.(\d+)", ver_label.lstrip("v^~>= "))
        if m and (int(m.group(1)), int(m.group(2))) >= (1, 79):
            pqc_capability = True
            status = "unknown"
            review = True
            note = (
                f"Bouncy Castle {ver_label} provides PQC capability (ML-KEM/ML-DSA); "
                "dependency presence alone does not confirm active PQC usage."
            )

    if pqc_capability:
        status = "unknown"
        review = True
        usage_status = "capability-only"
        evidence_stage = "pqc-capability-available"
        if "does not confirm" not in note.lower():
            note = f"{note} (PQC capability only; verify active runtime PQC API calls.)"
    elif status == "broken-classical":
        review = True
        usage_status = "declared-dependency" if version_source == "declared" else "resolved-dependency"
        evidence_stage = "deprecated-library-detected"
        note = f"{note} (Confirm runtime imports and prioritize replacement.)"
    elif status == "quantum-safe":
        usage_status = "declared-dependency" if version_source == "declared" else "resolved-dependency"
        evidence_stage = "dependency-detected"
    else:
        review = True
        usage_status = "declared-dependency" if version_source == "declared" else "resolved-dependency"
        evidence_stage = "library-version-found" if ver_label else "dependency-detected"
        note = f"{note} (Library presence alone does not confirm vulnerable runtime usage.)"

    meta: dict[str, object] = {
        "package": norm_key,
        "note": note,
        "usage_status": usage_status,
        "pqc_capability": pqc_capability,
        "evidence_stage": evidence_stage,
        "version_source": version_source,
    }

    return NormalizedFinding(
        id=f"DEP-{norm_key.replace('/', '-').replace('@', '').upper()}",
        name=f"{display_name} ({ver_label})" if ver_label else display_name,
        asset_type="library",
        purpose="dependency",
        scanner="dependency",
        detector=detector,
        confidence=confidence,
        location=location,
        library=display_name,
        version=ver_label,
        quantum_status=status,
        evidence=evidence,
        needs_human_review=review,
        review_reason=note if review else "",
        metadata=meta,
    )


def _scan_package_lock_json(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return results
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for pkg_path, info in packages.items():
            if not pkg_path or not isinstance(info, dict):
                continue
            name = pkg_path.rsplit("node_modules/", 1)[-1]
            ver = info.get("version")
            f = _emit(
                name, str(ver) if ver else None, f"{rel}#packages",
                "lockfile-package-lock-json", f'"{name}": "{ver or ""}"',
                confidence="HIGH", version_source="resolved",
            )
            if f:
                results.append(f)
        return results

    # Legacy npm lockfile v1 recursive `dependencies` form
    def _walk_legacy_deps(deps_obj: object, prefix: str) -> None:
        if not isinstance(deps_obj, dict):
            return
        for name, info in deps_obj.items():
            if not isinstance(info, dict):
                continue
            ver = info.get("version")
            f = _emit(
                name, str(ver) if ver else None, f"{rel}#{prefix}",
                "lockfile-package-lock-json-v1", f'"{name}": "{ver or ""}"',
                confidence="HIGH", version_source="resolved",
            )
            if f:
                results.append(f)
            if isinstance(info.get("dependencies"), dict):
                _walk_legacy_deps(info["dependencies"], f"{prefix}.{name}.dependencies")

    _walk_legacy_deps(data.get("dependencies"), "dependencies")
    return results


def _scan_toml_lock(path: Path, rel: str, detector: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except tomllib.TOMLDecodeError:
        return results
    pkgs = data.get("package")
    if not isinstance(pkgs, list):
        return results
    for entry in pkgs:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        ver = entry.get("version")
        if not isinstance(name, str):
            continue
        f = _emit(
            name, str(ver) if ver else None, f"{rel}#package",
            detector, f"{name}=={ver or ''}",
            confidence="HIGH", version_source="resolved",
        )
        if f:
            results.append(f)
    return results


def _scan_pnpm_lock_yaml(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    in_packages = False
    seen: set[tuple[str, str]] = set()
    entry_re = re.compile(r"^\s{2}['\"]?/?(@?[^@:\s'\"()]+(?:/[^@:\s'\"()]+)?)@([^:\s'\"()]+)")
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        if re.match(r"^packages:\s*$", line):
            in_packages = True
            continue
        if in_packages and line and not line[0].isspace():
            in_packages = False
        if not in_packages:
            continue
        m = entry_re.match(line)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        if (name, ver) in seen:
            continue
        seen.add((name, ver))
        f = _emit(
            name, ver, f"{rel}:{lineno}",
            "lockfile-pnpm-yaml", f"{name}@{ver}",
            confidence="HIGH", version_source="resolved",
        )
        if f:
            results.append(f)
    return results


def _scan_yarn_lock(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    cur_name: str | None = None
    cur_line = 0
    seen: set[tuple[str, str]] = set()
    header_re = re.compile(r"^['\"]?(@?[^@\s'\",:]+(?:/[^@\s'\",:]+)?)@(?:npm:)?")
    ver_re = re.compile(r"^\s+version:?\s+['\"]?([^'\"\s]+)['\"]?")
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        if not line.strip() or line.strip().startswith("#"):
            continue
        if not line[0].isspace() and line.rstrip().endswith(":"):
            m = header_re.match(line.strip())
            cur_name = m.group(1) if m else None
            cur_line = lineno
            continue
        if cur_name:
            vm = ver_re.match(line)
            if vm:
                ver = vm.group(1)
                if (cur_name, ver) not in seen:
                    seen.add((cur_name, ver))
                    f = _emit(
                        cur_name, ver, f"{rel}:{cur_line}",
                        "lockfile-yarn-lock", f"{cur_name}@{ver}",
                        confidence="HIGH", version_source="resolved",
                    )
                    if f:
                        results.append(f)
                cur_name = None
    return results


def _scan_go_sum(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    seen: set[tuple[str, str]] = set()
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        mod, ver = parts[0], parts[1].removesuffix("/go.mod")
        if (mod, ver) in seen:
            continue
        seen.add((mod, ver))
        f = _emit(
            mod, ver, f"{rel}:{lineno}",
            "lockfile-go-sum", f"{mod} {ver}",
            confidence="HIGH", version_source="resolved",
        )
        if f:
            results.append(f)
    return results


def _scan_requirements_txt(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-r", "--", "git+")):
            continue
        m = REQ_LINE_RE.match(stripped)
        if not m:
            continue
        finding = _emit(m.group(1), m.group(2), f"{rel}:{lineno}", "requirements-parser", stripped)
        if finding:
            results.append(finding)
    return results


def _parse_pep508_spec(spec: str) -> tuple[str, str | None] | None:
    cleaned = spec.split(";", 1)[0].strip()
    m = REQ_LINE_RE.match(cleaned)
    if not m:
        return None
    return m.group(1), (m.group(2).strip() if m.group(2) else None)


def _poetry_version(val: object) -> str | None:
    if isinstance(val, str):
        return val.strip() or None
    if isinstance(val, dict) and isinstance(val.get("version"), str):
        return val["version"].strip() or None
    return None


def _scan_pyproject_toml(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except tomllib.TOMLDecodeError:
        return results

    # PEP 621: [project].dependencies and [project.optional-dependencies]
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for spec in project.get("dependencies") or []:
        if not isinstance(spec, str):
            continue
        parsed = _parse_pep508_spec(spec)
        if parsed:
            f = _emit(parsed[0], parsed[1], f"{rel}#project.dependencies", "pyproject-tomllib", spec, confidence="HIGH")
            if f:
                results.append(f)

    opt_deps = project.get("optional-dependencies") if isinstance(project.get("optional-dependencies"), dict) else {}
    for group_name, specs in opt_deps.items():
        if not isinstance(specs, list):
            continue
        for spec in specs:
            if not isinstance(spec, str):
                continue
            parsed = _parse_pep508_spec(spec)
            if parsed:
                f = _emit(parsed[0], parsed[1], f"{rel}#project.optional-dependencies.{group_name}", "pyproject-tomllib", spec, confidence="HIGH")
                if f:
                    results.append(f)

    # Poetry: [tool.poetry.dependencies], [tool.poetry.dev-dependencies], [tool.poetry.group.*.dependencies]
    poetry = (data.get("tool") or {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        for sec in ("dependencies", "dev-dependencies"):
            table = poetry.get(sec)
            if isinstance(table, dict):
                for pkg, val in table.items():
                    if pkg.lower() == "python":
                        continue
                    ver = _poetry_version(val)
                    f = _emit(pkg, ver, f"{rel}#tool.poetry.{sec}", "pyproject-tomllib", f"{pkg} = {val!r}", confidence="HIGH")
                    if f:
                        results.append(f)
        groups = poetry.get("group")
        if isinstance(groups, dict):
            for grp_name, grp in groups.items():
                if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict):
                    for pkg, val in grp["dependencies"].items():
                        ver = _poetry_version(val)
                        f = _emit(pkg, ver, f"{rel}#tool.poetry.group.{grp_name}.dependencies", "pyproject-tomllib", f"{pkg} = {val!r}", confidence="HIGH")
                        if f:
                            results.append(f)
    return results


def _scan_package_json(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return results
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, ver in deps.items():
            finding = _emit(pkg, str(ver), f"{rel}#{section}", "package-json-parser", f'"{pkg}": "{ver}"')
            if finding:
                results.append(finding)
    return results


def _scan_go_mod(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        m = GO_REQ_RE.match(stripped)
        if not m:
            continue
        finding = _emit(m.group(1), m.group(2), f"{rel}:{lineno}", "go-mod-parser", stripped)
        if finding:
            results.append(finding)
    return results


def _scan_pom_xml(path: Path, rel: str) -> list[NormalizedFinding]:
    results: list[NormalizedFinding] = []
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8", errors="ignore"))
    except ET.ParseError:
        return results
    ns_strip = lambda tag: tag.split("}", 1)[-1]
    for elem in root.iter():
        if ns_strip(elem.tag) != "dependency":
            continue
        artifact = version = None
        for child in elem:
            ctag = ns_strip(child.tag)
            if ctag == "artifactId" and child.text:
                artifact = child.text.strip()
            elif ctag == "version" and child.text:
                version = child.text.strip()
        if artifact:
            finding = _emit(artifact, version, rel, "pom-xml-parser", f"<artifactId>{artifact}</artifactId>")
            if finding:
                results.append(finding)
    return results


def scan_dependencies(directory: str | Path) -> list[NormalizedFinding]:
    """Scan a repository directory for cryptographic dependencies and versions."""
    root = Path(directory).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    findings: list[NormalizedFinding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            path = Path(dirpath) / fname
            rel = str(path.relative_to(root))
            low = fname.lower()
            if low == "requirements.txt" or (low.startswith("requirements") and low.endswith(".txt")):
                findings.extend(_scan_requirements_txt(path, rel))
            elif low == "pyproject.toml":
                findings.extend(_scan_pyproject_toml(path, rel))
            elif low == "package.json":
                findings.extend(_scan_package_json(path, rel))
            elif low == "go.mod":
                findings.extend(_scan_go_mod(path, rel))
            elif low == "pom.xml":
                findings.extend(_scan_pom_xml(path, rel))
            elif low == "package-lock.json":
                findings.extend(_scan_package_lock_json(path, rel))
            elif low == "poetry.lock":
                findings.extend(_scan_toml_lock(path, rel, "lockfile-poetry-lock"))
            elif low == "uv.lock":
                findings.extend(_scan_toml_lock(path, rel, "lockfile-uv-lock"))
            elif low == "cargo.lock":
                findings.extend(_scan_toml_lock(path, rel, "lockfile-cargo-lock"))
            elif low == "pnpm-lock.yaml":
                findings.extend(_scan_pnpm_lock_yaml(path, rel))
            elif low == "yarn.lock":
                findings.extend(_scan_yarn_lock(path, rel))
            elif low == "go.sum":
                findings.extend(_scan_go_sum(path, rel))
    return findings


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "requirements.txt").write_text(
            "cryptography==42.0.5\n"
            "liboqs-python==0.10.0\n"
            "pycrypto==2.6.1\n"
            "requests==2.32.3\n"
        )
        (t / "package.json").write_text(
            json.dumps({
                "dependencies": {
                    "jsonwebtoken": "^9.0.2",
                    "@noble/post-quantum": "^0.2.0",
                    "react": "^18.3.1",
                }
            })
        )
        for f in scan_dependencies(t):
            print(f"{f.quantum_status:20s} | {f.name:34s} | {f.location} | review={f.needs_human_review}")
