"""Cryptographic asset normalizer for Q-CBOM (Phase 2).

Responsibilities:
1. Redact sensitive private-key material, tokens, credential assignments, and
   unlabelled hex secrets from evidence and metadata while preserving legitimate
   certificate fingerprints and cryptographic hash digests.
2. Deduplicate findings detected at the same location/purpose, keeping the
   highest-confidence detector (HIGH > MEDIUM > LOW) and storing stable,
   non-sensitive provenance records in `metadata["observations"]`.
3. Assign deterministic `asset_ref` identifiers for CycloneDX CBOM linking.
4. Link algorithm/source findings to discovered dependency (`library`) assets
   and propagate package versions where available (directory-scoped).
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Iterable

try:
    from backend.schemas import ConfidenceLevel, NormalizedFinding
except ImportError:
    from schemas import ConfidenceLevel, NormalizedFinding

_CONF_RANK: dict[ConfidenceLevel, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}

_PEM_PRIVATE_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL | re.IGNORECASE,
)
_PRIVATE_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$",
    re.IGNORECASE,
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|client[_-]?secret|private[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer|password|passwd)\b\s*[:=]\s*)([\"']?)([^\s\"',;()]{12,})\2(?![\(\w])"
)
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{64,}\b")
_DIGEST_LABEL_RE = re.compile(
    r"(?i)(?:sha-?256|sha-?384|sha-?512|fingerprint|thumbprint|digest|checksum|commit|integrity|etag|cert[_-]?hash|hash)\s*[:=\s\"']*$"
)
_SECRET_LABEL_RE = re.compile(
    r"(?i)(?:private[_-]?key|secret[_-]?key|secret|token|password|passwd|seed|hmac|api[_-]?key|auth|bearer)\s*[:=\s\"']*$"
)


def _replace_hex_secret(match: re.Match[str]) -> str:
    """Redact unlabelled/secret hex blobs while preserving digests and cert fingerprints."""
    start = match.start()
    prefix = match.string[max(0, start - 36):start]
    if _SECRET_LABEL_RE.search(prefix):
        return "[REDACTED_HEX_SECRET]"
    if _DIGEST_LABEL_RE.search(prefix):
        return match.group(0)
    return "[REDACTED_HEX_SECRET]"


def redact_secrets(text: str) -> str:
    """Remove private key bodies, tokens, credential assignments, and unlabelled hex secrets."""
    if not text:
        return text
    cleaned = _PEM_PRIVATE_BLOCK_RE.sub("[REDACTED PRIVATE KEY MATERIAL]", text)
    cleaned = _PRIVATE_HEADER_RE.sub("[REDACTED PRIVATE KEY MATERIAL]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", cleaned)
    cleaned = _SECRET_ASSIGN_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED_SECRET]{m.group(2)}", cleaned)
    cleaned = _HEX_CANDIDATE_RE.sub(_replace_hex_secret, cleaned)
    return cleaned


def _redact_value(value: object) -> object:
    """Recursively redact secrets inside nested dicts, lists, tuples, sets, and strings."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        return {k: _redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(v) for v in value)
    if isinstance(value, set):
        return {_redact_value(v) for v in value}
    return value


def _norm_lib_key(name: str) -> str:
    """Normalize package/library names for cross-scanner linking."""
    low = (name or "").strip().lower()
    # Strip trailing version tags like "(==44.0.0)" or "(^9.0.2)"
    low = re.sub(r"\s*\([^)]*\)\s*$", "", low)
    # Collapse common prefixes/separators
    low = low.replace("pyca/", "").replace("_", "-")
    return re.sub(r"[^a-z0-9@/-]+", "", low)


def make_asset_ref(finding: NormalizedFinding) -> str:
    """Generate a deterministic, CycloneDX-safe bom-ref for a finding."""
    raw = f"{finding.asset_type}|{finding.name.lower()}|{finding.location.lower()}|{finding.purpose}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    prefix = finding.asset_type.replace("-", "_")
    return f"{prefix}:{digest}"


def _dedupe_key(finding: NormalizedFinding) -> tuple[str, str, str, str]:
    return (
        finding.asset_type,
        finding.name.strip().lower(),
        finding.location.strip().lower(),
        finding.purpose,
    )


def _split_source_location(location: str) -> tuple[str, int | None]:
    """Split `path:line` into `(source_location, line_number)` without breaking URLs/IPv6."""
    loc = (location or "").strip()
    if not loc:
        return "", None
    # Match trailing :digits for file line numbers (skip network host:port like cloudflare.com:443)
    m = re.match(r"^(.*\.[A-Za-z0-9_]+|[^:]+/[^:]+):(\d+)$", loc)
    if m:
        return m.group(1), int(m.group(2))
    return loc, None


def _make_observation(finding: NormalizedFinding, *, target_id: str = "") -> dict[str, object]:
    """Build a stable, redacted provenance record without copying raw source content."""
    source_loc, line_no = _split_source_location(finding.location)
    ev_ref = ""
    if finding.evidence:
        ev_hash = hashlib.sha256(finding.evidence.encode("utf-8")).hexdigest()[:12]
        ev_ref = f"ev:{ev_hash}"
    resolved_target = target_id or str(finding.metadata.get("target_id") or "")
    ts = str(
        finding.metadata.get("timestamp")
        or datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    return {
        "id": finding.id,
        "scanner_id": finding.scanner,
        "target_id": resolved_target,
        "source_location": source_loc,
        "line_number": line_no,
        "detection_method": finding.detector,
        "raw_evidence_reference": ev_ref,
        "confidence": finding.confidence,
        "timestamp": ts,
        # Backward-compatible summary fields
        "scanner": finding.scanner,
        "detector": finding.detector,
        "location": finding.location,
        "quantum_status": finding.quantum_status,
        "library": finding.library,
        "version": finding.version,
        "needs_human_review": finding.needs_human_review,
        "review_reason": finding.review_reason,
    }


def _merge_observations(
    best_obs: list[dict[str, object]],
    other_obs: list[dict[str, object]],
) -> list[dict[str, object]]:
    """Combine observation lists without losing secondary provenance records."""
    merged: list[dict[str, object]] = []
    seen_keys: set[tuple[object, ...]] = set()
    for obs in list(best_obs) + list(other_obs):
        k = (
            obs.get("scanner_id") or obs.get("scanner"),
            obs.get("detection_method") or obs.get("detector"),
            obs.get("source_location") or obs.get("location"),
            obs.get("line_number"),
            obs.get("raw_evidence_reference"),
            obs.get("confidence"),
            obs.get("quantum_status"),
        )
        if k not in seen_keys:
            seen_keys.add(k)
            merged.append(obs)
    return merged


def _merge_pair(existing: NormalizedFinding, incoming: NormalizedFinding) -> NormalizedFinding:
    """Keep the higher-confidence finding while preserving all observations, detectors, and review notes."""
    best, other = (
        (incoming, existing)
        if _CONF_RANK.get(incoming.confidence, 0) > _CONF_RANK.get(existing.confidence, 0)
        else (existing, incoming)
    )
    meta = dict(best.metadata)
    other_meta = dict(other.metadata)
    meta["merged_count"] = int(meta.get("merged_count", 1)) + int(other_meta.get("merged_count", 1))

    alt_detectors = list(meta.get("alt_detectors", []))
    for det in [other.detector, *list(other_meta.get("alt_detectors", []))]:
        if det and det != best.detector and det not in alt_detectors:
            alt_detectors.append(det)
    if alt_detectors:
        meta["alt_detectors"] = alt_detectors

    best_obs = list(meta.get("observations") or [_make_observation(best)])
    other_obs = list(other_meta.get("observations") or [_make_observation(other)])
    meta["observations"] = _merge_observations(best_obs, other_obs)

    needs_review = best.needs_human_review or other.needs_human_review
    if best.review_reason and other.review_reason and other.review_reason not in best.review_reason:
        review_reason = f"{best.review_reason} | {other.review_reason}"
    else:
        review_reason = best.review_reason or other.review_reason
    version = best.version or other.version

    return best.model_copy(
        update={
            "version": version,
            "needs_human_review": needs_review,
            "review_reason": review_reason,
            "metadata": meta,
        }
    )


def normalize_findings(
    findings: Iterable[NormalizedFinding],
    *,
    target_id: str = "",
) -> list[NormalizedFinding]:
    """Redact, deduplicate, assign stable refs, and link findings to dependencies."""
    deduped: dict[tuple[str, str, str, str], NormalizedFinding] = {}

    for item in findings:
        clean_meta = _redact_value(item.metadata or {})
        sanitized = item.model_copy(
            update={
                "evidence": redact_secrets(item.evidence),
                "review_reason": redact_secrets(item.review_reason),
                "metadata": clean_meta,
            }
        )
        if not sanitized.metadata.get("observations"):
            meta_with_obs = dict(sanitized.metadata)
            meta_with_obs["observations"] = [_make_observation(sanitized, target_id=target_id)]
            sanitized = sanitized.model_copy(update={"metadata": meta_with_obs})
        key = _dedupe_key(sanitized)
        if key in deduped:
            deduped[key] = _merge_pair(deduped[key], sanitized)
        else:
            deduped[key] = sanitized

    normalized = list(deduped.values())

    # Assign deterministic asset_ref on every finding
    with_refs: list[NormalizedFinding] = []
    for f in normalized:
        meta = dict(f.metadata)
        meta["asset_ref"] = make_asset_ref(f)
        with_refs.append(f.model_copy(update={"metadata": meta}))

    def _project_dir(loc: str) -> str:
        path_part = loc.split(":", 1)[0].split("#", 1)[0].replace("\\", "/")
        if "/" not in path_part:
            return ""
        return path_part.rsplit("/", 1)[0].strip("/")

    def _find_scoped_dep(loc: str, dep_key: str) -> NormalizedFinding | None:
        cur = _project_dir(loc)
        while True:
            hit = scoped_lib_index.get((cur, dep_key))
            if hit is not None:
                return hit
            if not cur:
                break
            cur = cur.rsplit("/", 1)[0] if "/" in cur else ""
        return None

    scoped_lib_index: dict[tuple[str, str], NormalizedFinding] = {}
    for f in with_refs:
        if f.asset_type == "library":
            proj = _project_dir(f.location)
            is_resolved = f.metadata.get("version_source") == "resolved"
            for key in (_norm_lib_key(f.name), _norm_lib_key(f.library)):
                if not key:
                    continue
                existing = scoped_lib_index.get((proj, key))
                if existing is None or (is_resolved and existing.metadata.get("version_source") != "resolved"):
                    scoped_lib_index[(proj, key)] = f

    linked: list[NormalizedFinding] = []
    for f in with_refs:
        if f.asset_type == "library":
            linked.append(f)
            continue

        dep_key = _norm_lib_key(f.library)
        matched_dep = _find_scoped_dep(f.location, dep_key) if dep_key else None
        if matched_dep is not None:
            meta = dict(f.metadata)
            meta["depends_on"] = matched_dep.metadata["asset_ref"]
            meta["linked_dependency"] = matched_dep.name
            linked.append(
                f.model_copy(
                    update={
                        "version": f.version or matched_dep.version,
                        "metadata": meta,
                    }
                )
            )
        else:
            linked.append(f)

    # Stable sort: asset_type, location, name
    linked.sort(key=lambda x: (x.asset_type, x.location.lower(), x.name.lower()))
    return linked


def summarize_inventory(findings: Iterable[NormalizedFinding]) -> dict[str, object]:
    """Return compact counts across asset types, quantum status, and review flags."""
    items = list(findings)
    return {
        "total_assets": len(items),
        "by_asset_type": dict(Counter(f.asset_type for f in items)),
        "by_quantum_status": dict(Counter(f.quantum_status for f in items)),
        "needs_human_review": sum(1 for f in items if f.needs_human_review),
        "linked_to_dependencies": sum(1 for f in items if f.metadata.get("depends_on")),
    }


if __name__ == "__main__":
    from pathlib import Path

    demo_dir = Path(__file__).resolve().parent / "demo_target"
    raw_findings: list[NormalizedFinding] = []

    if demo_dir.exists():
        from dependency_scanner import scan_dependencies
        from source_scanner import scan_source_directory

        raw_findings.extend(scan_source_directory(demo_dir))
        raw_findings.extend(scan_dependencies(demo_dir))

    # Add synthetic duplicate (lower confidence) and private-key finding to verify rules
    if raw_findings:
        dup = raw_findings[0].model_copy(update={"confidence": "LOW", "detector": "fallback-regex"})
        raw_findings.append(dup)

    raw_findings.append(
        NormalizedFinding(
            id="CERT-PRIVKEY",
            name="RSA Private Key",
            asset_type="related-crypto-material",
            purpose="digital-signature",
            scanner="certificate",
            detector="pem-scanner",
            confidence="HIGH",
            location="certs/server.key:1",
            quantum_status="quantum-vulnerable",
            evidence="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
        )
    )

    cleaned = normalize_findings(raw_findings, target_id="demo-target")
    print("Summary:", summarize_inventory(cleaned))
    print("\nNormalized sample (linked & redacted):")
    for f in cleaned:
        dep = f.metadata.get("linked_dependency", "-")
        ver = f.version or "-"
        ev = f.evidence if "REDACTED" in f.evidence else ""
        extra = f" | ev={ev}" if ev else ""
        print(f"  {f.metadata['asset_ref']} | {f.asset_type:<23} | {f.name:<30} | v={ver:<8} | dep={dep}{extra}")
