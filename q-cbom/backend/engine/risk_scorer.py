"""Rule-based quantum risk & Mosca XYZ scoring engine for Q-CBOM (Phase 3).

Key design rules (accuracy over alarm fatigue):
- Clearly separates *broken classical* weaknesses (urgent today regardless of Z)
  from *quantum-vulnerable* algorithms evaluated with Mosca's XYZ model:
      margin = Z - (X + Y)      overdue = (X + Y) > Z
- Harvest-Now-Decrypt-Later (HNDL) weighting: `key-establishment` and
  long-lived `encryption` carry higher urgency than `digital-signature`.
- Unknown / unverified assets (e.g., LibreSSL TLS probe unable to test PQ
  groups) are NEVER marked CRITICAL — they are assigned `severity="REVIEW"`
  with `needs_human_review=True` and a clear reason.
- Adjustable X (data lifetime), Y (migration time), Z (CRQC horizon), and
  `business_criticality` immediately recalculate scores and severities.
"""

from __future__ import annotations

from typing import Iterable

try:
    from backend.schemas import (
        AssessedFinding,
        BusinessCriticality,
        MoscaResult,
        NormalizedFinding,
        RiskAssessment,
        SeverityLevel,
    )
except ImportError:
    from schemas import (
        AssessedFinding,
        BusinessCriticality,
        MoscaResult,
        NormalizedFinding,
        RiskAssessment,
        SeverityLevel,
    )

_CRITICALITY_BONUS: dict[BusinessCriticality, int] = {
    "LOW": -10,
    "MEDIUM": 0,
    "HIGH": 8,
    "CRITICAL": 15,
}

# HNDL confidentiality bonus ONLY (digital signatures receive 0 HNDL bonus).
_PURPOSE_HNDL_BONUS: dict[str, int] = {
    "key-establishment": 8,
    "transport-security": 6,
    "encryption": 5,
    "digital-signature": 0,
    "key-storage": 4,
    "dependency": 0,
    "hashing": 0,
    "unknown": 0,
}


def compute_mosca(x: float, y: float, z: float) -> MoscaResult:
    """Evaluate Mosca's theorem: X + Y > Z means migration is already overdue."""
    margin = round(float(z) - (float(x) + float(y)), 2)
    return MoscaResult(
        x_data_lifetime_years=round(float(x), 2),
        y_migration_time_years=round(float(y), 2),
        z_crqc_horizon_years=round(float(z), 2),
        margin_years=margin,
        overdue=margin < 0,
    )


def _clamp(score: float) -> int:
    return int(max(0, min(100, round(score))))


def _mosca_urgency_bonus(margin: float) -> int:
    """Convert Mosca margin (years remaining) into a 0..25 urgency bonus."""
    if margin < 0:
        # Overdue: +18 minimum, scaling up to +25 when >= 3.5 years overdue
        return min(25, int(18 + abs(margin) * 2))
    if margin <= 2:
        return 12
    if margin <= 5:
        return 6
    return 0


def assess_finding(
    finding: NormalizedFinding,
    *,
    x: float = 5.0,
    y: float = 2.0,
    z: float = 10.0,
    business_criticality: BusinessCriticality = "HIGH",
) -> AssessedFinding:
    """Score a single normalized finding under given Mosca XYZ and criticality inputs."""
    mosca = compute_mosca(x, y, z)
    timing_status = (
        "OVERDUE" if mosca.margin_years < 0
        else ("AT THRESHOLD" if mosca.margin_years == 0 else "WITHIN HORIZON")
    )
    crit_bonus = _CRITICALITY_BONUS.get(business_criticality, 0)
    hndl_bonus = _PURPOSE_HNDL_BONUS.get(finding.purpose, 0)
    status = finding.quantum_status

    needs_review = finding.needs_human_review
    review_reason = finding.review_reason

    updated_meta = dict(finding.metadata or {})
    updated_meta["detection_confidence"] = finding.confidence
    potential_severity: SeverityLevel = "SAFE"
    assessment_status = "CONFIRMED"

    # Universal REVIEW invariant: enforce REVIEW even if an upstream scanner forgets needs_human_review=True.
    unresolved_context = (
        finding.purpose == "unknown"
        or finding.confidence == "LOW"
        or updated_meta.get("usage_status") == "capability-only"
        or updated_meta.get("branch_ambiguous") is True
        or updated_meta.get("material_state") == "key-material-only"
    )
    if unresolved_context and not needs_review:
        needs_review = True
        if not review_reason:
            if finding.purpose == "unknown":
                review_reason = "Purpose is unknown; verify how this cryptographic asset is used before escalating."
            elif finding.confidence == "LOW":
                review_reason = "Low-confidence detection; confirm actual runtime usage."
            elif updated_meta.get("usage_status") == "capability-only":
                review_reason = "Capability-only detection without confirmed active runtime usage."
            elif updated_meta.get("branch_ambiguous") is True:
                review_reason = "Key binding comes from multiple conditional branches; confirm execution path."
            else:
                review_reason = "Key material detected without confirmed runtime operation."

    if status == "broken-classical":
        base_sev: SeverityLevel = "CRITICAL" if business_criticality in ("HIGH", "CRITICAL") else "HIGH"
        potential_severity = base_sev
        updated_meta["threat_model"] = "classical-weakness"

        # Hash findings like MD5/SHA-1 depend on security context (checksum vs. signature/password).
        unverified_hash_context = finding.asset_type == "algorithm" and finding.purpose == "hashing"
        if finding.confidence == "LOW" or needs_review or unverified_hash_context:
            needs_review = True
            assessment_status = "REVIEW"
            if not review_reason:
                if unverified_hash_context:
                    review_reason = (
                        f"Confirm whether {finding.name} is used in a security-sensitive context "
                        "(signatures, passwords, tokens) vs. a non-security checksum."
                    )
                else:
                    review_reason = "Low-confidence or unresolved detection; confirm actual runtime usage before escalating."
            score = _clamp(min(65, 85 + max(0, crit_bonus) - 20))
            severity: SeverityLevel = "REVIEW"
            reason = (
                f"{finding.name} is classically weak; potential severity if used in a security-sensitive "
                f"context is {potential_severity}, but assessment status is REVIEW pending context verification."
            )
        else:
            score = _clamp(85 + max(0, crit_bonus))
            severity = base_sev
            reason = (
                f"{finding.name} is classically weak/unmaintained today regardless of the "
                f"CRQC horizon (Z={mosca.z_crqc_horizon_years} yr)."
            )

    elif status == "quantum-safe":
        updated_meta["threat_model"] = "none"
        score = 5 if needs_review else 0
        potential_severity = "SAFE"
        assessment_status = "REVIEW" if needs_review else "CONFIRMED"
        severity = "REVIEW" if needs_review else "SAFE"
        reason = (
            f"{finding.name} is classified as quantum-safe."
            if not needs_review
            else f"{finding.name} appears quantum-safe but has an open review note."
        )

    elif status == "unknown":
        # Never raise false CRITICAL alarms when detection cannot verify PQ status
        updated_meta["threat_model"] = "unverified"
        needs_review = True
        assessment_status = "REVIEW"
        potential_severity = "MEDIUM"
        if not review_reason:
            review_reason = "Scanner could not confirm algorithm or PQ group support; manual verification required."
        score = _clamp(35 + crit_bonus)
        severity = "REVIEW"
        reason = (
            f"{finding.name} status is unknown (confidence={finding.confidence}); "
            "marked REVIEW rather than CRITICAL to avoid false positives."
        )

    elif status == "partially-vulnerable":
        # Symmetric algorithms (e.g., AES-GCM with 128-bit or unresolved key length)
        updated_meta["threat_model"] = "grover-margin"
        base_sev = "MEDIUM" if business_criticality in ("HIGH", "CRITICAL") else "LOW"
        potential_severity = base_sev
        score = _clamp(30 + crit_bonus + (6 if mosca.overdue else 0))

        if needs_review or finding.confidence == "LOW":
            needs_review = True
            assessment_status = "REVIEW"
            if not review_reason:
                review_reason = "Verify key length (256-bit preferred for full Grover margin)."
            severity = "REVIEW"
            reason = (
                f"{finding.name} — REVIEW (key length/mode unresolved; detection confidence={finding.confidence}, "
                f"potential severity if 128-bit is {potential_severity}). Grover's algorithm halves effective symmetric strength."
            )
        else:
            assessment_status = "CONFIRMED"
            severity = base_sev
            reason = (
                f"{finding.name} is partially quantum-affected (Grover's algorithm halves effective "
                f"symmetric key strength). Mosca margin: {mosca.margin_years:+.1f} yr."
            )

    else:
        # quantum-vulnerable (RSA, ECDSA, ECDH, X25519, vulnerable crypto libraries)
        is_signature = finding.purpose == "digital-signature"
        is_hndl = finding.purpose in ("key-establishment", "public-key-encryption", "transport-security", "encryption", "key-storage")

        if is_signature:
            # Separate signature-forgery heuristic (NOT Mosca HNDL X+Y vs Z).
            # Compares migration time Y against CRQC horizon Z; long-lived signed roots/artifacts
            # may require earlier transition based on trust lifecycle.
            sig_margin = round(mosca.z_crqc_horizon_years - mosca.y_migration_time_years, 2)
            sig_overdue = sig_margin < 0
            urgency = _mosca_urgency_bonus(sig_margin)
            threat_model = "signature-forgery"
            updated_meta["signature_migration_margin_years"] = sig_margin
            effective_overdue = sig_overdue
            state = (
                "MIGRATION OVERDUE (Y>Z)" if sig_margin < 0
                else ("AT THRESHOLD (Y=Z)" if sig_margin == 0 else f"Y-vs-Z margin {sig_margin:+.1f} yr")
            )
            reason_prefix = (
                f"{finding.name} ({finding.purpose}) faces post-quantum signature forgery risk "
                f"(not HNDL; no HNDL bonus applied)."
            )
            horizon_note = (
                f"Signature migration timing heuristic Y={mosca.y_migration_time_years:.1f} yr vs "
                f"Z={mosca.z_crqc_horizon_years:.1f} yr ({state}); does not replace Mosca's model or include "
                f"signed-record, certificate, or trust-root verification lifetimes; criticality={business_criticality}."
            )
        else:
            urgency = _mosca_urgency_bonus(mosca.margin_years)
            threat_model = "hndl" if is_hndl else "quantum-vulnerable-general"
            effective_overdue = mosca.overdue
            state = "AT THRESHOLD" if mosca.margin_years == 0 else ("OVERDUE" if mosca.overdue else f"{mosca.margin_years:+.1f} yr margin")
            reason_prefix = (
                f"{finding.name} ({finding.purpose}) is vulnerable to Shor's algorithm "
                f"({'HNDL confidentiality risk' if is_hndl else 'verify runtime purpose'})."
            )
            horizon_note = (
                f"Mosca X+Y={mosca.x_data_lifetime_years + mosca.y_migration_time_years:.1f} yr vs "
                f"Z={mosca.z_crqc_horizon_years:.1f} yr ({state}); criticality={business_criticality}."
            )

        updated_meta["threat_model"] = threat_model
        raw_score = 52 + urgency + hndl_bonus + crit_bonus
        if finding.confidence == "LOW":
            needs_review = True
            if not review_reason:
                review_reason = "Low-confidence detection; confirm actual runtime usage."
            raw_score -= 10
        score = _clamp(raw_score)

        # Compute potential worst-case severity independently of review status.
        if effective_overdue and business_criticality in ("HIGH", "CRITICAL"):
            potential_severity = "CRITICAL"
        elif score >= 70:
            potential_severity = "HIGH"
        elif score >= 45:
            potential_severity = "MEDIUM"
        else:
            potential_severity = "LOW"

        # Any unresolved finding (needs_human_review=True or LOW confidence) MUST report REVIEW.
        if finding.confidence == "LOW" or needs_review:
            needs_review = True
            assessment_status = "REVIEW"
            severity = "REVIEW"
            if not review_reason:
                review_reason = "Application-level purpose or usage requires manual verification."
            reason = (
                f"{reason_prefix} {horizon_note} "
                f"Potential severity if confirmed: {potential_severity}, but assessment status is REVIEW."
            )
        else:
            assessment_status = "CONFIRMED"
            severity = potential_severity
            reason = f"{reason_prefix} {horizon_note}"

    updated_meta["potential_severity"] = potential_severity
    updated_meta["assessment_status"] = assessment_status
    updated_meta["timing_status"] = timing_status
    updated_meta.setdefault("risk_context_source", "global-default")
    finding = finding.model_copy(update={"metadata": updated_meta})

    risk = RiskAssessment(
        severity=severity,
        priority_score=score,
        business_criticality=business_criticality,
        mosca=mosca,
        reason=reason,
        needs_human_review=needs_review,
        review_reason=review_reason,
    )
    return AssessedFinding(**finding.model_dump(), risk=risk)


def assess_findings(
    findings: Iterable[NormalizedFinding],
    *,
    x: float = 5.0,
    y: float = 2.0,
    z: float = 10.0,
    business_criticality: BusinessCriticality = "HIGH",
    app_overrides: dict[str, dict[str, object]] | None = None,
    asset_overrides: dict[str, dict[str, object]] | None = None,
) -> list[AssessedFinding]:
    """Assess all findings with optional app-level and per-asset overrides (asset > app > global)."""
    app_map = app_overrides or {}
    asset_map = asset_overrides or {}
    assessed: list[AssessedFinding] = []
    for f in findings:
        meta = dict(f.metadata or {})
        ref = str(meta.get("asset_ref") or f.id)
        app_id = str(meta.get("app_id") or "")

        ov: dict[str, object] | None = None
        source = "global-default"
        if isinstance(meta.get("risk_override"), dict):
            ov = meta["risk_override"]  # type: ignore[assignment]
            source = "asset-override"
        elif ref in asset_map:
            ov = asset_map[ref]
            source = "asset-override"
        elif f.id in asset_map:
            ov = asset_map[f.id]
            source = "asset-override"
        elif app_id and app_id in app_map:
            ov = app_map[app_id]
            source = "app-override"

        fx = float(ov.get("x", x)) if ov else x
        fy = float(ov.get("y", y)) if ov else y
        fz = float(ov.get("z", z)) if ov else z
        fcrit: BusinessCriticality = str(ov.get("business_criticality", business_criticality)) if ov else business_criticality  # type: ignore[assignment]
        meta["risk_context_source"] = source
        assessed.append(
            assess_finding(f.model_copy(update={"metadata": meta}), x=fx, y=fy, z=fz, business_criticality=fcrit)
        )
    assessed.sort(key=lambda a: (-a.risk.priority_score, a.name.lower(), a.location.lower()))
    return assessed


if __name__ == "__main__":
    from pathlib import Path

    base = Path(__file__).resolve().parent
    demo_dir = base / "demo_target"
    items: list[NormalizedFinding] = []
    if demo_dir.exists():
        from dependency_scanner import scan_dependencies
        from normalizer import normalize_findings
        from source_scanner import scan_source_directory

        items = normalize_findings(
            scan_source_directory(demo_dir) + scan_dependencies(demo_dir)
        )

    # Include a synthetic unknown TLS finding to prove it gets REVIEW (not CRITICAL)
    items.append(
        NormalizedFinding(
            id="NET-TLS-UNKNOWN",
            name="TLSv1.3 (LibreSSL unverified PQ)",
            asset_type="protocol",
            purpose="transport-security",
            scanner="network",
            detector="libressl-fallback",
            confidence="LOW",
            location="cloudflare.com:443",
            quantum_status="unknown",
            needs_human_review=True,
            review_reason="Client uses LibreSSL; cannot probe X25519MLKEM768.",
        )
    )

    print("=== Scenario A: X=5, Y=2, Z=10 (margin +3.0 yr, HIGH criticality) ===")
    for a in assess_findings(items, x=5, y=2, z=10, business_criticality="HIGH"):
        print(
            f"  {a.risk.severity:<8} | {a.risk.priority_score:3d} | "
            f"margin={a.risk.mosca.margin_years:+5.1f} | {a.name:<30} | review={a.risk.needs_human_review}"
        )

    print("\n=== Scenario B: X=8, Y=4, Z=10 (margin -2.0 yr OVERDUE, CRITICAL criticality) ===")
    for a in assess_findings(items, x=8, y=4, z=10, business_criticality="CRITICAL")[:6]:
        print(
            f"  {a.risk.severity:<8} | {a.risk.priority_score:3d} | "
            f"margin={a.risk.mosca.margin_years:+5.1f} | {a.name:<30} | review={a.risk.needs_human_review}"
        )
