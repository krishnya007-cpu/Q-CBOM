"""Canonical Pydantic schemas for the refined Q-CBOM architecture (Phases 1–6).

Covers:
- Normalized cryptographic findings with explicit `purpose`, `confidence`,
  `detector`, and `needs_human_review` flags.
- 5 standardized CBOM asset types: algorithm, certificate, protocol,
  related-crypto-material, and library.
- Mosca XYZ + business criticality risk evaluation & migration priority (0–100).
- Purpose-aware PQC recommendations with explicit considerations & hybrid options.
"""

from __future__ import annotations

APP_VERSION = "3.0.0"

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AssetType = Literal[
    "algorithm",
    "certificate",
    "protocol",
    "related-crypto-material",
    "library",
]

CryptoPurpose = Literal[
    "key-establishment",
    "public-key-encryption",
    "digital-signature",
    "encryption",
    "hashing",
    "key-storage",
    "transport-security",
    "dependency",
    "unknown",
]

QuantumStatus = Literal[
    "broken-classical",
    "quantum-vulnerable",
    "partially-vulnerable",  # e.g., AES-128 / SHA-256 Grover considerations
    "quantum-safe",
    "unknown",
]

BusinessCriticality = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE", "REVIEW"]
ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]


class ScanRequest(BaseModel):
    """Input payload for POST /scan or scan configuration."""

    repo_url: str | None = Field(default=None, description="Optional public http/https Git URL")
    tls_host: str | None = Field(default=None, description="Authorized TLS/SSH endpoint")
    business_criticality: BusinessCriticality = "MEDIUM"
    data_lifetime_x: float = Field(default=10.0, ge=0.0, le=50.0)
    migration_time_y: float = Field(default=2.0, ge=0.0, le=20.0)
    crqc_horizon_z: float = Field(default=10.0, ge=1.0, le=30.0)


class RescoreRequest(BaseModel):
    """Live Mosca XYZ & criticality rescore payload for Phase 3."""

    business_criticality: BusinessCriticality = "MEDIUM"
    data_lifetime_x: float = Field(default=10.0, ge=0.0, le=50.0)
    migration_time_y: float = Field(default=2.0, ge=0.0, le=20.0)
    crqc_horizon_z: float = Field(default=10.0, ge=1.0, le=30.0)


class RecommendationAlternative(BaseModel):
    algorithm: str
    standard: str
    hybrid_option: str | None = None


class RecommendationDetail(BaseModel):
    detected_asset: str
    purpose: CryptoPurpose
    quantum_risk: str
    alternatives: list[RecommendationAlternative] = Field(default_factory=list)
    considerations: list[str] = Field(default_factory=list)
    diff_before: str = ""
    diff_after: str = ""


class NormalizedFinding(BaseModel):
    """Single evidence-backed finding emitted by any discovery scanner."""

    id: str
    name: str  # e.g., RSA-2048, ECDSA-P256, AES-256-GCM, ML-KEM-768, cryptography==42.0.5
    asset_type: AssetType
    purpose: CryptoPurpose = "unknown"
    scanner: Literal["source", "dependency", "binary", "container", "certificate", "network"]
    detector: str  # e.g., python-ast, regex, requirements-parser, x509, openssl-s_client
    confidence: ConfidenceLevel = "HIGH"
    location: str  # file:line, manifest:line, or host:port
    library: str = ""
    version: str | None = None
    quantum_status: QuantumStatus = "unknown"
    evidence: str = ""  # Matched line or cert metadata (private keys ALWAYS redacted)
    needs_human_review: bool = False
    review_reason: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class MoscaResult(BaseModel):
    x_data_lifetime_years: float
    y_migration_time_years: float
    z_crqc_horizon_years: float
    margin_years: float  # Z - (X + Y)
    overdue: bool


class RiskAssessment(BaseModel):
    severity: SeverityLevel
    priority_score: int = Field(ge=0, le=100)
    business_criticality: BusinessCriticality
    mosca: MoscaResult
    reason: str
    needs_human_review: bool = False
    review_reason: str = ""


class AssessedFinding(NormalizedFinding):
    risk: RiskAssessment
    recommendation: RecommendationDetail | None = None


class ScanSummary(BaseModel):
    total_assets: int
    by_asset_type: dict[str, int]
    by_severity: dict[str, int]
    mosca_overdue_count: int
    human_review_count: int


class ScanReport(BaseModel):
    scan_id: str
    target_name: str
    created_at: str
    warnings: list[str] = Field(default_factory=list)
    summary: ScanSummary
    findings: list[AssessedFinding]


# --- CycloneDX 1.6 CBOM subset models ---
class CBOMProperty(BaseModel):
    name: str
    value: str


class CBOMComponent(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal["cryptographic-asset", "library"] = "cryptographic-asset"
    bom_ref: str = Field(alias="bom-ref")
    name: str
    version: str | None = None
    cryptoProperties: dict[str, Any] | None = None
    evidence: dict[str, Any] | None = None
    properties: list[CBOMProperty] = Field(default_factory=list)


class CBOMDependency(BaseModel):
    ref: str
    dependsOn: list[str] | None = None
    provides: list[str] | None = None


class CBOMDocument(BaseModel):
    bomFormat: Literal["CycloneDX"] = "CycloneDX"
    specVersion: Literal["1.6"] = "1.6"
    serialNumber: str
    version: int = 1
    metadata: dict[str, Any]
    components: list[CBOMComponent]
    dependencies: list[CBOMDependency] = Field(default_factory=list)
