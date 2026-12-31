"""FastAPI backend for Q-CBOM v3.

Connects:
- Discovery: source_scanner.py (with coverage telemetry) + dependency_scanner.py + tls_scanner.py + container_scanner.py
- Inventory: normalizer.py + database.py (SQLite WAL) + cbom_builder.py (CycloneDX 1.6-structured JSON)
- Risk & Guidance: risk_scorer.py (Mosca XYZ + HNDL + honest REVIEW) + recommender.py (FIPS 203/204/205)
- Exports: CycloneDX 1.6-structured JSON, formula-safe CSV, ReportLab PDF

Security hardening in v3:
- Zip Slip path-traversal blocking (resolved prefix check with separator boundary)
- ZIP-bomb defense (max entries, max uncompressed size, max decompression ratio)
- CSV spreadsheet formula injection neutralization
- Descriptive severity labels replacing bare "SAFE" in API responses & CSV exports
"""

from __future__ import annotations

from contextlib import asynccontextmanager

import csv
import io
import json
import os
import shutil
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

# Support both structured `backend.*` imports and flat local testing
try:
    from backend import database
    from backend.engine.cbom_builder import build_cbom
    from backend.engine.pdf_report import build_pdf_report
    from backend.engine.recommender import attach_recommendations
    from backend.engine.risk_scorer import assess_findings
    from backend.inventory.normalizer import normalize_findings, summarize_inventory
    from backend.scanners.container_scanner import parse_syft_json, parse_syft_json_with_warnings, scan_container_image
    from backend.scanners.dependency_scanner import scan_dependencies
    from backend.scanners.source_scanner import scan_source_with_coverage
    from backend.scanners.tls_scanner import find_best_openssl, scan_tls_endpoint
    from backend.schemas import APP_VERSION, AssessedFinding, BusinessCriticality, NormalizedFinding
except ImportError:
    import database  # type: ignore[no-redef]
    from cbom_builder import build_cbom  # type: ignore[no-redef]
    from container_scanner import parse_syft_json, parse_syft_json_with_warnings, scan_container_image  # type: ignore[no-redef]
    from dependency_scanner import scan_dependencies  # type: ignore[no-redef]
    from normalizer import normalize_findings, summarize_inventory  # type: ignore[no-redef]
    from pdf_report import build_pdf_report  # type: ignore[no-redef]
    from recommender import attach_recommendations  # type: ignore[no-redef]
    from risk_scorer import assess_findings  # type: ignore[no-redef]
    from schemas import APP_VERSION, AssessedFinding, BusinessCriticality, NormalizedFinding  # type: ignore[no-redef]
    from source_scanner import scan_source_with_coverage  # type: ignore[no-redef]
    from tls_scanner import find_best_openssl, scan_tls_endpoint  # type: ignore[no-redef]

MAX_ZIP_BYTES = 50 * 1024 * 1024          # 50 MB upload cap
MAX_SBOM_BYTES = 20 * 1024 * 1024         # 20 MB Syft SBOM JSON upload cap
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024  # 200 MB extracted cap
MAX_ZIP_ENTRIES = 10_000                  # max archive members
MAX_COMPRESSION_RATIO = 100.0             # block high-ratio ZIP bombs
UPLOAD_CHUNK_BYTES = 1024 * 1024          # 1 MB streaming read chunk

SEVERITY_LABELS: dict[str, str] = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "REVIEW": "Needs Review",
    "SAFE": "No quantum vulnerability identified in scanned evidence",
}

@asynccontextmanager
async def _lifespan(_: FastAPI):
    database.init_db()
    yield


app = FastAPI(
    title="Q-CBOM API",
    version=APP_VERSION,
    description="Unified Post-Quantum Cryptography (PQC) Readiness & Risk Scanner",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TLSScanRequest(BaseModel):
    target: str = Field(..., min_length=3, examples=["cloudflare.com:443"])
    mosca_x: float = Field(5.0, ge=0, le=50)
    mosca_y: float = Field(2.0, ge=0, le=30)
    mosca_z: float = Field(10.0, ge=1, le=50)
    business_criticality: BusinessCriticality = "HIGH"


class ContainerScanRequest(BaseModel):
    image_ref: str = Field(..., min_length=2, examples=["alpine:latest"])
    mosca_x: float = Field(5.0, ge=0, le=50)
    mosca_y: float = Field(2.0, ge=0, le=30)
    mosca_z: float = Field(10.0, ge=1, le=50)
    business_criticality: BusinessCriticality = "HIGH"


class RescoreRequest(BaseModel):
    mosca_x: float = Field(5.0, ge=0, le=50)
    mosca_y: float = Field(2.0, ge=0, le=30)
    mosca_z: float = Field(10.0, ge=1, le=50)
    business_criticality: BusinessCriticality = "HIGH"


def _severity_label(severity: str | None) -> str:
    return SEVERITY_LABELS.get(str(severity or "").upper(), "Needs Review")


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """Extract ZIP safely, blocking Zip Slip path traversal and ZIP-bomb archives."""
    dest_root = dest_dir.resolve()
    dest_prefix = str(dest_root) + os.sep
    total_uncompressed = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise HTTPException(
                status_code=400,
                detail=f"ZIP archive has too many entries ({len(infos)} > {MAX_ZIP_ENTRIES}).",
            )

        for member in infos:
            # Block symlinks inside zip (external_attr top 4 bits == 0o12)
            if (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise HTTPException(
                    status_code=400,
                    detail=f"Symbolic links are not permitted in ZIP archive: {member.filename}",
                )

            target_path = (dest_root / member.filename).resolve()
            if target_path != dest_root and not str(target_path).startswith(dest_prefix):
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsafe path in ZIP archive: {member.filename}",
                )

            total_uncompressed += max(member.file_size, 0)
            if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="ZIP archive exceeds the 200 MB uncompressed extraction limit.",
                )

            if member.compress_size > 0 and member.file_size > 0:
                ratio = member.file_size / member.compress_size
                if ratio > MAX_COMPRESSION_RATIO and member.file_size > 1024 * 1024:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Suspicious compression ratio ({ratio:.1f}:1) in entry: {member.filename}",
                    )

        zf.extractall(dest_root)


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection characters."""
    text = "" if value is None else str(value)
    if not text:
        return text
    stripped = text.lstrip(" \t\r\n")
    if text[0] in ("=", "+", "-", "@", "\t", "\r", "\n") or (stripped and stripped[0] in ("=", "+", "-", "@")):
        return f"'{text}"
    return text


def _build_pipeline_response(
    scan_id: str,
    target: str,
    source_type: str,
    findings: list[NormalizedFinding],
    *,
    mosca_x: float,
    mosca_y: float,
    mosca_z: float,
    business_criticality: BusinessCriticality,
    coverage: dict[str, Any] | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    normalized = normalize_findings(findings)
    assessed = assess_findings(
        normalized,
        x=mosca_x,
        y=mosca_y,
        z=mosca_z,
        business_criticality=business_criticality,
    )
    enriched = attach_recommendations(assessed)

    risk_by_ref: dict[str, dict[str, Any]] = {}
    for a in enriched:
        ref = str(a.metadata.get("asset_ref") or f"{a.asset_type}:{a.id}")
        risk_by_ref[ref] = {
            "severity": a.risk.severity,
            "severity_label": _severity_label(a.risk.severity),
            "priority_score": a.risk.priority_score,
            "mosca_margin_years": a.risk.mosca.margin_years,
            "overdue": a.risk.mosca.overdue,
            "business_criticality": a.risk.business_criticality,
            "needs_human_review": a.risk.needs_human_review,
        }

    cbom_doc = build_cbom(normalized, target=target, risk_by_ref=risk_by_ref, tool_version=APP_VERSION)
    cbom_dict = cbom_doc.model_dump(by_alias=True, exclude_none=True)

    if persist:
        database.save_scan(
            scan_id=scan_id,
            target=target,
            source_type=source_type,
            findings=normalized,
            mosca_x=mosca_x,
            mosca_y=mosca_y,
            mosca_z=mosca_z,
            business_criticality=business_criticality,
            cbom=cbom_dict,
            risk_by_ref=risk_by_ref,
        )

    severity_counts: dict[str, int] = {}
    serialized_findings: list[dict[str, Any]] = []
    for a in enriched:
        sev = a.risk.severity
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        d = a.model_dump()
        d["risk"]["severity_label"] = _severity_label(sev)
        serialized_findings.append(d)

    payload: dict[str, Any] = {
        "scan_id": scan_id,
        "target": target,
        "source_type": source_type,
        "mosca": {
            "x_data_lifetime_years": mosca_x,
            "y_migration_time_years": mosca_y,
            "z_crqc_horizon_years": mosca_z,
            "margin_years": round(mosca_z - (mosca_x + mosca_y), 2),
            "overdue": (mosca_x + mosca_y) > mosca_z,
        },
        "business_criticality": business_criticality,
        "summary": summarize_inventory(normalized),
        "severity_counts": severity_counts,
        "severity_labels": SEVERITY_LABELS,
        "findings": serialized_findings,
    }
    if coverage is not None:
        payload["coverage"] = coverage
    return payload


async def _stream_upload_to_file(file: UploadFile, dest: Path, max_bytes: int, label: str) -> int:
    total = 0
    with dest.open("wb") as out:
        while True:
            chunk = await file.read(UPLOAD_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"{label} exceeds the {max_bytes // (1024 * 1024)} MB limit.",
                )
            out.write(chunk)
    return total


async def _read_upload_limited(file: UploadFile, max_bytes: int, label: str) -> bytes:
    buf = bytearray()
    while True:
        chunk = await file.read(UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"{label} exceeds the {max_bytes // (1024 * 1024)} MB limit.",
            )
        buf.extend(chunk)
    return bytes(buf)


@app.get("/health")
def health() -> dict[str, Any]:
    openssl_bin, pq_capable, client_label = find_best_openssl()
    return {
        "status": "ok",
        "version": app.version,
        "tls_client": client_label,
        "openssl_bin": openssl_bin,
        "pq_probe_capable": pq_capable,
        "deployment_mode": "local-prototype",
        "auth_enabled": False,
        "security_notice": (
            "Local single-user prototype without authentication, tenant isolation, or rate limiting. "
            "Do not expose publicly without adding auth and network access controls."
        ),
    }


@app.post("/scan/upload")
async def scan_upload(
    file: UploadFile = File(...),
    mosca_x: float = Form(5.0, ge=0, le=50),
    mosca_y: float = Form(2.0, ge=0, le=30),
    mosca_z: float = Form(10.0, ge=1, le=50),
    business_criticality: BusinessCriticality = Form("HIGH"),
) -> dict[str, Any]:
    filename = file.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only .zip repository archives are supported.")

    scan_id = f"scan-{uuid.uuid4().hex[:8]}"
    tmp_dir = Path(tempfile.mkdtemp(prefix="qcbom_"))
    try:
        zip_path = tmp_dir / "repo.zip"
        await _stream_upload_to_file(file, zip_path, MAX_ZIP_BYTES, "ZIP file")
        extract_dir = tmp_dir / "src"
        extract_dir.mkdir()
        try:
            _safe_extract_zip(zip_path, extract_dir)
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="Uploaded file is not a valid ZIP archive.")

        src_findings, coverage = scan_source_with_coverage(extract_dir)
        raw_findings = src_findings + scan_dependencies(extract_dir)
        return _build_pipeline_response(
            scan_id=scan_id,
            target=filename,
            source_type="zip",
            findings=raw_findings,
            mosca_x=mosca_x,
            mosca_y=mosca_y,
            mosca_z=mosca_z,
            business_criticality=business_criticality,
            coverage=coverage,
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@app.post("/scan/tls")
def scan_tls(req: TLSScanRequest) -> dict[str, Any]:
    scan_id = f"tls-{uuid.uuid4().hex[:8]}"
    try:
        finding = scan_tls_endpoint(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _build_pipeline_response(
        scan_id=scan_id,
        target=req.target,
        source_type="network",
        findings=[finding],
        mosca_x=req.mosca_x,
        mosca_y=req.mosca_y,
        mosca_z=req.mosca_z,
        business_criticality=req.business_criticality,
    )


@app.post("/scan/container")
def scan_container(req: ContainerScanRequest) -> dict[str, Any]:
    scan_id = f"ctr-{uuid.uuid4().hex[:8]}"
    try:
        findings = scan_container_image(req.image_ref.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _build_pipeline_response(
        scan_id=scan_id,
        target=req.image_ref.strip(),
        source_type="container",
        findings=findings,
        mosca_x=req.mosca_x,
        mosca_y=req.mosca_y,
        mosca_z=req.mosca_z,
        business_criticality=req.business_criticality,
    )


@app.post("/scan/container/sbom")
async def scan_container_sbom(
    file: UploadFile = File(...),
    image_ref: str = Form("uploaded-sbom"),
    mosca_x: float = Form(5.0, ge=0, le=50),
    mosca_y: float = Form(2.0, ge=0, le=30),
    mosca_z: float = Form(10.0, ge=1, le=50),
    business_criticality: BusinessCriticality = Form("HIGH"),
) -> dict[str, Any]:
    raw_bytes = await _read_upload_limited(file, MAX_SBOM_BYTES, "Syft SBOM JSON")
    try:
        sbom = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Uploaded file must be valid UTF-8 Syft JSON.")
    if not isinstance(sbom, dict):
        raise HTTPException(status_code=400, detail="Syft SBOM JSON root must be an object.")
    scan_id = f"ctr-{uuid.uuid4().hex[:8]}"
    findings, parser_warnings = parse_syft_json_with_warnings(sbom, image_ref)
    res = _build_pipeline_response(
        scan_id=scan_id,
        target=image_ref,
        source_type="container",
        findings=findings,
        mosca_x=mosca_x,
        mosca_y=mosca_y,
        mosca_z=mosca_z,
        business_criticality=business_criticality,
    )
    if parser_warnings:
        res["parser_warnings"] = parser_warnings
    return res


@app.get("/scans")
def list_scan_history(limit: int = 20) -> dict[str, Any]:
    return {"scans": database.list_scans(limit=min(max(limit, 1), 100))}


@app.get("/scans/{scan_id}")
def get_scan_detail(scan_id: str) -> dict[str, Any]:
    record = database.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _build_pipeline_response(
        scan_id=record["scan_id"],
        target=record["target"],
        source_type=record["source_type"],
        findings=record["findings"],
        mosca_x=record["mosca_x"],
        mosca_y=record["mosca_y"],
        mosca_z=record["mosca_z"],
        business_criticality=record["business_criticality"],
        persist=False,
    )


@app.post("/rescore/{scan_id}")
def rescore_scan(scan_id: str, req: RescoreRequest) -> dict[str, Any]:
    record = database.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    result = _build_pipeline_response(
        scan_id=record["scan_id"],
        target=record["target"],
        source_type=record["source_type"],
        findings=record["findings"],
        mosca_x=req.mosca_x,
        mosca_y=req.mosca_y,
        mosca_z=req.mosca_z,
        business_criticality=req.business_criticality,
        persist=False,
    )

    risk_by_ref = {
        str(item["metadata"].get("asset_ref") or f"{item['asset_type']}:{item['id']}"): {
            "severity": item["risk"]["severity"],
            "severity_label": item["risk"]["severity_label"],
            "priority_score": item["risk"]["priority_score"],
            "mosca_margin_years": item["risk"]["mosca"]["margin_years"],
            "overdue": item["risk"]["mosca"]["overdue"],
            "business_criticality": item["risk"]["business_criticality"],
            "needs_human_review": item["risk"]["needs_human_review"],
        }
        for item in result["findings"]
    }
    cbom_dict = build_cbom(record["findings"], target=record["target"], risk_by_ref=risk_by_ref, tool_version=APP_VERSION).model_dump(by_alias=True, exclude_none=True)
    database.update_scan_risk(
        scan_id,
        mosca_x=req.mosca_x,
        mosca_y=req.mosca_y,
        mosca_z=req.mosca_z,
        business_criticality=req.business_criticality,
        risk_by_ref=risk_by_ref,
    )
    database.update_scan_cbom(scan_id, cbom_dict)
    return result


@app.get("/cbom/{scan_id}")
def download_cbom(scan_id: str) -> JSONResponse:
    record = database.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    cbom = record.get("cbom") or build_cbom(record["findings"], target=record["target"], tool_version=APP_VERSION).model_dump(by_alias=True, exclude_none=True)
    return JSONResponse(
        content=cbom,
        headers={"Content-Disposition": f'attachment; filename="qcbom-{scan_id}.cdx.json"'},
    )


@app.get("/export/{scan_id}/csv")
def download_csv(scan_id: str) -> Response:
    record = database.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    assessed: list[AssessedFinding] = attach_recommendations(
        assess_findings(
            record["findings"],
            x=record["mosca_x"],
            y=record["mosca_y"],
            z=record["mosca_z"],
            business_criticality=record["business_criticality"],
        )
    )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Severity",
        "Status Label",
        "Priority",
        "Asset",
        "Type",
        "Purpose",
        "Quantum Status",
        "Location",
        "Detector",
        "Confidence",
        "Mosca Margin (yr)",
        "Needs Review",
        "Recommended Target",
        "Hybrid Option",
    ])
    for a in assessed:
        alt = a.recommendation.alternatives[0] if (a.recommendation and a.recommendation.alternatives) else None
        writer.writerow([
            _csv_safe(a.risk.severity),
            _csv_safe(_severity_label(a.risk.severity)),
            a.risk.priority_score,
            _csv_safe(a.name),
            _csv_safe(a.asset_type),
            _csv_safe(a.purpose),
            _csv_safe(a.quantum_status),
            _csv_safe(a.location),
            _csv_safe(a.detector),
            _csv_safe(a.confidence),
            a.risk.mosca.margin_years,
            a.risk.needs_human_review,
            _csv_safe(f"{alt.algorithm} ({alt.standard})" if alt else ""),
            _csv_safe(alt.hybrid_option if (alt and alt.hybrid_option) else ""),
        ])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="qcbom-{scan_id}.csv"'},
    )


@app.get("/export/{scan_id}/pdf")
def download_pdf(scan_id: str) -> Response:
    record = database.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    assessed: list[AssessedFinding] = attach_recommendations(
        assess_findings(
            record["findings"],
            x=record["mosca_x"],
            y=record["mosca_y"],
            z=record["mosca_z"],
            business_criticality=record["business_criticality"],
        )
    )
    pdf_bytes = build_pdf_report(
        assessed,
        scan_id=scan_id,
        target=record["target"],
        mosca_x=record["mosca_x"],
        mosca_y=record["mosca_y"],
        mosca_z=record["mosca_z"],
        business_criticality=record["business_criticality"],
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="qcbom-{scan_id}.pdf"'},
    )


@app.delete("/scans/{scan_id}")
def remove_scan(scan_id: str) -> dict[str, Any]:
    if not database.delete_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True, "scan_id": scan_id}


if __name__ == "__main__":
    print("Health:", health())
    demo_zip = Path(__file__).resolve().parent / "demo_target.zip"
    if demo_zip.exists():
        tmp_db = Path(tempfile.gettempdir()) / "qcbom_v3_main_smoke.db"
        database.DEFAULT_DB_PATH = tmp_db
        try:
            with tempfile.TemporaryDirectory() as td:
                extract = Path(td) / "src"
                extract.mkdir()
                _safe_extract_zip(demo_zip, extract)
                src_f, cov = scan_source_with_coverage(extract)
                res = _build_pipeline_response(
                    "smoke-v3",
                    "demo_target.zip",
                    "zip",
                    src_f + scan_dependencies(extract),
                    mosca_x=5,
                    mosca_y=2,
                    mosca_z=10,
                    business_criticality="HIGH",
                    coverage=cov,
                )
                print("v3 scan_id:", res["scan_id"], "| total:", res["summary"]["total_assets"])
                print("Coverage:", res["coverage"])
                print("Severity counts:", res["severity_counts"])
                assert all("severity_label" in f["risk"] for f in res["findings"])
                remove_scan("smoke-v3")
                print("v3 main.py smoke test: OK")
        finally:
            if tmp_db.exists():
                tmp_db.unlink()
