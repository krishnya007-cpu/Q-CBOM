"""SQLite persistence layer for Q-CBOM (Phase 2).

Stores scan history, normalized cryptographic assets (all 5 CycloneDX CBOM
types), dependency links, adjustable Mosca XYZ parameters, and cached CBOM
JSON snapshots with zero external dependencies (stdlib sqlite3).
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

try:
    from backend.schemas import NormalizedFinding
except ImportError:
    from schemas import NormalizedFinding

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "qcbom.db"


@contextmanager
def _connect(db_path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    path = Path(DEFAULT_DB_PATH if db_path is None else db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | Path | None = None) -> None:
    """Create tables and indexes if they do not already exist."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'zip',
                created_at TEXT NOT NULL,
                mosca_x REAL NOT NULL DEFAULT 5.0,
                mosca_y REAL NOT NULL DEFAULT 2.0,
                mosca_z REAL NOT NULL DEFAULT 10.0,
                business_criticality TEXT NOT NULL DEFAULT 'high',
                total_assets INTEGER NOT NULL DEFAULT 0,
                review_count INTEGER NOT NULL DEFAULT 0,
                summary_json TEXT NOT NULL DEFAULT '{}',
                cbom_json TEXT
            );

            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                asset_ref TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                name TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                purpose TEXT NOT NULL,
                scanner TEXT NOT NULL,
                detector TEXT NOT NULL,
                confidence TEXT NOT NULL,
                location TEXT NOT NULL,
                library TEXT NOT NULL DEFAULT '',
                version TEXT,
                quantum_status TEXT NOT NULL,
                evidence TEXT NOT NULL DEFAULT '',
                needs_human_review INTEGER NOT NULL DEFAULT 0,
                review_reason TEXT NOT NULL DEFAULT '',
                depends_on TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                risk_json TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_assets_scan_id ON assets(scan_id);
            CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(asset_type);
            CREATE INDEX IF NOT EXISTS idx_assets_status ON assets(quantum_status);
            """
        )


def _compute_summary(findings: list[NormalizedFinding]) -> dict[str, Any]:
    by_type: dict[str, int] = {}
    by_status: dict[str, int] = {}
    linked = 0
    for f in findings:
        by_type[f.asset_type] = by_type.get(f.asset_type, 0) + 1
        by_status[f.quantum_status] = by_status.get(f.quantum_status, 0) + 1
        if f.metadata.get("depends_on"):
            linked += 1
    return {
        "total_assets": len(findings),
        "by_asset_type": by_type,
        "by_quantum_status": by_status,
        "needs_human_review": sum(1 for f in findings if f.needs_human_review),
        "linked_to_dependencies": linked,
    }


def save_scan(
    scan_id: str,
    target: str,
    source_type: str,
    findings: Iterable[NormalizedFinding],
    *,
    mosca_x: float = 5.0,
    mosca_y: float = 2.0,
    mosca_z: float = 10.0,
    business_criticality: str = "high",
    cbom: dict[str, Any] | None = None,
    risk_by_ref: dict[str, dict[str, Any]] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist a scan run and all normalized assets (overwrites if scan_id exists)."""
    init_db(db_path)
    items = list(findings)
    created_at = datetime.now(timezone.utc).isoformat()
    summary = _compute_summary(items)
    cbom_str = json.dumps(cbom) if cbom is not None else None
    risk_map = risk_by_ref or {}

    with _connect(db_path) as conn:
        conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        conn.execute(
            """
            INSERT INTO scans (
                scan_id, target, source_type, created_at,
                mosca_x, mosca_y, mosca_z, business_criticality,
                total_assets, review_count, summary_json, cbom_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                target,
                source_type,
                created_at,
                mosca_x,
                mosca_y,
                mosca_z,
                business_criticality,
                len(items),
                summary["needs_human_review"],
                json.dumps(summary),
                cbom_str,
            ),
        )

        rows = []
        for f in items:
            asset_ref = str(f.metadata.get("asset_ref") or f"{f.asset_type}:{f.id}")
            depends_on = f.metadata.get("depends_on")
            risk_payload = risk_map.get(asset_ref)
            rows.append(
                (
                    scan_id,
                    asset_ref,
                    f.id,
                    f.name,
                    f.asset_type,
                    f.purpose,
                    f.scanner,
                    f.detector,
                    f.confidence,
                    f.location,
                    f.library,
                    f.version,
                    f.quantum_status,
                    f.evidence,
                    1 if f.needs_human_review else 0,
                    f.review_reason,
                    str(depends_on) if depends_on else None,
                    json.dumps(f.metadata),
                    json.dumps(risk_payload) if risk_payload is not None else None,
                )
            )
        conn.executemany(
            """
            INSERT INTO assets (
                scan_id, asset_ref, finding_id, name, asset_type, purpose,
                scanner, detector, confidence, location, library, version,
                quantum_status, evidence, needs_human_review, review_reason,
                depends_on, metadata_json, risk_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )

    return {
        "scan_id": scan_id,
        "target": target,
        "source_type": source_type,
        "created_at": created_at,
        "summary": summary,
    }


def list_scans(limit: int = 20, db_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Return recent scans ordered newest-first (without full asset rows)."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            SELECT scan_id, target, source_type, created_at,
                   mosca_x, mosca_y, mosca_z, business_criticality,
                   total_assets, review_count, summary_json
            FROM scans
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        )
        results: list[dict[str, Any]] = []
        for row in cur.fetchall():
            results.append(
                {
                    "scan_id": row["scan_id"],
                    "target": row["target"],
                    "source_type": row["source_type"],
                    "created_at": row["created_at"],
                    "mosca_x": row["mosca_x"],
                    "mosca_y": row["mosca_y"],
                    "mosca_z": row["mosca_z"],
                    "business_criticality": row["business_criticality"],
                    "total_assets": row["total_assets"],
                    "review_count": row["review_count"],
                    "summary": json.loads(row["summary_json"] or "{}"),
                }
            )
        return results


def get_scan(scan_id: str, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Load a full scan record with reconstructed NormalizedFinding objects."""
    init_db(db_path)
    with _connect(db_path) as conn:
        scan_row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if scan_row is None:
            return None

        asset_rows = conn.execute(
            "SELECT * FROM assets WHERE scan_id = ? ORDER BY asset_type, location, name",
            (scan_id,),
        ).fetchall()

        findings: list[NormalizedFinding] = []
        risk_by_ref: dict[str, dict[str, Any]] = {}
        for r in asset_rows:
            meta = json.loads(r["metadata_json"] or "{}")
            meta["asset_ref"] = r["asset_ref"]
            if r["depends_on"]:
                meta["depends_on"] = r["depends_on"]
            findings.append(
                NormalizedFinding(
                    id=r["finding_id"],
                    name=r["name"],
                    asset_type=r["asset_type"],
                    purpose=r["purpose"],
                    scanner=r["scanner"],
                    detector=r["detector"],
                    confidence=r["confidence"],
                    location=r["location"],
                    library=r["library"],
                    version=r["version"],
                    quantum_status=r["quantum_status"],
                    evidence=r["evidence"],
                    needs_human_review=bool(r["needs_human_review"]),
                    review_reason=r["review_reason"],
                    metadata=meta,
                )
            )
            if r["risk_json"]:
                risk_by_ref[r["asset_ref"]] = json.loads(r["risk_json"])

        return {
            "scan_id": scan_row["scan_id"],
            "target": scan_row["target"],
            "source_type": scan_row["source_type"],
            "created_at": scan_row["created_at"],
            "mosca_x": scan_row["mosca_x"],
            "mosca_y": scan_row["mosca_y"],
            "mosca_z": scan_row["mosca_z"],
            "business_criticality": scan_row["business_criticality"],
            "summary": json.loads(scan_row["summary_json"] or "{}"),
            "cbom": json.loads(scan_row["cbom_json"]) if scan_row["cbom_json"] else None,
            "findings": findings,
            "risk_by_ref": risk_by_ref,
        }


def update_scan_cbom(
    scan_id: str,
    cbom: dict[str, Any],
    db_path: str | Path | None = None,
) -> bool:
    """Update the cached CycloneDX CBOM JSON snapshot for a scan."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute(
            "UPDATE scans SET cbom_json = ? WHERE scan_id = ?",
            (json.dumps(cbom), scan_id),
        )
        return cur.rowcount > 0


def update_scan_risk(
    scan_id: str,
    *,
    mosca_x: float,
    mosca_y: float,
    mosca_z: float,
    business_criticality: str,
    risk_by_ref: dict[str, dict[str, Any]],
    db_path: str | Path | None = None,
) -> bool:
    """Save updated Mosca XYZ parameters and per-asset risk assessments."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE scans
            SET mosca_x = ?, mosca_y = ?, mosca_z = ?, business_criticality = ?
            WHERE scan_id = ?
            """,
            (mosca_x, mosca_y, mosca_z, business_criticality, scan_id),
        )
        if cur.rowcount == 0:
            return False
        for asset_ref, payload in risk_by_ref.items():
            conn.execute(
                "UPDATE assets SET risk_json = ? WHERE scan_id = ? AND asset_ref = ?",
                (json.dumps(payload), scan_id, asset_ref),
            )
        return True


def delete_scan(scan_id: str, db_path: str | Path | None = None) -> bool:
    """Delete a scan and cascade-delete its stored assets."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        return cur.rowcount > 0


if __name__ == "__main__":
    import tempfile

    base = Path(__file__).resolve().parent
    demo_dir = base / "demo_target"

    findings: list[NormalizedFinding] = []
    if demo_dir.exists():
        from dependency_scanner import scan_dependencies
        from normalizer import normalize_findings
        from source_scanner import scan_source_directory

        findings = normalize_findings(
            scan_source_directory(demo_dir) + scan_dependencies(demo_dir)
        )
    else:
        findings = [
            NormalizedFinding(
                id="SRC-RSA-2048",
                name="RSA-2048",
                asset_type="algorithm",
                purpose="digital-signature",
                scanner="source",
                detector="python-ast",
                confidence="HIGH",
                location="demo.py:1",
                library="pyca/cryptography",
                quantum_status="quantum-vulnerable",
                metadata={"asset_ref": "algorithm:demo12345678"},
            )
        ]

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "test_qcbom.db"
        meta = save_scan("scan-001", "demo_target.zip", "zip", findings, db_path=db)
        listed = list_scans(db_path=db)
        loaded = get_scan("scan-001", db_path=db)
        assert loaded is not None
        assert len(loaded["findings"]) == len(findings)
        update_scan_risk(
            "scan-001",
            mosca_x=7.0,
            mosca_y=3.0,
            mosca_z=9.0,
            business_criticality="critical",
            risk_by_ref={findings[0].metadata["asset_ref"]: {"priority": 92, "severity": "CRITICAL"}},
            db_path=db,
        )
        reloaded = get_scan("scan-001", db_path=db)
        assert reloaded is not None and reloaded["mosca_x"] == 7.0
        assert delete_scan("scan-001", db_path=db) is True
        assert get_scan("scan-001", db_path=db) is None

        print("Saved:", meta["scan_id"], "| total_assets:", meta["summary"]["total_assets"])
        print("List scans count:", len(listed))
        print("Round-trip findings:", len(loaded["findings"]))
        print("Linked assets persisted:", sum(1 for f in reloaded["findings"] if f.metadata.get("depends_on")))
        print("Update risk & cascade delete: OK")
