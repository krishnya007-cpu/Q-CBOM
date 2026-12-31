# Q-CBOM v3 — Post-Quantum Cryptography Readiness & Risk Scanner

Q-CBOM is a local-first Post-Quantum Cryptography (PQC) discovery, normalization, risk-prioritization, and CycloneDX 1.6 CBOM generation tool built with FastAPI, SQLite, React, Vite, and Tailwind CSS.

## Requirements
- **Python**: **3.11+** required for standard runtime (`requirements.txt`). Python 3.10 requires installing `tomli>=2.0.1` separately.
- **Node.js**: 18+ (run `npm ci` and `npm run build` inside `web/` on your development machine).
- **Optional tools**: OpenSSL with ML-KEM group support (`openssl list -groups`) for live PQ TLS probing; Syft CLI for live container image scanning.

## Local Setup & Run

Backend:
```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -r requirements-dev.txt
PYTHONPATH=. .venv/bin/python -m uvicorn backend.main:app --reload
```

Tests (**18/18 passing** — runs standalone or via `pytest`):
```bash
PYTHONPATH=. .venv/bin/python tests/test_qcbom.py
PYTHONPATH=. .venv/bin/python -m pytest tests/test_qcbom.py
```

Frontend (clean reproducible install & build):
```bash
cd web
npm ci
npm run build
npm run dev
```

## Architecture & Guarantees
- **Source Scanner (`backend/scanners/source_scanner.py`)**: Source-ordered single-pass Python AST visitor with scope-isolated variable tracking, reassignment & key-size invalidation, `ec.ECDSA()` duplicate suppression, and `X25519` without `.exchange()` kept as `unknown` / `REVIEW`.
- **Dependency Scanner (`backend/scanners/dependency_scanner.py`)**: Parses manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`) and lockfiles (`package-lock.json` v1/v2/v3, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.sum`). PQC-capable packages are labeled `capability-only` and routed to `REVIEW` rather than `SAFE`.
- **TLS Scanner (`backend/scanners/tls_scanner.py`)**: Probes actual supported groups via `openssl list -groups`, distinguishes standardized RFC 10024 ML-KEM groups from legacy/draft Kyber groups, records certificate chain verification separately, enforces SSRF blocking by default, and treats a single classical handshake as an observation (`REVIEW`).
- **Container / Syft Scanner (`backend/scanners/container_scanner.py`)**: Validates image references and blocks flag injection / local schemes / non-public registries; defensively validates Syft JSON and returns `parser_warnings`.
- **Normalizer (`backend/inventory/normalizer.py`)**: Recursive secret redaction preserving legitimate certificate fingerprints and labeled hash digests, directory-scoped dependency linking, and structured `observations[]` provenance without duplicating raw source code.
- **Risk Scorer (`backend/engine/risk_scorer.py`)**: Separates `detection_confidence`, `potential_severity`, and `assessment_status`; enforces `REVIEW` for unresolved-purpose or unknown-key-size findings; separates HNDL (`X + Y vs Z`) from signature-forgery timing (`Y vs Z`).
- **Recommender (`backend/engine/recommender.py`)**: Clarifies KEM → KDF → AEAD (`AES-256-GCM`) for RSA key transport, references standardized RFC 10024 hybrid TLS 1.3 groups with exact `X25519MLKEM768` key-share sizes (client `1,216 B`, server `1,120 B`, combined `2,336 B`), and avoids custom hybrid combiners.
- **CBOM Builder (`backend/engine/cbom_builder.py`)**: Uses centralized `APP_VERSION = "3.0.0"`, documents 4 cryptographic asset types plus software library components, validates `bom-ref` integrity, and reports honestly when official `bom-1.6.schema.json` is not present locally. Dedicated X.509 file scanning is future scope.
- **Frontend (`web/src/Dashboard.jsx`)**: Separates quantum-vulnerable, classical weakness, reduced margin, review/capability-only, and no-vuln-in-evidence cards; awaits clipboard confirmation; serializes rescore updates.

## Packaging & Security Notes
- **Clean repository archives**: Exclude `.venv/`, `backend/.venv/`, `web/node_modules/`, `web/dist/`, `backend/qcbom.db*`, `__MACOSX/`, `__pycache__/`, `*.pyc`, and `.DS_Store` before zipping or committing. Use `zip -r q-cbom-clean.zip . -x '*.venv*' '*node_modules*' 'web/dist/*' '*__MACOSX*' '*__pycache__*' '*.pyc' '*.DS_Store' '*.db*'` instead of Finder Compress.
- **Deployment scope**: Q-CBOM is a **local single-user prototype** (`auth_enabled: false` in `/health`). Do not expose publicly without adding authentication, per-user tenant separation, and rate limiting.
- **Official CycloneDX 1.6 schema validation**: Place the official `bom-1.6.schema.json` locally to enable full JSON Schema validation via `validate_cbom_against_schema()` and `test_qcbom.py`.
- **Verified frontend build (macOS dev machine)**: `npm ci` (0 vulnerabilities) + `npm run build` (`vite v8.4.5`, 17 modules, built in `80ms`).
