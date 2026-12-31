"""Generate a realistic sample repository (demo_target/ and demo_target.zip)
for testing Q-CBOM Phase 1 source-code and dependency scanning.

Includes:
- Python: RSA-2048 signing, ECDSA, SHA-256, AES-GCM, and ML-KEM-768
  (plus a docstring mentioning RSA-1024/MD5 to verify comments/docstrings are skipped).
- JavaScript: RSA signing, ECDH key exchange, and AES-256-GCM.
- Dependency manifests: requirements.txt and package.json mixing PQC,
  review-needed, legacy broken, and benign packages.
"""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

DEMO_FILES: dict[str, str] = {
    "app/auth_signer.py": '''"""Demo module covering RSA, ECDSA, AES-GCM, SHA-256, and ML-KEM-768.

Docstring note: legacy RSA-1024 and MD5 are mentioned here only as text
and must NOT be reported as active cryptographic findings by AST scanning.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import oqs


def create_rsa_signature(payload: bytes) -> bytes:
    """Sign a payload with RSA-2048 and SHA-256."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.sign(
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def create_ecdsa_signature(payload: bytes) -> bytes:
    """Sign a payload with ECDSA (SECP256R1)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key.sign(payload, ec.ECDSA(hashes.SHA256()))


def encrypt_session_blob(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """Encrypt data using AES-GCM."""
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, None)


def establish_pq_secret() -> tuple[bytes, bytes]:
    """Post-quantum key encapsulation using ML-KEM-768 (FIPS 203)."""
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret = kem.encap_secret(public_key)
    return ciphertext, shared_secret
''',
    "app/legacy_token.js": """// Legacy JS crypto demo (scanned via regex rules)
const crypto = require("crypto");

function signJwtPayload(data, privateKey) {
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(data);
  return signer.sign(privateKey, "base64");
}

function deriveSharedSecret(peerPublicKey) {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

function encryptCookie(key, iv, text) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
}

module.exports = { signJwtPayload, deriveSharedSecret, encryptCookie };
""",
    "requirements.txt": """# Python dependencies for Q-CBOM Phase 1 demo
requests==2.32.3
cryptography==44.0.0
pycrypto==2.6.1
liboqs-python==0.10.0
""",
    "package.json": """{
  "name": "qcbom-demo-target",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "react": "^18.3.1",
    "jsonwebtoken": "^9.0.2",
    "@noble/post-quantum": "^0.2.1"
  }
}
""",
}


def build_demo_target(base_dir: str | Path = ".") -> tuple[Path, Path]:
    """Create demo_target/ directory and demo_target.zip archive under base_dir."""
    base = Path(base_dir).resolve()
    target_dir = base / "demo_target"
    zip_path = base / "demo_target.zip"

    if target_dir.exists():
        shutil.rmtree(target_dir)
    if zip_path.exists():
        zip_path.unlink()

    for rel_path, content in DEMO_FILES.items():
        full_path = target_dir / rel_path
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_text(content, encoding="utf-8")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(target_dir.rglob("*")):
            if file_path.is_file():
                arcname = file_path.relative_to(base)
                zf.write(file_path, arcname=arcname)

    return target_dir, zip_path


def main() -> None:
    target_dir, zip_path = build_demo_target(Path(__file__).resolve().parent)
    print(f"Created directory: {target_dir}")
    print(f"Created archive:   {zip_path}")

    # Optional self-check when Phase 1 scanners are importable alongside this script
    try:
        from dependency_scanner import scan_dependencies
        from source_scanner import scan_source_directory
    except ImportError:
        return

    src_findings = scan_source_directory(target_dir)
    dep_findings = scan_dependencies(target_dir)

    print(f"\nSource findings ({len(src_findings)}):")
    for f in src_findings:
        print(
            f"  {f.detector:<11} | {f.quantum_status:<20} | "
            f"{f.purpose:<17} | {f.name:<14} | {f.location} | review={f.needs_human_review}"
        )

    print(f"\nDependency findings ({len(dep_findings)}):")
    for f in dep_findings:
        print(
            f"  {f.detector:<11} | {f.quantum_status:<20} | "
            f"{f.purpose:<17} | {f.name:<22} | {f.location} | review={f.needs_human_review}"
        )


if __name__ == "__main__":
    main()