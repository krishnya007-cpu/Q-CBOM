"""Demo module covering RSA, ECDSA, AES-GCM, SHA-256, and ML-KEM-768.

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
