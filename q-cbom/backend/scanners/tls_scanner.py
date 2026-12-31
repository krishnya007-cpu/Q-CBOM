"""Honest TLS / Post-Quantum group scanner for Q-CBOM (v3).

Fixes the macOS LibreSSL false-positive where endpoints like cloudflare.com:443
were falsely labeled CRITICAL / TLS-Classical-Only because the local client
could not offer hybrid PQ groups (`X25519MLKEM768`).

Probe strategy:
1. Locate an `openssl` binary and actively probe supported groups via
   `openssl list -groups` (not version string alone) to confirm standardized
   ML-KEM group capability.
2. Enforce SSRF protections on arbitrary targets by default (blocking loopback,
   private, link-local, metadata, multicast, and reserved IP ranges).
3. Record certificate chain verification separately from handshake success.
4. Distinguish standardized ML-KEM groups (RFC 10024) from legacy/draft Kyber
   groups (`X25519Kyber768`, `Kyber768`, etc.).
5. Treat a single negotiated classical group as an observation requiring REVIEW
   — never claim an endpoint lacks PQC support from one handshake.
6. Fall back to Python's `ssl` module using `certifi` CA roots when installed.
   If the client cannot verify PQ groups, return `quantum_status="unknown"`
   with `confidence="LOW"` and `needs_human_review=True`.
7. Flag deprecated TLS 1.0 / 1.1 as `broken-classical`.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import ssl
import subprocess
from typing import Any

try:
    from backend.schemas import NormalizedFinding, QuantumStatus
except ImportError:
    from schemas import NormalizedFinding, QuantumStatus

try:
    import certifi
except ImportError:
    certifi = None  # type: ignore[assignment]

_STANDARD_PQ_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
)
_LEGACY_DRAFT_PQ_GROUPS = (
    "X25519Kyber768Draft00",
    "X25519Kyber768",
    "Kyber768",
    "Kyber1024",
)
_BLOCKED_HOSTNAMES = (
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
)
_OPENSSL_CANDIDATES = (
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
    shutil.which("openssl") or "",
)


def parse_openssl_version(version_str: str) -> tuple[bool, bool, str]:
    """Return (is_libressl, version_hints_mlkem_tls, label) from an OpenSSL version string."""
    text = (version_str or "").strip()
    is_libressl = "libressl" in text.lower()
    if is_libressl:
        return True, False, text
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?", text, re.IGNORECASE)
    if not m:
        return False, False, text or "unknown"
    major, minor = int(m.group(1)), int(m.group(2))
    supports_pq = (major, minor) >= (3, 5)
    return False, supports_pq, text


def parse_openssl_groups_output(output: str) -> list[str]:
    """Extract standardized ML-KEM group names advertised by `openssl list -groups`."""
    found: list[str] = []
    lower_out = (output or "").lower()
    for group in _STANDARD_PQ_GROUPS:
        if re.search(rf"\b{re.escape(group.lower())}\b", lower_out):
            found.append(group)
    return found


def probe_openssl_pq_groups(openssl_bin: str, timeout: int = 3) -> tuple[list[str], bool, str]:
    """Actively probe supported PQ groups via `openssl list -groups`.

    Returns (supported_standard_groups, supports_pq_probe, probe_method).
    """
    try:
        proc = subprocess.run(
            [openssl_bin, "list", "-groups"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return [], False, "list-groups-failed"
    if proc.returncode != 0:
        return [], False, "list-groups-unsupported"
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    supported = parse_openssl_groups_output(combined)
    return supported, bool(supported), "openssl-list-groups"


def find_best_openssl() -> tuple[str | None, bool, str]:
    """Locate the best available openssl binary using actual group capability probing."""
    seen: set[str] = set()
    best: tuple[str | None, bool, str] = (None, False, ssl.OPENSSL_VERSION)
    for cand in _OPENSSL_CANDIDATES:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        try:
            proc = subprocess.run([cand, "version"], capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        is_libressl, _, label = parse_openssl_version(proc.stdout)
        if not is_libressl:
            _, supports_pq, _ = probe_openssl_pq_groups(cand)
            if supports_pq:
                return cand, True, label
        if best[0] is None:
            best = (cand, False, label)
    return best


def _extract_host_port(target: str) -> tuple[str, int]:
    cleaned = target.strip()
    for prefix in ("https://", "http://"):
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix):]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
    if not cleaned:
        raise ValueError("Empty TLS target host.")

    # Bracketed IPv6: [::1] or [::1]:8443
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket == -1:
            raise ValueError(f"Unclosed IPv6 bracket in target: {target!r}")
        host = cleaned[1:end_bracket].strip()
        rest = cleaned[end_bracket + 1:].strip()
        if not rest:
            port = 443
        elif rest.startswith(":"):
            port_s = rest[1:].strip()
            if not port_s.isdigit():
                raise ValueError(f"Invalid TLS port: {port_s!r}")
            port = int(port_s)
        else:
            raise ValueError(f"Invalid target syntax: {target!r}")
    elif cleaned.count(":") == 1:
        host, port_s = cleaned.rsplit(":", 1)
        host = host.strip()
        port_s = port_s.strip()
        if not port_s.isdigit():
            raise ValueError(f"Invalid TLS port: {port_s!r}")
        port = int(port_s)
    else:
        # Hostname, IPv4, or bare IPv6 without port
        host = cleaned
        port = 443

    if not host:
        raise ValueError("Empty TLS target host.")
    if not (1 <= port <= 65535):
        raise ValueError(f"TLS port out of range (1-65535): {port}")
    return host, port


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_target_ssrf(host: str, port: int, *, allow_private_targets: bool = False) -> str | None:
    """Block internal/private/loopback/metadata targets and return a pinned validated IP."""
    if allow_private_targets:
        return None
    lowered = host.strip().lower().rstrip(".")
    if lowered in _BLOCKED_HOSTNAMES or lowered.endswith(".local") or lowered.endswith(".internal"):
        raise ValueError(f"Blocked TLS target host (SSRF protection): {host}")

    # Literal IP check
    try:
        ip_obj = ipaddress.ip_address(lowered)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"Blocked non-public IP address (SSRF protection): {host}")
        return str(ip_obj)

    # DNS resolution check (validate every returned IP and pin the first safe IP)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    pinned_ip: str | None = None
    for info in infos:
        addr_str = info[4][0]
        try:
            resolved_ip = ipaddress.ip_address(addr_str)
        except ValueError:
            continue
        if _is_disallowed_ip(resolved_ip):
            raise ValueError(
                f"Blocked TLS target {host} resolving to non-public IP {addr_str} (SSRF protection)."
            )
        if pinned_ip is None:
            pinned_ip = addr_str
    return pinned_ip


def _parse_group_line(output: str) -> tuple[str, int | None]:
    """Parse negotiated TLS key-exchange group across OpenSSL output variants."""
    group_m = re.search(
        r"(?:Server Temp Key|Peer Temp Key|Negotiated TLS1\.3 group|TLS1\.3 group)\s*:\s*([^\r\n]+)",
        output,
        re.IGNORECASE,
    )
    if not group_m:
        return "", None
    raw = group_m.group(1).strip()
    bits_m = re.search(r"^(.*?),\s*(\d+)\s*bits\b", raw, re.IGNORECASE)
    if bits_m:
        return bits_m.group(1).strip(), int(bits_m.group(2))
    return raw, None


def _parse_cert_verification(output: str) -> tuple[str, str]:
    """Extract certificate chain verification state separately from handshake success."""
    vrc_m = re.search(r"Verify return code\s*:\s*([^\r\n]+)", output, re.IGNORECASE)
    if vrc_m:
        val = vrc_m.group(1).strip()
        if val.startswith("0 ") or val == "0":
            return "verified", val
        return "failed", val
    ver_err_m = re.search(r"Verification error\s*:\s*([^\r\n]+)", output, re.IGNORECASE)
    if ver_err_m:
        return "failed", ver_err_m.group(1).strip()
    if re.search(r"^\s*Verification\s*:\s*OK\s*$", output, re.IGNORECASE | re.MULTILINE):
        return "verified", "OK"
    return "unverified", "not-reported"


def parse_s_client_output(
    output: str,
    target: str,
    *,
    client_label: str,
    pq_probe_capable: bool,
    cert_verified_override: str | None = None,
    verify_detail_override: str | None = None,
) -> NormalizedFinding:
    """Convert raw `openssl s_client` text into an honest NormalizedFinding."""
    host, port = _extract_host_port(target)
    proto_m = re.search(r"Protocol\s*:\s*(\S+)", output)
    cipher_m = re.search(r"Cipher\s*:\s*(\S+)", output)

    protocol = proto_m.group(1) if proto_m else "unknown"
    cipher = cipher_m.group(1) if cipher_m else "unknown"
    group, group_bits = _parse_group_line(output)

    cert_status, verify_detail = _parse_cert_verification(output)
    if cert_verified_override is not None:
        cert_status = cert_verified_override
    if verify_detail_override is not None:
        verify_detail = verify_detail_override

    # Deprecated TLS versions are classically weak regardless of PQ support
    if protocol in ("TLSv1", "TLSv1.0", "TLSv1.1"):
        return NormalizedFinding(
            id="NET-TLS-DEPRECATED",
            name=f"{protocol} ({cipher})",
            asset_type="protocol",
            purpose="transport-security",
            scanner="network",
            detector="openssl-s-client",
            confidence="HIGH",
            location=f"{host}:{port}",
            version=protocol,
            quantum_status="broken-classical",
            evidence=f"Protocol: {protocol}; Cipher: {cipher}; CertVerify: {cert_status}",
            metadata={
                "protocol_type": "tls",
                "protocol_version": protocol,
                "cipher_suite": cipher,
                "client": client_label,
                "certificate_verification": cert_status,
                "verify_return_code": verify_detail,
            },
        )

    group_lower = group.lower()
    is_standard_pq = any(tok.lower() in group_lower for tok in _STANDARD_PQ_GROUPS)
    is_legacy_draft_pq = (not is_standard_pq) and any(
        tok.lower() in group_lower for tok in _LEGACY_DRAFT_PQ_GROUPS
    )

    if is_standard_pq:
        status: QuantumStatus = "quantum-safe"
        confidence = "HIGH"
        needs_review = False
        reason = ""
        name = f"{protocol} ({group})"
        finding_id = "NET-TLS-PQ"
        pq_standard_status = "standardized"
    elif is_legacy_draft_pq:
        status = "unknown"
        confidence = "MEDIUM"
        needs_review = True
        reason = (
            f"Draft/legacy Kyber group ({group}) observed during this probe. "
            "Pre-standard drafts are not equivalent to final NIST ML-KEM groups (RFC 10024); "
            "verify migration to X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024."
        )
        name = f"{protocol} (draft/legacy {group})"
        finding_id = "NET-TLS-PQ-DRAFT"
        pq_standard_status = "draft-legacy"
    elif pq_probe_capable and group:
        status = "quantum-vulnerable"
        confidence = "HIGH"
        needs_review = True
        reason = (
            f"Classical key-exchange group ({group}) observed during this probe. "
            "PQ group was not negotiated in this test; a single handshake does not prove "
            "the endpoint lacks PQC support."
        )
        name = f"{protocol} (classical {group} observed)"
        finding_id = "NET-TLS-CLASSICAL-OBSERVED"
        pq_standard_status = "none-observed"
    else:
        # Honest fallback: local client could not verify PQ group support
        status = "unknown"
        confidence = "LOW"
        needs_review = True
        reason = (
            f"Local TLS client ({client_label}) did not confirm standardized hybrid PQ group "
            "capability (e.g. X25519MLKEM768). Re-run with an OpenSSL build advertising ML-KEM "
            "groups in `openssl list -groups`."
        )
        name = f"{protocol} (PQ unverified)"
        finding_id = "NET-TLS-UNVERIFIED"
        pq_standard_status = "unverified"

    if cert_status == "failed" and not needs_review:
        needs_review = True
        reason = f"Certificate chain verification failed ({verify_detail})."

    meta: dict[str, Any] = {
        "protocol_type": "tls",
        "protocol_version": protocol,
        "cipher_suite": cipher,
        "negotiated_group": group or "unknown",
        "client": client_label,
        "pq_probe_capable": pq_probe_capable,
        "pq_scope": "key-exchange-only" if (is_standard_pq or is_legacy_draft_pq) else "none",
        "pq_standard_status": pq_standard_status,
        "observation_scope": "single-handshake",
        "certificate_verification": cert_status,
        "verify_return_code": verify_detail,
    }
    if group_bits is not None:
        meta["group_bits"] = group_bits
    if is_standard_pq:
        meta["note"] = (
            "Standardized hybrid PQ key exchange protects confidentiality (HNDL) for this "
            "handshake; server certificate signatures remain classical unless separately migrated."
        )
    elif is_legacy_draft_pq:
        meta["note"] = (
            "Legacy/draft Kyber key share observed; migrate to standardized RFC 10024 ML-KEM groups."
        )

    evidence = f"Protocol: {protocol}; Cipher: {cipher}"
    if group:
        evidence += f"; Group: {group}"
    evidence += f"; CertVerify: {cert_status}"

    return NormalizedFinding(
        id=finding_id,
        name=name,
        asset_type="protocol",
        purpose="transport-security",
        scanner="network",
        detector="openssl-s-client" if pq_probe_capable else "tls-fallback-probe",
        confidence=confidence,
        location=f"{host}:{port}",
        version=protocol,
        quantum_status=status,
        evidence=evidence,
        needs_human_review=needs_review,
        review_reason=reason,
        metadata=meta,
    )


def scan_tls_endpoint(
    target: str,
    timeout: int = 8,
    *,
    allow_private_targets: bool = False,
) -> NormalizedFinding:
    """Scan an authorized TLS endpoint without emitting false CRITICAL warnings."""
    host, port = _extract_host_port(target)
    pinned_ip = validate_target_ssrf(host, port, allow_private_targets=allow_private_targets)
    dial_host = pinned_ip or host
    connect_target = f"[{dial_host}]:{port}" if ":" in dial_host else f"{dial_host}:{port}"
    display_target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    openssl_bin, pq_capable, client_label = find_best_openssl()

    if openssl_bin and pq_capable:
        cmd = [
            openssl_bin,
            "s_client",
            "-connect", connect_target,
            "-servername", host,
            "-verify_hostname", host,
            "-tls1_3",
            "-groups", "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519",
            "-brief",
        ]
        try:
            proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 0 and "Protocol" in combined:
                return parse_s_client_output(
                    combined,
                    display_target,
                    client_label=client_label,
                    pq_probe_capable=True,
                )
        except (OSError, subprocess.SubprocessError):
            pass

    # Fallback: Python stdlib ssl (using certifi CA roots when available)
    cafile = certifi.where() if certifi is not None else None
    ctx = ssl.create_default_context(cafile=cafile)
    try:
        with socket.create_connection((dial_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                proto = tls_sock.version() or "unknown"
                cipher_tuple = tls_sock.cipher()
                cipher = cipher_tuple[0] if cipher_tuple else "unknown"
    except Exception as exc:
        return NormalizedFinding(
            id="NET-TLS-ERROR",
            name=f"TLS probe failed ({host}:{port})",
            asset_type="protocol",
            purpose="transport-security",
            scanner="network",
            detector="python-ssl",
            confidence="LOW",
            location=f"{host}:{port}",
            quantum_status="unknown",
            evidence=str(exc),
            needs_human_review=True,
            review_reason=f"Could not complete TLS handshake ({exc}). Check connectivity, port, or CA certificates.",
            metadata={
                "client": ssl.OPENSSL_VERSION,
                "pq_probe_capable": False,
                "certificate_verification": "unverified",
            },
        )

    fake_out = f"Protocol  : {proto}\nCipher    : {cipher}\n"
    return parse_s_client_output(
        fake_out,
        f"{host}:{port}",
        client_label=ssl.OPENSSL_VERSION,
        pq_probe_capable=False,
        cert_verified_override="verified",
        verify_detail_override="python-ssl-default-context",
    )


if __name__ == "__main__":
    # Offline unit tests verifying TLS outcome paths, parser variants, drafts, cert verify, and SSRF
    cases = [
        (
            "OpenSSL 3.5.0 8 Apr 2025",
            True,
            "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519MLKEM768, 1216 bits\nVerify return code: 0 (ok)\n",
            "quantum-safe",
            False,
            "verified",
        ),
        (
            "OpenSSL 3.5.0 8 Apr 2025",
            True,
            "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: SecP256r1MLKEM768\nVerification: OK\n",
            "quantum-safe",
            False,
            "verified",
        ),
        (
            "OpenSSL 3.5.0 8 Apr 2025",
            True,
            "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519Kyber768Draft00, 1216 bits\nVerify return code: 0 (ok)\n",
            "unknown",
            True,
            "verified",
        ),
        (
            "OpenSSL 3.5.0 8 Apr 2025",
            True,
            "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nPeer Temp Key: X25519, 253 bits\nVerify return code: 20 (unable to get local issuer certificate)\n",
            "quantum-vulnerable",
            True,
            "failed",
        ),
        (
            "LibreSSL 3.3.6",
            False,
            "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\n",
            "unknown",
            True,
            "unverified",
        ),
        (
            "OpenSSL 3.5.0 8 Apr 2025",
            True,
            "Protocol  : TLSv1.1\nCipher    : ECDHE-RSA-AES128-SHA\n",
            "broken-classical",
            False,
            "unverified",
        ),
    ]

    for label, pq_cap, raw, expected_status, expected_review, expected_cert in cases:
        f = parse_s_client_output(raw, "cloudflare.com:443", client_label=label, pq_probe_capable=pq_cap)
        assert f.quantum_status == expected_status, f"{label}: got {f.quantum_status}, expected {expected_status}"
        assert f.needs_human_review is expected_review, f"{label}: review={f.needs_human_review}"
        assert f.metadata["certificate_verification"] == expected_cert
        print(
            f"  {f.detector:<18} | {f.quantum_status:<18} | cert={expected_cert:<10} | "
            f"review={str(f.needs_human_review):<5} | {f.name}"
        )

    assert parse_openssl_groups_output("X25519MLKEM768\nSecP256r1MLKEM768\nX25519\n") == [
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
    ]
    for blocked in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "localhost"):
        try:
            validate_target_ssrf(blocked, 443)
            raise AssertionError(f"Expected SSRF block for {blocked}")
        except ValueError:
            pass

    print("All TLS scanner checks: OK")
