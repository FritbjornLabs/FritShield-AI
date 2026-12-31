"""
Local FritShield Certificate Authority + Host TLS certificate for the LAN-only
MobileMan gateway.

- CA:      `<tls_dir>/ca.key` (0600, Ed-free ECDSA P-256 for broad phone support) + `ca.crt`
- Server:  `<tls_dir>/server.key` (0600) + `server.crt`, SANs = hostname, hostname.local,
           localhost, 127.0.0.1 and every current LAN IPv4 address.

The server cert is re-issued automatically when the Host's LAN IPs change or it
nears expiry, so the phone keeps working fully offline (no public CA / internet).
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import socket
import ssl
import tempfile
from typing import Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_TLS_DIR = "/etc/sentinel-healer/tls"
CA_VALID_DAYS = 3650
SERVER_VALID_DAYS = 397  # stay within Apple's <=398-day TLS leaf limit
RENEW_BEFORE_DAYS = 30


def detect_lan_ipv4s() -> List[str]:
    """Returns non-loopback IPv4 addresses currently assigned to this host."""
    ips: List[str] = []
    try:
        import fcntl  # noqa: F401  (Linux only; fall back below)
    except Exception:
        pass
    try:
        for _idx, ifname in socket.if_nameindex():
            if ifname == "lo":
                continue
            try:
                import fcntl
                import struct

                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", ifname[:15].encode()))
                    ip = socket.inet_ntoa(packed[20:24])
                finally:
                    s.close()
                if ip and not ip.startswith("127.") and ip not in ips:
                    ips.append(ip)
            except OSError:
                continue
    except Exception:
        pass
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            s.close()
            if ip and not ip.startswith("127."):
                ips.append(ip)
        except OSError:
            pass
    return ips


def _write_private(path: str, data: bytes) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink path: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".priv.", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_public(path: str, data: bytes) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink path: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".pub.", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class LocalTLSAuthority:
    """Manages the offline FritShield LAN CA and the Host's TLS server certificate."""

    def __init__(self, tls_dir: str = DEFAULT_TLS_DIR, hostname: Optional[str] = None) -> None:
        self.tls_dir = tls_dir
        self.hostname = (hostname or socket.gethostname() or "fritshield-host").strip()
        self.ca_key_path = os.path.join(tls_dir, "ca.key")
        self.ca_crt_path = os.path.join(tls_dir, "ca.crt")
        self.srv_key_path = os.path.join(tls_dir, "server.key")
        self.srv_crt_path = os.path.join(tls_dir, "server.crt")

    # ----------------------------------------------------------------- CA
    def ensure_ca(self) -> Tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
        os.makedirs(self.tls_dir, mode=0o700, exist_ok=True)
        if os.path.isfile(self.ca_key_path) and os.path.isfile(self.ca_crt_path):
            if os.path.islink(self.ca_key_path) or os.path.islink(self.ca_crt_path):
                raise ValueError("Refusing symlinked CA key/cert")
            os.chmod(self.ca_key_path, 0o600)
            with open(self.ca_key_path, "rb") as fh:
                key = serialization.load_pem_private_key(fh.read(), password=None)
            with open(self.ca_crt_path, "rb") as fh:
                crt = x509.load_pem_x509_certificate(fh.read())
            return key, crt  # type: ignore[return-value]
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FritShield LAN"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"FritShield Local CA ({self.hostname})"),
        ])
        now = _now()
        crt = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=CA_VALID_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False, data_encipherment=False,
                    key_agreement=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        _write_private(self.ca_key_path, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        _write_public(self.ca_crt_path, crt.public_bytes(serialization.Encoding.PEM))
        return key, crt

    def ca_pem(self) -> bytes:
        self.ensure_ca()
        with open(self.ca_crt_path, "rb") as fh:
            return fh.read()

    def ca_der(self) -> bytes:
        return x509.load_pem_x509_certificate(self.ca_pem()).public_bytes(serialization.Encoding.DER)

    def ca_fingerprint(self) -> str:
        """SHA-256 fingerprint of the CA cert (DER), colon-separated uppercase hex (as phones display it)."""
        digest = hashlib.sha256(self.ca_der()).hexdigest().upper()
        return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))

    # ------------------------------------------------------------- server
    def desired_sans(self, extra_ips: Optional[List[str]] = None) -> Tuple[List[str], List[str]]:
        dns = sorted({self.hostname, f"{self.hostname}.local", "localhost"})
        ips = sorted({"127.0.0.1", *detect_lan_ipv4s(), *(extra_ips or [])})
        return dns, ips

    def _server_cert_ok(self, dns: List[str], ips: List[str]) -> bool:
        if not (os.path.isfile(self.srv_key_path) and os.path.isfile(self.srv_crt_path)):
            return False
        try:
            with open(self.srv_crt_path, "rb") as fh:
                crt = x509.load_pem_x509_certificate(fh.read())
            if crt.not_valid_after_utc - _now() < datetime.timedelta(days=RENEW_BEFORE_DAYS):
                return False
            san = crt.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            have_dns = set(san.get_values_for_type(x509.DNSName))
            have_ips = {str(i) for i in san.get_values_for_type(x509.IPAddress)}
            _ca_key, ca_crt = self.ensure_ca()
            if crt.issuer != ca_crt.subject:
                return False
            return set(dns) <= have_dns and set(ips) <= have_ips
        except Exception:
            return False

    def ensure_server_cert(self, extra_ips: Optional[List[str]] = None) -> Dict[str, object]:
        dns, ips = self.desired_sans(extra_ips)
        if self._server_cert_ok(dns, ips):
            return {"reissued": False, "dns": dns, "ips": ips}
        ca_key, ca_crt = self.ensure_ca()
        key = ec.generate_private_key(ec.SECP256R1())
        now = _now()
        sans: List[x509.GeneralName] = [x509.DNSName(d) for d in dns]
        sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
        crt = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FritShield LAN"),
                x509.NameAttribute(NameOID.COMMON_NAME, self.hostname),
            ]))
            .issuer_name(ca_crt.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=SERVER_VALID_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_encipherment=False, content_commitment=False,
                    data_encipherment=False, key_agreement=True, key_cert_sign=False, crl_sign=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
            )
            .sign(ca_key, hashes.SHA256())
        )
        _write_private(self.srv_key_path, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        _write_public(self.srv_crt_path, crt.public_bytes(serialization.Encoding.PEM))
        return {"reissued": True, "dns": dns, "ips": ips}

    def server_ssl_context(self) -> ssl.SSLContext:
        self.ensure_server_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.srv_crt_path, self.srv_key_path)
        return ctx

    def client_ssl_context(self) -> ssl.SSLContext:
        """Client context pinned to this local CA (used by nodes and tests)."""
        ctx = ssl.create_default_context(cafile=self.ca_crt_path)
        return ctx
