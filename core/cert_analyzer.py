import socket
from datetime import datetime, timezone

import OpenSSL.SSL
import OpenSSL.crypto
from cryptography import x509
from cryptography.hazmat.backends import default_backend


class CertAnalyzer:
    def _get_chain_certs(self, host: str, port: int) -> list[OpenSSL.crypto.X509]:
        context = OpenSSL.SSL.Context(OpenSSL.SSL.TLS_CLIENT_METHOD)
        context.set_verify(OpenSSL.SSL.VERIFY_NONE, lambda *args: True)
        raw_sock = socket.create_connection((host, port), timeout=10)
        conn = OpenSSL.SSL.Connection(context, raw_sock)
        conn.set_tlsext_host_name(host.encode())
        conn.set_connect_state()
        while True:
            try:
                conn.do_handshake()
                break
            except OpenSSL.SSL.WantReadError:
                pass
        chain = conn.get_peer_cert_chain()
        conn.close()
        raw_sock.close()
        return chain or []

    def _match_hostname(self, host: str, pattern: str) -> bool:
        host = host.lower()
        pattern = pattern.lower()
        if pattern.startswith("*."):
            wildcard_base = pattern[2:]
            parts = host.split(".")
            if len(parts) >= 2:
                return ".".join(parts[1:]) == wildcard_base
            return False
        return host == pattern

    def _cert_not_before_after(self, cert):
        try:
            return cert.not_valid_before_utc, cert.not_valid_after_utc
        except AttributeError:
            nb = cert.not_valid_before.replace(tzinfo=timezone.utc)
            na = cert.not_valid_after.replace(tzinfo=timezone.utc)
            return nb, na

    def _x509name_str(self, name: OpenSSL.crypto.X509Name) -> str:
        return name.CN or "/".join(
            f"{k.decode()}={v.decode()}" for k, v in name.get_components()
            if v
        )

    def analyze(self, host: str, port: int) -> dict:
        chain_certs = self._get_chain_certs(host, port)

        if not chain_certs:
            raise ValueError(f"인증서 체인 없음: {host}:{port}")

        leaf_openssl = chain_certs[0]
        pem = OpenSSL.crypto.dump_certificate(OpenSSL.crypto.FILETYPE_PEM, leaf_openssl)
        cert = x509.load_pem_x509_certificate(pem, default_backend())

        not_before_dt, not_after_dt = self._cert_not_before_after(cert)
        now = datetime.now(timezone.utc)

        san = []
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for name in san_ext.value:
                if isinstance(name, x509.DNSName):
                    san.append(name.value)
        except x509.ExtensionNotFound:
            pass

        cn = leaf_openssl.get_subject().CN or ""

        hostname_match = any(self._match_hostname(host, n) for n in san)
        if not hostname_match and cn:
            hostname_match = self._match_hostname(host, cn)

        sig_algorithm = leaf_openssl.get_signature_algorithm().decode()

        chain = [
            {
                "subject": self._x509name_str(c.get_subject()),
                "issuer": self._x509name_str(c.get_issuer()),
            }
            for c in chain_certs
        ]

        return {
            "subject": self._x509name_str(leaf_openssl.get_subject()),
            "issuer": self._x509name_str(leaf_openssl.get_issuer()),
            "not_before": not_before_dt.isoformat(),
            "not_after": not_after_dt.isoformat(),
            "is_expired": now > not_after_dt,
            "days_until_expiry": (not_after_dt - now).days,
            "is_self_signed": cert.issuer == cert.subject,
            "san": san,
            "cn": cn,
            "hostname_match": hostname_match,
            "sig_algorithm": sig_algorithm,
            "is_sha1_sig": "sha1" in sig_algorithm.lower(),
            "chain": chain,
        }
