import ssl
import socket

try:
    import OpenSSL.SSL as openssl_ssl
    HAS_OPENSSL = True
except ImportError:
    HAS_OPENSSL = False


class ProtocolScanner:
    def scan(self, host: str, port: int) -> dict:
        results = {
            "sslv2": False,
            "sslv3": False,
            "tls10": False,
            "tls11": False,
            "tls12": False,
            "tls13": False,
            "deprecated_protocols": [],
            "compression_enabled": False,
        }

        results["sslv2"] = self._check_openssl_proto(host, port, "SSLv2_METHOD")
        results["sslv3"] = self._check_openssl_proto(host, port, "SSLv3_METHOD")

        tls_checks = [
            ("tls10", ssl.TLSVersion.TLSv1),
            ("tls11", ssl.TLSVersion.TLSv1_1),
            ("tls12", ssl.TLSVersion.TLSv1_2),
            ("tls13", ssl.TLSVersion.TLSv1_3),
        ]

        for key, version in tls_checks:
            results[key] = self._check_tls_version(host, port, version)

        results["compression_enabled"] = self._check_compression(host, port)

        deprecated = []
        if results["sslv2"]:
            deprecated.append("SSLv2")
        if results["sslv3"]:
            deprecated.append("SSLv3")
        if results["tls10"]:
            deprecated.append("TLSv1.0")
        if results["tls11"]:
            deprecated.append("TLSv1.1")
        results["deprecated_protocols"] = deprecated

        return results

    def _check_openssl_proto(self, host: str, port: int, method_name: str) -> bool:
        if not HAS_OPENSSL:
            return False
        method = getattr(openssl_ssl, method_name, None)
        if method is None:
            return False
        try:
            ctx = openssl_ssl.Context(method)
            raw_sock = socket.create_connection((host, port), timeout=5)
            conn = openssl_ssl.Connection(ctx, raw_sock)
            conn.set_connect_state()
            conn.do_handshake()
            conn.close()
            raw_sock.close()
            return True
        except Exception:
            return False

    def _check_tls_version(self, host: str, port: int, version: ssl.TLSVersion) -> bool:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            raw_sock = socket.create_connection((host, port), timeout=5)
            with ctx.wrap_socket(raw_sock, server_hostname=host):
                return True
        except Exception:
            return False

    def _check_compression(self, host: str, port: int) -> bool:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw_sock = socket.create_connection((host, port), timeout=5)
            with ctx.wrap_socket(raw_sock, server_hostname=host) as ssl_sock:
                return ssl_sock.compression() is not None
        except Exception:
            return False
