import ssl
import socket
import OpenSSL.SSL
import OpenSSL.crypto


class SSLConnector:
    def connect(self, host: str, port: int) -> tuple[ssl.SSLSocket, socket.socket]:
        raw_sock = socket.create_connection((host, port), timeout=10)
        context = ssl.create_default_context()
        try:
            tls_sock = context.wrap_socket(raw_sock, server_hostname=host)
            return tls_sock, raw_sock
        except Exception as e:
            raw_sock.close()
            raise ConnectionError(f"TLS 연결 실패: {host}:{port} - {e}")

    def get_certificate(self, host: str, port: int) -> bytes:
        context = OpenSSL.SSL.Context(OpenSSL.SSL.TLS_CLIENT_METHOD)
        context.set_verify(OpenSSL.SSL.VERIFY_NONE, lambda *args: True)
        raw_sock = socket.create_connection((host, port), timeout=10)
        conn = OpenSSL.SSL.Connection(context, raw_sock)
        conn.set_tlsext_host_name(host.encode())
        conn.set_connect_state()
        conn.do_handshake()
        cert = conn.get_peer_certificate()
        conn.close()
        raw_sock.close()
        return OpenSSL.crypto.dump_certificate(OpenSSL.crypto.FILETYPE_PEM, cert)

    def get_supported_protocols(self, host: str, port: int) -> list[str]:
        protocols = [
            ("SSLv2", None),
            ("SSLv3", None),
            ("TLSv1", ssl.PROTOCOL_TLS_CLIENT),
            ("TLSv1.1", ssl.PROTOCOL_TLS_CLIENT),
            ("TLSv1.2", ssl.PROTOCOL_TLS_CLIENT),
            ("TLSv1.3", ssl.PROTOCOL_TLS_CLIENT),
        ]

        openssl_map = {
            "SSLv2": getattr(OpenSSL.SSL, "SSLv2_METHOD", None),
            "SSLv3": getattr(OpenSSL.SSL, "SSLv3_METHOD", None),
        }

        tls_version_map = {
            "TLSv1": ssl.TLSVersion.TLSv1,
            "TLSv1.1": ssl.TLSVersion.TLSv1_1,
            "TLSv1.2": ssl.TLSVersion.TLSv1_2,
            "TLSv1.3": ssl.TLSVersion.TLSv1_3,
        }

        supported = []

        for proto_name, _ in protocols:
            try:
                if proto_name in ("SSLv2", "SSLv3"):
                    method = openssl_map.get(proto_name)
                    if method is None:
                        continue
                    ctx = OpenSSL.SSL.Context(method)
                    raw_sock = socket.create_connection((host, port), timeout=5)
                    conn = OpenSSL.SSL.Connection(ctx, raw_sock)
                    conn.set_connect_state()
                    conn.do_handshake()
                    conn.close()
                    raw_sock.close()
                    supported.append(proto_name)
                else:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    tls_ver = tls_version_map[proto_name]
                    ctx.minimum_version = tls_ver
                    ctx.maximum_version = tls_ver
                    raw_sock = socket.create_connection((host, port), timeout=5)
                    with ctx.wrap_socket(raw_sock, server_hostname=host):
                        supported.append(proto_name)
            except Exception:
                pass

        return supported
