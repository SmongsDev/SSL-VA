import ssl
import socket


WEAK_CIPHERS = ["RC4", "DES", "3DES", "EXPORT", "NULL", "anon", "MD5"]
FS_KEYWORDS = ["ECDHE", "DHE"]
EXPORT_PATTERNS = ["EXPORT", "EXP"]
NULL_PATTERNS = ["NULL", "eNULL"]


class CipherScanner:
    def scan(self, host: str, port: int) -> dict:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        all_ciphers = [c["name"] for c in ctx.get_ciphers()]

        null_ciphers = [c for c in all_ciphers if any(p in c for p in NULL_PATTERNS)]
        export_ciphers = [c for c in all_ciphers if any(p in c for p in EXPORT_PATTERNS)]
        weak_ciphers = [c for c in all_ciphers if any(w in c for w in WEAK_CIPHERS)]
        fs_ciphers = [c for c in all_ciphers if any(k in c for k in FS_KEYWORDS)]

        return {
            "supported_ciphers": all_ciphers,
            "null_ciphers": null_ciphers,
            "export_ciphers": export_ciphers,
            "weak_ciphers": weak_ciphers,
            "forward_secrecy_supported": len(fs_ciphers) > 0,
            "forward_secrecy_ciphers": fs_ciphers,
        }
