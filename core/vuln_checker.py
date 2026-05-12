class VulnChecker:
    def check(self, host: str, port: int, protocol_results: dict, cipher_results: dict) -> list[dict]:
        results = []

        results.append({
            "name": "POODLE",
            "cve": "CVE-2014-3566",
            "severity": "Critical",
            "description": "SSLv3 패딩 오라클 공격. SSLv3 활성화 시 MITM 공격자가 암호화된 트래픽을 복호화할 수 있음.",
            "is_vulnerable": protocol_results.get("sslv3", False),
            "evidence": "SSLv3 활성화됨" if protocol_results.get("sslv3", False) else "SSLv3 비활성화됨",
        })

        results.append({
            "name": "DROWN",
            "cve": "CVE-2016-0800",
            "severity": "Critical",
            "description": "SSLv2 크로스-프로토콜 공격. SSLv2 활성화 시 RSA 키 복구 가능.",
            "is_vulnerable": protocol_results.get("sslv2", False),
            "evidence": "SSLv2 활성화됨" if protocol_results.get("sslv2", False) else "SSLv2 비활성화됨",
        })

        beast_tls10 = protocol_results.get("tls10", False)
        beast_cbc = any("CBC" in c for c in cipher_results.get("supported_ciphers", []))
        beast_vulnerable = beast_tls10 and beast_cbc
        results.append({
            "name": "BEAST",
            "cve": "CVE-2011-3389",
            "severity": "High",
            "description": "TLS 1.0 CBC 암호화 공격. TLS 1.0과 CBC 모드 암호화 조합 시 세션 복호화 가능.",
            "is_vulnerable": beast_vulnerable,
            "evidence": "TLS 1.0 활성화 + CBC 암호화 지원" if beast_vulnerable else "조건 미충족",
        })

        export_count = len(cipher_results.get("export_ciphers", []))
        freak_vulnerable = export_count > 0
        results.append({
            "name": "FREAK",
            "cve": "CVE-2015-0204",
            "severity": "High",
            "description": "EXPORT 등급 암호화 다운그레이드 공격. EXPORT 암호화 지원 시 512비트 RSA로 다운그레이드 가능.",
            "is_vulnerable": freak_vulnerable,
            "evidence": f"EXPORT 암호화 {export_count}개 지원" if freak_vulnerable else "EXPORT 암호화 없음",
        })

        crime_vulnerable = protocol_results.get("compression_enabled", False)
        results.append({
            "name": "CRIME",
            "cve": "CVE-2012-4929",
            "severity": "Medium",
            "description": "TLS 압축 기반 공격. TLS 압축 활성화 시 암호화된 요청에서 비밀 정보 추출 가능.",
            "is_vulnerable": crime_vulnerable,
            "evidence": "TLS 압축 활성화됨" if crime_vulnerable else "TLS 압축 비활성화됨",
        })

        robot_possible = any(
            "RSA" in c and "PKCS" not in c
            for c in cipher_results.get("supported_ciphers", [])
        )
        results.append({
            "name": "ROBOT",
            "cve": "CVE-2017-17382",
            "severity": "Medium",
            "description": "RSA PKCS#1 v1.5 패딩 오라클 공격. RSA 기반 키 교환 시 서버 응답 차이로 세션 키 복구 가능.",
            "is_vulnerable": False,
            "evidence": "possible" if robot_possible else "RSA 암호화 미사용",
        })

        results.append({
            "name": "Heartbleed",
            "cve": "CVE-2014-0160",
            "severity": "Critical",
            "description": "OpenSSL 메모리 누수 취약점. TLS heartbeat 확장을 악용해 서버 메모리에서 민감 정보 추출 가능.",
            "is_vulnerable": False,
            "evidence": "manual verification required",
        })

        return results
