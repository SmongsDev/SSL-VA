# SSL-VA (SSL Vulnerability Analyzer) 프로젝트 계획

## 1. 개요

### SSL-VA란?
SSL-VA는 **SSL/TLS Vulnerability Analyzer**의 약자로, 서버의 SSL/TLS 설정을 분석하여 보안 취약점을 탐지하는 도구다.

대상 서버에 직접 연결해 프로토콜 협상을 시도하고, 지원되는 암호화 방식(cipher suite)과 프로토콜 버전을 열거한 뒤, 알려진 취약점 패턴과 대조해 위험도 보고서를 생성한다.

기존 유사 도구: testssl.sh, SSLyze, Qualys SSL Labs, Pentest-Tools SSL Scanner

---

## 2. 관련 학습 분야

| 분야 | 세부 내용 |
|------|-----------|
| **네트워크 보안** | TCP 소켓 통신, TLS 핸드셰이크 과정, MITM 공격 원리 |
| **암호학** | 대칭/비대칭 암호화, 인증서 체계(PKI), 해시 알고리즘 |
| **취약점 분석** | CVE 기반 알려진 취약점(Heartbleed, POODLE 등) 이해 |
| **보안 평가(VA/PT)** | 취약점 스캐닝 방법론, 위험도(CVSS) 산정 |
| **인증서/PKI** | X.509 인증서 구조, CA 체인 검증, SAN/CN 필드 |

---

## 3. 주요 탐지 항목

### 3-1. 프로토콜 버전 검사
- SSLv2 / SSLv3 활성화 여부 (폐기된 구버전, POODLE 취약)
- TLS 1.0 / TLS 1.1 활성화 여부 (deprecated)
- TLS 1.2 / TLS 1.3 지원 여부 (권장)

### 3-2. 암호화 스위트(Cipher Suite) 검사
- NULL 암호화 (암호화 없음)
- EXPORT 등급 암호화 (FREAK, DROWN 취약)
- RC4, DES, 3DES 등 취약 알고리즘
- Forward Secrecy(완전 순방향 비밀성) 지원 여부

### 3-3. 알려진 취약점 탐지
| 취약점 | 설명 |
|--------|------|
| **Heartbleed** (CVE-2014-0160) | OpenSSL 메모리 누수 취약점 |
| **POODLE** (CVE-2014-3566) | SSLv3 패딩 오라클 공격 |
| **BEAST** (CVE-2011-3389) | TLS 1.0 CBC 암호화 공격 |
| **ROBOT** (CVE-2017-17382) | RSA PKCS#1 v1.5 패딩 오라클 |
| **DROWN** (CVE-2016-0800) | SSLv2 크로스-프로토콜 공격 |
| **FREAK** (CVE-2015-0204) | EXPORT 암호화 다운그레이드 |
| **CRIME/BREACH** | TLS 압축 기반 공격 |

### 3-4. 인증서 검사
- 만료 여부 및 유효 기간
- 자가 서명(Self-signed) 인증서 여부
- CN/SAN과 호스트명 일치 여부
- 인증서 체인 완결성
- 서명 해시 알고리즘 (SHA-1 등 취약 여부)

---

## 4. 기술 스택 (예정)

| 구성 요소 | 후보 |
|-----------|------|
| 언어 | Python 3.11+ |
| TLS 연결 | `ssl` (표준), `OpenSSL` (pyOpenSSL), `sslyze` 라이브러리 |
| 소켓/네트워크 | `socket`, `asyncio` |
| 취약점 DB | CVE 기반 하드코딩 룰셋 |
| 보고서 출력 | JSON, HTML, CLI 테이블 |
| CLI | `argparse` or `click` |

---

## 5. 아키텍처

```
ssl-va/
├── core/
│   ├── connector.py       # TLS 핸드셰이크 및 소켓 연결
│   ├── protocol_scanner.py # 지원 프로토콜 버전 열거
│   ├── cipher_scanner.py  # 지원 암호화 스위트 열거
│   ├── vuln_checker.py    # 알려진 취약점 탐지
│   └── cert_analyzer.py   # 인증서 분석
├── report/
│   ├── formatter.py       # 결과 포매팅
│   └── templates/         # HTML 보고서 템플릿
├── main.py                # CLI 진입점
├── requirements.txt
└── Plan.md
```

---

## 6. 구현 단계

### Phase 1 — 기반 구축
- [ ] 프로젝트 환경 설정 (Python venv, requirements.txt)
- [ ] TCP 소켓 + TLS 연결 모듈 구현 (`connector.py`)
- [ ] 인증서 기본 정보 출력

### Phase 2 — 프로토콜 및 암호화 스캔
- [ ] 지원 TLS/SSL 버전 열거
- [ ] 지원 Cipher Suite 열거
- [ ] Forward Secrecy 지원 여부 판단

### Phase 3 — 취약점 탐지
- [ ] Heartbleed 탐지
- [ ] POODLE / BEAST / DROWN 탐지
- [ ] ROBOT / FREAK / CRIME 탐지

### Phase 4 — 보고서 생성
- [ ] CLI 컬러 출력 (위험도별 색상)
- [ ] JSON 보고서 export
- [ ] HTML 보고서 export

### Phase 5 — 고도화 (선택)
- [ ] 비동기 다중 호스트 스캔
- [ ] CVSS 점수 산정
- [ ] 커스텀 룰셋 지원

---

## 7. 위험도 분류 기준

| 등급 | 기준 |
|------|------|
| Critical | SSLv2/v3 활성화, Heartbleed, POODLE |
| High | TLS 1.0/1.1 활성화, NULL/EXPORT 암호화 |
| Medium | SHA-1 서명, RC4/DES 사용, 인증서 만료 임박 |
| Low | 인증서 체인 불완전, Forward Secrecy 미지원 |
| Info | 지원 프로토콜/암호화 목록 열거 결과 |

---

## 8. 참고 자료
- [testssl.sh](https://testssl.sh/) — bash 기반 오픈소스 SSL 테스터
- [SSLyze](https://github.com/nabla-c0d3/sslyze) — Python SSL 분석 라이브러리
- [Qualys SSL Labs](https://www.ssllabs.com/ssltest/) — 온라인 SSL 평가 기준
- [Pentest-Tools SSL Scanner](https://pentest-tools.com/network-vulnerability-scanning/ssl-tls-scanner)
- [Veracode SSL/TLS Vulnerabilities](https://www.veracode.com/security/ssl-tls-vulnerabilities/)
