# SSL-VA

SSL/TLS Vulnerability Analyzer — 서버의 SSL/TLS 설정을 분석해 보안 취약점을 탐지하는 CLI 도구.

## 기능

| 분류 | 탐지 항목 |
|------|-----------|
| 프로토콜 | SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3 지원 여부 |
| 암호화 스위트 | NULL / EXPORT / 약한 cipher (RC4, DES, 3DES), Forward Secrecy |
| 인증서 | 만료, 자가 서명, 호스트명 불일치, SHA-1 서명, 체인 완결성 |
| 취약점 | POODLE, DROWN, BEAST, FREAK, CRIME, ROBOT, Heartbleed |

## 설치

```bash
pip install -r requirements.txt
```

Python 3.11+ 권장.

## 사용법

```bash
# CLI 컬러 출력 (기본)
python main.py scan example.com

# 포트 지정
python main.py scan example.com --port 8443

# JSON 저장
python main.py scan example.py --output json --outfile result.json

# HTML 리포트 저장
python main.py scan example.com --output html --outfile report.html
```

### 옵션

| 옵션 | 기본값 | 설명 |
|------|--------|------|
| `--port` | `443` | 대상 포트 |
| `--output` | `cli` | 출력 형식: `cli` / `json` / `html` |
| `--outfile` | — | 결과를 파일로 저장 (미지정 시 stdout) |

## 취약점 위험도

| 등급 | 해당 항목 |
|------|-----------|
| Critical | SSLv2/v3 활성화 (POODLE, DROWN), Heartbleed |
| High | TLS 1.0 활성화 (BEAST), EXPORT cipher (FREAK) |
| Medium | TLS 압축 활성화 (CRIME), RSA PKCS (ROBOT) |
| Low | Forward Secrecy 미지원, 인증서 체인 불완전 |

## 프로젝트 구조

```
ssl-va/
├── core/
│   ├── connector.py        # TLS 연결 및 프로토콜 열거
│   ├── cert_analyzer.py    # 인증서 분석
│   ├── protocol_scanner.py # 지원 프로토콜 버전 스캔
│   ├── cipher_scanner.py   # 암호화 스위트 스캔
│   └── vuln_checker.py     # 취약점 탐지
├── report/
│   ├── formatter.py        # CLI / JSON / HTML 포매터
│   └── templates/
│       └── report.html
├── main.py
└── requirements.txt
```

## 주의사항

- 반드시 **허가된 대상**에 대해서만 사용
- Heartbleed는 OpenSSL 버전 배너 확인이 불가한 경우 수동 검증 필요
- SSLv2/v3 연결 시도는 일부 Python 빌드에서 비활성화되어 있어 탐지가 제한될 수 있음
