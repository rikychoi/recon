# recon

`recon`은 DNS·서브도메인 자산 탐색과 승인된 능동 취약점 점검을 하나의 보고서로 취합하는
Go 도구입니다. CLI와 loopback 웹 콘솔은 같은 검증·실행 계획을 사용합니다.

## 스캔 모드

- `passive`(기본): DNS, 메일 서버, 서브도메인, TLS SAN, dangling CNAME을 확인합니다.
  포트 스캔, nuclei, Metasploit, 명시적 API URL 요청은 수행하지 않습니다.
- `active`: passive 범위에 `nmap -sV`, nuclei, Metasploit `search` + `check`, EPSS/KEV
  보강과 노출된 HTML/JavaScript/OpenAPI JSON 기반 API 탐색을 추가합니다. 실제 exploit 실행
  경로와 NVD 보강은 제공하지 않습니다.

반드시 소유하거나 명시적으로 점검 권한을 받은 대상에서만 사용하세요. 공인 IP는
`-allow-public`을 명시해야 합니다.

## CLI

```bash
cd backend

# 저영향 자산 탐색 (기본 timeout 5분)
go run ./cmd/recon -domain example.com -mode passive

# 능동 점검 (기본 timeout 15분, nmap/nuclei/msfconsole 필요)
go run ./cmd/recon -domain example.com -mode active -allow-public

# 선택적 API 시드도 함께 탐색
go run ./cmd/recon -domain example.com -mode active -allow-public \
  -api-url https://api.example.com/v1/health \
  -api-url https://api.example.com/v1/status \
  -format json -output report.json
```

`-api-url`은 active에서만 사용할 수 있으며 최대 50회 반복할 수 있습니다. URL은 target과
같거나 그 서브도메인이어야 합니다. active는 노출된 웹 근거에서 API 후보와 문서를 자동으로
수집하며, 구체적인 GET 요청으로 관찰된 URL만 nuclei에 전달합니다. 외부 nuclei는 실행 시 DNS를 다시 해석할 수 있고 템플릿이
추가 요청을 만들 수 있으므로, 이 검증을 IP 고정으로 해석하면 안 됩니다.

기존 `-nmap`, `-portscan`, `-nuclei`, `-msf-search`, `-full`, `-enrich`, `-nvd`,
`-takeover`, `-include-info`는 한 릴리스 동안 deprecated 입력으로만 해석됩니다. 새 명령은
`-mode`를 사용하세요. `-msf`는 값과 관계없이 오류이며 exploit 대체 옵션은 없습니다.

## 로컬 웹 콘솔

```bash
cd backend
go run ./cmd/recon-web
```

브라우저에서 `http://127.0.0.1:8080`을 여세요. 서버는 IPv4 loopback에만 바인딩하며 listen
옵션이 없습니다. 작업은 메모리에만 저장되므로 프로세스를 재시작하면 이력과 결과가 사라집니다.
웹은 도구 설치나 `sudo`를 시도하지 않으며 active 도구가 빠졌으면 작업 생성을 거부합니다.
이때 응답은 누락된 각 도구의 수동 설치 안내를 함께 제공합니다.

웹 API는 `/api/v1/jobs` 아래에서 비동기 생성·목록·상태·SSE·취소·보고서 다운로드를 제공합니다.
상태 변경 요청은 세션의 CSRF 토큰과 JSON 본문이 필요합니다. 스캔 제한 시간은 웹 폼 또는
`timeout_seconds` 정수(1~3600초)로 지정할 수 있고, 생략하면 passive 300초, active 900초입니다.
완료 보고서는 JSON과 text 형식을 모두 제공합니다.

자세한 옵션과 운영 제약은 [backend/README.md](backend/README.md), 설계·기능 변경 기록은
[웹 콘솔 및 스캔 모드 계획](backend/docs/WEB_CONSOLE_AND_SCAN_MODES_PLAN.md)을 참고하세요.
