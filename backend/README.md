# recon backend

CLI와 로컬 웹 콘솔이 `service.ScanRunner`와 `ScanPlanBuilder`를 공유합니다. 결과는 기존
`model.ScanResult`와 text/JSON formatter를 그대로 사용합니다.

## 요구 사항

| 항목 | passive | active |
| --- | --- | --- |
| Go 1.25+ | 필수 | 필수 |
| nmap | 불필요 | 필수 (`-sV`) |
| nuclei | 불필요 | 필수 |
| msfconsole | 불필요 | 필수 (`search` + `check`) |

active는 필요한 도구가 하나라도 없으면 시작하지 않습니다. CLI는 대화형 터미널에서 nmap과
nuclei 설치를 한 번 제안할 수 있지만, msfconsole은 수동 설치가 필요합니다. 웹 서버는 어떤
도구도 설치하지 않습니다.

## CLI 사용법

```bash
# 기본 passive
go run ./cmd/recon -domain 127.0.0.1

# active
go run ./cmd/recon -domain lab.example -mode active -timeout 15m

# API URL 반복 지정 및 JSON 파일 출력
go run ./cmd/recon -domain example.com -mode active -allow-public \
  -api-url https://api.example.com/v1/health \
  -api-url https://api.example.com/v1/users \
  -format json -output report.json
```

공개 옵션은 다음과 같습니다.

| 플래그 | 기본값 | 설명 |
| --- | --- | --- |
| `-domain` | 필수 | ASCII 호스트명 또는 IP |
| `-mode` | `passive` | `passive` 또는 `active` |
| `-api-url` | 없음 | active에서 사용할 절대 HTTP(S) URL, 최대 50회 반복 |
| `-format` | `text` | `text` 또는 `json` |
| `-output` | stdout | 보고서 파일 경로 |
| `-timeout` | passive `5m`, active `15m` | `1s` 이상 `1h` 이하 |
| `-allow-public` | `false` | 공인 IP 연결 명시 허용 |

passive는 DNS·메일 서버·서브도메인·TLS SAN·dangling CNAME을 확인합니다. active는 여기에
nmap 서비스 식별, nuclei, MSFSearch의 비침투 `check`, EPSS/KEV 보강을 더합니다. info 결과는
제외되고 takeover와 active 보강 정책은 고정입니다. NVD와 실제 exploit 실행 경로는 없습니다.

### Legacy 입력

`-nmap`, `-portscan`, `-nuclei`, `-msf-search`, `-full`, `-enrich`, `-nvd`, `-takeover`,
`-include-info`는 deprecated 경고와 함께 한 릴리스 동안만 변환됩니다. `-mode`와 함께 쓰면
사용법 오류입니다. 기존의 완전한 안전 조합은 active로, true 기능이 없는 조합은 passive로
변환됩니다. `-full`과 `-portscan`도 active에서는 nmap을 사용합니다. `-msf`는 `false`를
명시해도 오류이며 대체 exploit 기능은 없습니다.

## API URL 안전 경계

- absolute `http`/`https` URL만 허용하며 userinfo와 fragment를 거부합니다.
- 호스트는 target 또는 그 서브도메인이어야 하고 IP target은 정확히 일치해야 합니다.
- 제출 검증 때와 nuclei 실행 직전에 DNS를 다시 확인합니다.
- 해석된 IP 중 하나라도 공인이면 `-allow-public`이 필요합니다.
- redirect 추적 옵션은 nuclei에 추가하지 않습니다.

이 경계는 DNS pinning이 아닙니다. 외부 nuclei가 다시 DNS를 해석할 수 있고 선택한 템플릿이
입력 URL 외의 요청을 수행할 수 있으므로, 권한이 명확한 격리 대상에서 실행하세요.

## 웹 콘솔

```bash
go run ./cmd/recon-web
# http://127.0.0.1:8080 또는 http://localhost:8080
```

서버는 `127.0.0.1:8080`에만 바인딩합니다. 인증·TLS·원격 bind·프록시 배포는 지원하지 않습니다.
CSRF, Host/Origin 검사와 제한된 JSON 본문을 적용하지만 로컬 단일 사용자 도구라는 운영 경계를
바꾸지는 않습니다.

작업 관리 기본값:

- 워커 1개, 대기 20개
- 종료 작업 100개, TTL 24시간
- 작업별 이벤트 ring 256개, subscriber 16개
- 메모리 전용: 재시작 복구 없음

주요 경로:

- `GET /`, `GET /jobs/{id}`
- `GET /api/v1/session`
- `POST/GET /api/v1/jobs`
- `GET /api/v1/jobs/{id}`
- `GET /api/v1/jobs/{id}/events`
- `GET /api/v1/jobs/{id}/result?format=json|text`
- `POST /api/v1/jobs/{id}/cancel`

active 웹 요청은 `confirm_active`와 `confirm_authorized`가 모두 필요합니다. 공인 IP를 허용한
passive 요청도 `confirm_authorized`가 필요합니다. active 도구가 빠졌으면 `503`, 대기열이나
subscriber가 가득 차면 `429`를 반환합니다.

## 개발 검증

```bash
go test ./... -count=1
go test ./... -race -count=1
go vet ./...
```

설계와 승인된 기능 변경 기록은 [docs/WEB_CONSOLE_AND_SCAN_MODES_PLAN.md](docs/WEB_CONSOLE_AND_SCAN_MODES_PLAN.md)에 있습니다.
