# recon backend

## 요구 사항

| 항목 | passive/api | active |
| --- | --- | --- |
| Go 1.25 이상 | 필수 | 필수 |
| `nmap` | 불필요 | 필수 (`-sV`) |
| `nuclei` | 불필요 | 필수 |
| `msfconsole` | 불필요 | 필수 (`search` + `check`) |

active는 필요한 도구가 하나라도 없으면 시작하지 않습니다. CLI는 대화형 터미널에서 `nmap`과 `nuclei` 설치를 제안할 수 있습니다. `msfconsole`은 직접 설치해야 합니다.

소유하거나 명시적으로 점검 권한을 받은 대상에서만 사용하세요. 공인 IP를 점검하려면 `-allow-public`이 필요합니다.

## CLI 사용법

이 디렉터리에서 실행합니다.

```bash
# 기본 passive
go run ./cmd/recon -domain 127.0.0.1

# API 목록만 (방법과 URL을 한 줄씩 출력)
go run ./cmd/recon -domain 127.0.0.1 -mode api -origin http://127.0.0.1:8081/

# active
go run ./cmd/recon -domain lab.example -mode active -timeout 15m

# API URL을 추가하고 JSON 보고서 저장
go run ./cmd/recon -domain example.com -mode active -allow-public \
  -api-url https://api.example.com/v1/health \
  -api-url https://api.example.com/v1/status \
  -format json-v2 -output report-v2.json
```

### 옵션

| 플래그 | 기본값 | 설명 |
| --- | --- | --- |
| `-domain` | 필수 | ASCII 호스트명 또는 IP |
| `-mode` | `passive` | `passive`, `api` 또는 `active` |
| `-origin` | 없음 | API 문서를 수집할 대상 루트 HTTP(S) URL. 지정하면 해당 origin만 수집 |
| `-api-url` | 없음 | active에서 확인할 절대 HTTP(S) URL. 대상 또는 그 서브도메인만 허용하며 최대 50회 반복 가능 |
| `-format` | `text` | 기존 보고서 `text`/`json` 또는 manifest와 artifact를 포함한 `json-v2` |
| `-output` | stdout | 보고서 파일 경로 |
| `-timeout` | passive/api `5m`, active `15m` | `1s` 이상 `1h` 이하 |
| `-allow-public` | `false` | 공인 IP 점검 허용 |

`-output`을 생략하면 선택한 형식의 보고서를 stdout에 출력합니다.

### 모드별 기능

| 기능 | api | passive | active |
| --- | --- | --- | --- |
| DNS·메일 서버·서브도메인 | - | O | O |
| TLS SAN | - | O | O |
| dangling CNAME 평가 | - | - | O |
| `nmap -sV` 서비스 식별 | - | - | O |
| nuclei 취약점 점검 | - | - | O |
| Metasploit `search`·`check` | - | - | O |
| EPSS·KEV 보강 | - | - | O |
| HTML·JavaScript·OpenAPI 기반 API 탐색 | O | O | O |

active는 exploit을 실행하지 않습니다. NVD 보강과 info 결과도 포함하지 않습니다.

## API 탐색

api, passive, active는 노출된 HTML, 정적 JavaScript, Swagger 2와 OpenAPI 3 JSON 문서에서 API 문서와 엔드포인트를 찾습니다. JavaScript는 실행하지 않습니다. YAML 문서는 보고서에 기록하지만 파싱하지 않습니다. passive와 api도 제한된 HTTP GET 요청을 수행합니다.

collector는 승인 origin의 루트 HTML, 그 문서의 `script src`, 명시적으로 연결된 spec 문서, 제한된 spec fallback과 같은 origin 안의 최대 3회 리다이렉트만 가져옵니다. 일반 anchor 링크는 추가 HTML 페이지로 따라가지 않습니다. 문서 URL이나 리다이렉트 대상이 API 경로와 겹칠 수 있습니다.

발견한 엔드포인트는 `candidate` 또는 `documented` 정적 근거이며, collector는 후보 확인만을 위한 추가 GET을 보내거나 발견 후보를 nuclei에 전달하지 않습니다. 정적으로 결정할 수 없는 템플릿·동적 표현식은 길이 제한과 query 값 redaction을 적용해 v2 artifact에 보존합니다.

`-api-url`은 같은 대상 또는 그 서브도메인의 절대 HTTP(S) URL이어야 합니다. 검증을 통과한 명시 URL은 discovery preflight GET 없이 별도 승인 assessment subject로 nuclei에 직접 전달되며, 그 origin은 문서 탐색에도 사용할 수 있습니다.

`-origin`은 경로·쿼리·fragment가 없는 HTTP(S) 루트 URL이며, 대상 또는 그 서브도메인만 허용합니다. 명시하면 해당 origin만 수집합니다. 생략한 api는 대상의 HTTP 80/HTTPS 443 루트를, passive는 대상과 발견한 서브도메인의 양쪽 루트를 최대 64개까지 수집합니다. 공인 origin에는 `-allow-public`이 필요합니다.

## Artifact 실행 모델

- `api`: `InterfaceArtifact`만 생성합니다.
- `passive`: `AssetArtifact → InterfaceArtifact`를 생성합니다.
- `active`: `AssetArtifact → ServiceArtifact → InterfaceArtifact → FindingArtifact → EnrichmentArtifact`를 결정적 순서로 구성합니다.
- service artifact가 완성된 뒤 interface와 assessment를 시작합니다. interface 출력은 assessment 입력이 아닙니다.
- 각 artifact는 producer, schema, 상태, 입력 참조, 경고, 시작/종료 시각과 자체 subject를 포함합니다.
- v1 성공 결과와 기본 CLI text/JSON은 호환 projection입니다. v2는 `not_requested`, `skipped_missing_input`, partial/canceled 상태를 구분하며 실패·취소 작업의 이미 생성된 artifact도 읽을 수 있습니다.

## 웹 콘솔

```bash
go run ./cmd/recon-web
```

브라우저에서 `http://127.0.0.1:8080` 또는 `http://localhost:8080`을 엽니다.

- `127.0.0.1:8080`에서만 실행됩니다. 인증, TLS, 원격 주소 바인딩을 지원하지 않습니다.
- 작업과 결과는 메모리에만 저장됩니다. 서버를 재시작하면 복구되지 않습니다.
- 기본값은 워커 1개, 대기 작업 20개, 종료 작업 100개, 보관 시간 24시간입니다.
- 제한 시간은 1~3600초입니다. 생략하면 passive/api는 300초, active는 900초입니다.
- active 실행은 능동 점검과 대상 권한 확인이 모두 필요합니다. 공인 대상 허용 요청도 권한 확인이 필요합니다.
- 웹 서버는 누락된 도구를 설치하지 않습니다. active 도구가 없으면 작업 생성을 거부하고 설치 안내를 표시합니다.
- 완료 보고서는 JSON과 text 형식으로 내려받을 수 있습니다.
- 작업 화면은 capability 상태와 부분 artifact를 표시하며 v2 artifact 보고서를 내려받을 수 있습니다.

### 주요 HTTP 경로

| 메서드 | 경로 | 용도 |
| --- | --- | --- |
| `GET` | `/api/v1/session` | CSRF 토큰 조회 |
| `POST` | `/api/v1/jobs` | 작업 생성 |
| `GET` | `/api/v1/jobs` | 작업 목록 조회 |
| `GET` | `/api/v1/jobs/{id}` | 작업 상태 조회 |
| `GET` | `/api/v1/jobs/{id}/events` | 진행 이벤트 스트림 |
| `GET` | `/api/v1/jobs/{id}/result?format=json\|text` | 완료 보고서 다운로드 |
| `POST` | `/api/v1/jobs/{id}/cancel` | 작업 취소 |
| `GET` | `/api/v2/jobs/{id}` | v2 실행 manifest와 capability 상태 |
| `GET` | `/api/v2/jobs/{id}/result` | 성공·실패·취소 작업의 사용 가능한 v2 실행 기록 |
| `GET` | `/api/v2/jobs/{id}/artifacts` | 사용 가능한 artifact bundle |
| `GET` | `/api/v2/jobs/{id}/artifacts/{assets\|services\|interfaces\|findings\|enrichment}` | 개별 artifact |

작업 생성과 취소 요청에는 `/api/v1/session`에서 받은 CSRF 토큰과 JSON 본문이 필요합니다.

## 이전 플래그 호환

이전 플래그는 다음 조합만 임시로 처리합니다.

- `-full=true`, 또는 `-nuclei=true -msf-search=true`와 `-nmap=true`·`-portscan=true` 중 하나 이상을 함께 지정하면 active로 처리합니다.
- 위 기능 플래그를 모두 끄면 passive로 처리합니다.
- 고정값 플래그는 `-enrich=true`, `-takeover=true`, `-nvd=false`, `-include-info=false`만 허용합니다.

일부 기능만 켠 조합과 다른 고정값은 거부됩니다. 이전 플래그는 `-mode`와 함께 사용할 수 없으며, `-msf`는 값과 관계없이 거부됩니다.

## 개발 검증

```bash
go build ./...
go vet ./...
go test ./... -count=1
go test ./... -race -count=1
```

이전 기능 변경 내용은 [docs/WEB_CONSOLE_AND_SCAN_MODES_PLAN.md](docs/WEB_CONSOLE_AND_SCAN_MODES_PLAN.md)에서 확인할 수 있습니다.
