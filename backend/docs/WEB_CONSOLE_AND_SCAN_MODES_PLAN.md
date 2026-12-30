# 웹 콘솔, 스캔 프로필 및 composable artifact 설계

> **상태: P1-P3 및 독립 capability/artifact v2 구현 / 영속화·원격 다중 사용자 보류**
>
> 이 문서는 승인된 P1-P3 설계와 기능 변경의 구현 기록입니다. 현재 사용법은
> `backend/README.md`를 기준으로 하며, P4 항목만 향후 별도 승인 대상입니다.

현재 공개 모드는 `passive`(자산·API 문서), `api`(API 목록만), `active`(전체 점검)입니다.
아래의 두 모드 설명은 당시 설계 기록입니다. 현재 `passive`와 `api`도 제한된 문서 GET을 수행하며,
문서 수집용 `origin_url`/`-origin`을 지정하면 해당 루트 origin만 사용합니다. `api_urls`는
계속 active 평가 subject 전용입니다. 현재 동작과 사용법은 `backend/README.md`를 참고하세요.

## 1. 구현 상태와 변경 동기

P1-P3 구현 결과는 다음과 같습니다.

- `cmd/recon` CLI와 `cmd/recon-web` loopback 웹 콘솔을 제공합니다.
- `internal/handler/cli.go`는 공개·legacy 플래그를 `ScanRequest`로 변환하며 스캐너를 직접 조립하지 않습니다.
- `ScanRunner`만 자산, 서비스, 인터페이스, 취약점 평가, 보강 capability를 조합합니다.
- `internal/service/scanner.go`가 DNS, 서브도메인, 포트, 취약점 스캐너 인터페이스를 정의합니다.
- canonical 결과는 `RunRecord`와 독립 artifact bundle이며, `ScanResult`는 성공한 v1 소비자를 위한 projection입니다.
- `ScanRunner`, `ScanPlanBuilder`, `APIScanner`, 작업 관리자와 웹 핸들러가 구현되었습니다.

기능별 CLI 플래그가 늘어난 상태에서 API 경로 점검과 웹 콘솔을 각자 조립하면 실행 정책이
CLI와 웹 사이에서 달라질 수 있습니다. 따라서 먼저 `passive`/`active` 두 모드로 기능 선택을
단순화하고, 두 어댑터가 같은 요청·실행·계획 경계를 사용하도록 만드는 것을 목표로 합니다.

## 2. 목표와 비목표

### 목표

- 사용자가 선택하는 스캔 기능을 `passive` 또는 `active` 두 모드로 제한합니다.
- CLI와 웹 콘솔이 같은 `ScanRequest`, `ScanRunner`, `ScanPlanBuilder`를 사용합니다.
- active 모드에서 노출된 HTML·JavaScript·OpenAPI JSON 근거로 API 인벤토리를 만들되 발견한
  후보의 확인 요청을 추가하거나 nuclei로 승격하지 않습니다. 명시적으로 승인된 URL만 평가합니다.
- 웹 요청은 비동기 작업으로 실행하고 상태, 진행 상황, 취소, 결과 다운로드를 제공합니다.
- 현재 `ScanResult`와 text/JSON 보고서 흐름을 가능한 한 유지합니다.
- 기본 안전장치, 실행 상한, 취소 전파와 테스트 기준을 구현 전에 명시합니다.

### 비목표

- 이 문서 단계에서 Go 코드, CLI 동작, 결과 스키마 또는 의존성을 변경하지 않습니다.
- OpenAPI/Swagger는 노출된 JSON 문서만 제한적으로 수집하며 YAML은 기록만 하고 해석하지 않습니다.
- 원격 바인딩, 다중 사용자, 인증, TLS 종료, 영구 저장소를 제공하지 않습니다.
- Metasploit exploit 실행 경로를 새 모드나 웹에 노출하지 않습니다.
- 별도 SPA와 JavaScript 빌드 체인을 도입하지 않습니다.

## 3. 웹 구현 대안과 선택 근거

| 대안 | 의존성/빌드 | 실행 정책 공유 | 진행 표시·취소 | 운영 복잡도 | 판단 |
| --- | --- | --- | --- | --- | --- |
| Go 내장 서버 (`net/http`, `html/template`, `embed`) + 서버 렌더링 + SSE | 새 Go/JS 의존성 없음, 단일 바이너리 가능 | `ScanRunner`를 직접 호출 | SSE와 context 취소로 구현 가능 | 낮음 | **권장** |
| 별도 SPA + JSON API | Node/JS 의존성과 별도 빌드 필요 | API 경계에서는 공유 가능 | 풍부하지만 프런트 상태 관리 추가 | 높음 | P4 이후로 보류 |
| 웹 서버가 CLI 프로세스를 실행 | 표면상 단순 | 플래그 직렬화와 출력 파싱으로 정책 중복 | 취소·진행·오류 매핑이 취약 | 중간 이상 | **거부** |

권장안은 Go 표준 라이브러리만 사용합니다. 웹에서 CLI를 shell-out하는 방식은 CLI가 웹의
하위 API가 되어 정책이 중복되고, 구조화되지 않은 진행 출력과 프로세스 생명주기를 다시
해석해야 하므로 채택하지 않습니다. CLI와 웹은 서로를 호출하지 않는 동등한 어댑터입니다.

## 4. 구현 아키텍처와 데이터 흐름

현재 구조는 다음과 같습니다.

```text
cmd/recon ───────> CLI handler ──┐
                                 ├─> service.ScanRunner
cmd/recon-web ───> Web handler ──┘          │
                                            v
                                  service.ScanPlanBuilder
                                            │
                                            v
                      assets -> services -> interfaces -> assessment -> enrichment
                          │          │             │             │            │
                          v          v             v             v            v
                     independent self-describing immutable artifacts + manifest
                                            │
                              ┌─────────────┴─────────────┐
                              v                           v
                    v1 ScanResult projection       v2 artifact export
```

공유 경계의 원칙은 다음과 같습니다.

1. CLI와 웹은 입력 검증·표현 변환만 담당하고 동일한 `ScanRequest`를 만듭니다.
2. `ScanRunner`가 timeout/cancel/progress 생명주기를 소유합니다.
3. `ScanPlanBuilder`만 모드에서 실제 스캐너 구성을 결정합니다. 어댑터가 스캐너를 직접
   선택하지 않습니다.
4. producer capability는 뒤 단계 패키지나 구현을 호출하지 않으며 runner만 handoff를 소유합니다.
5. service artifact 완성 전에는 interface와 assessment를 시작하지 않습니다. interface artifact는 assessment 입력이 아닙니다.
6. 기존 `ScanResult`와 text/JSON은 artifact의 v1 projection이며 `json-v2`와 `/api/v2`가 canonical 계약을 노출합니다.
6. CLI와 웹은 서로를 실행하지 않고, 스캔 정책을 복제하지 않습니다.

### 공유 선언

구현된 핵심 경계는 다음과 같습니다.

```go
type ScanMode string // "passive" | "active"

type ScanRequest struct {
    Target      string
    Mode        ScanMode
    APIURLs     []string
    AllowPublic bool
    Timeout     time.Duration
}

type ProgressEvent struct {
    Sequence uint64
    Time     time.Time
    Phase    string
    Level    string
    Message  string
}

type ProgressSink interface {
    Publish(ProgressEvent)
}

type ScanRunner interface {
    Validate(context.Context, ScanRequest) error
    Run(context.Context, ScanRequest, ProgressSink) (ScanOutcome, error)
}

type APIScanner interface {
    ScanURLs(context.Context, []string) ([]model.Vulnerability, error)
}
```

`format`, `output`, `timeout`, 공인 대상 허용은 스캐너 기능 선택과 섞지 않는 직교 제어입니다.
`format`/`output`은 어댑터의 결과 표현에, `timeout`은 실행 context에, `allow_public`은 공인 IP
가드에 적용합니다. `ScanRequest`의 최종 필드와 오류 계약은 P1-P3에서 확정되었습니다.

나머지 기능 토글은 공개 기능 선택으로 남기지 않았습니다. `takeover`와 active의 EPSS/KEV
보강은 활성화하고, NVD 보강은 비활성화하며, info 결과는 제외하는 고정 정책을
`ScanPlanBuilder`가 적용합니다. 호환 기간에는 승인된 규칙에 따라 legacy 값을 번역합니다.

### 구현 파일과 책임

| 경로 | 책임 | 현재 상태 |
| --- | --- | --- |
| `internal/service/scan.go` | `ScanMode`, `ScanRequest`, `ScanRunner`, 진행 이벤트 경계 | 구현 |
| `internal/service/scanplan.go` | 모드별 고정 스캐너 계획 생성과 검증 | 구현 |
| `internal/service/job.go` | 큐, 상태, 취소, 결과/오류, 이벤트 구독 관리 | 구현 |
| `internal/service/nuclei_api.go` | 명시적 HTTP(S) API URL을 처리하는 `APIScanner` | 구현 |
| `internal/handler/web.go` | 화면과 `/api/v1` HTTP 어댑터 | 구현 |
| `internal/handler/templates/`, `internal/handler/static/` | `embed` 대상 서버 렌더링 자산 | 구현 |
| `cmd/recon-web/main.go` | loopback 전용 웹 프로세스 진입점 | 구현 |

기존 scanner 구현은 typed capability 내부에서 재사용하지만 기존 interleaved `Orchestrator.Run`은 기본 runner의 조합 경로가 아닙니다.

## 5. 스캔 모드와 API 점검 계약

### `passive` (기본)

`passive`는 저영향 자산 탐색 모드입니다. DNS 레코드, 서브도메인과 현재
TLS 인증서 SAN 탐색을 공인 IP 가드 아래 수행하고 `AssetArtifact`만 만듭니다. DNS 질의와 허용된 대상에 대한 TLS
handshake가 발생할 수 있으므로 **완전한 비접촉(contactless) 모드가 아닙니다.**

다음은 수행하지 않습니다.

- 포트 스캔
- nuclei 실행
- MSFSearch 실행
- 명시적 API URL에 대한 HTTP 요청

### `active`

`active`는 passive 전체에 다음 항목만 추가합니다.

- `nmap -sV`
- nuclei 취약점 점검
- 제품별 Metasploit 모듈 검색과 `check`만 수행하는 `MSFSearch`
- 노출된 HTML·JavaScript·OpenAPI JSON의 제한된 API 근거 탐색
- 별도로 검증·승인한 명시 URL subject에 대한 `APIScanner`/nuclei 점검

실제 exploit을 실행할 수 있었던 `MetasploitScanner` 구현과 production 경로는 제거했습니다. 웹에서는
`confirm_active`와 `confirm_authorized`가 모두 참이어야 active 작업을 생성합니다.

### API 근거 탐색

- 입력은 선택적인 반복 가능 **명시적 절대 HTTP(S) URL/경로 시드**를 받습니다.
- API URL은 active 모드에서만 허용합니다. passive와 함께 입력하면 검증 오류로 거부합니다.
- 승인 origin 루트 HTML, 그 문서의 `script src`, 명시적 spec 참조와 bounded spec fallback만 수집합니다. endpoint로 뒤늦게 판명될 수 있는 일반 anchor는 따라가지 않습니다.
- Swagger 2와 OpenAPI 3.0/3.1 JSON을 해석하며 YAML은 unsupported로 기록합니다.
- collector는 후보 endpoint 확인만을 위한 추가 요청을 보내지 않습니다. 문서 수집이나 같은 origin의 제한된 리다이렉트가 후보 URL과 겹칠 수 있습니다. 정적으로 알려진 모든 method를 보존하고 미해결 template/dynamic 표현식은 bounded/redacted evidence로 기록합니다.
- 발견 endpoint는 nuclei로 넘기지 않습니다. 명시 URL만 discovery preflight 없이 별도 assessment 입력이 됩니다.
- URL의 호스트는 대상과 같거나 같은 대상의 서브도메인이어야 합니다.
- userinfo(`user:pass@host`)와 fragment(`#...`)가 있는 URL은 거부합니다.
- URL이 해석한 IP에도 기존 공인 IP 가드를 적용합니다. 공인 대상은 `allow_public`과 권한 확인이
  모두 있어야 합니다.
- 수집 redirect는 같은 승인 origin에서 최대 3회 수동 검증합니다. DNS 주소 클래스는 매 요청 전
  재확인하고 검증된 IP로 연결하되 Host/TLS SNI는 유지합니다. nuclei 실행 직전에도 다시
  검증하지만 외부 nuclei 자체의 DNS pinning은 주장하지 않습니다.

### 공개 실행 입력의 직교성

| 제어 | 의미 | 기능 선택 여부 |
| --- | --- | --- |
| `target` | 기준 도메인/대상 | 아니요 |
| `mode` | `passive` 또는 `active` | **유일한 기능 선택** |
| `api_urls` | active에서 점검할 명시적 URL | 아니요 |
| `format`/`output` | 결과 표현과 저장 위치 | 아니요 |
| `timeout` | 실행 제한 시간 | 아니요 |
| `allow_public` | 공인 IP 실행의 명시적 허용 | 아니요 |

## 6. 비동기 작업 상태와 실행 기본값

### 상태 전이

```text
queued ──> running ──> succeeded
  │           │
  │           ├──────> failed
  │           │
  └───────────┴──────> canceled
```

- 취소는 멱등적입니다. `queued` 또는 `running` 작업의 취소와 이미 `canceled`인 작업의
  재취소는 같은 성공 결과를 반환합니다.
- `succeeded`, `failed`, `canceled`는 불변인 종료 상태입니다.
- `JobManager`가 큐, 상태 전이, cancel 함수, 결과, 오류를 단독 소유합니다.
- `succeeded`/`failed` 작업의 취소처럼 상태와 충돌하는 요청은 `409 Conflict`로 응답합니다.
- 작업 context 취소는 nmap, nuclei, msfconsole 등 모든 자식 프로세스까지 전달되어야 합니다.

### 진행 이벤트와 복구

- SSE 구독자별 채널은 크기가 제한되고 발행자는 느린 구독자 때문에 블로킹되지 않습니다.
- 최근 이벤트는 크기가 제한된 ring buffer에 보관합니다.
- 클라이언트가 `Last-Event-ID`로 재연결하면 보관 범위 안의 이벤트를 재전송합니다.
- buffer보다 오래된 이벤트를 놓친 경우 `GET /api/v1/jobs/{id}` polling으로 현재 상태를
  복구합니다. SSE는 상태 저장의 유일한 근거가 아닙니다.

### 운영 기본값

다음 값으로 구현했습니다.

| 항목 | 기본값 | 결과 |
| --- | --- | --- |
| listen 주소 | `127.0.0.1:8080` | loopback에서만 접근 가능 |
| 저장소 | 메모리 전용 | 프로세스 재시작 시 작업·결과·이벤트 이력 소실 |
| 동시 실행 작업 | 1 | 외부 도구 자원 경합 제한 |
| 대기열 크기 | 20 | 초과 요청은 `429 Too Many Requests` |
| 종료 작업 보관 | 최근 100개 | 오래된 항목부터 제거 |
| 종료 작업 TTL | 24시간 | 만료 후 목록·결과에서 제거 |
| passive timeout | 5분 | 초과 시 context 취소 |
| active timeout | 15분 | 초과 시 context 취소 |

웹의 `timeout_seconds`가 생략되거나 JSON `null`이면 위 기본값을 적용합니다. 명시값은
1~3600초 정수만 허용하고 `ScanRequest.Timeout`으로 변환합니다.

영구 저장과 재시작 복구는 P4 결정 전까지 제공하지 않습니다.

## 7. 웹 화면과 HTTP 경로

### 화면

- `/`: 새 스캔 폼과 최근 작업 목록
- `/jobs/{id}`: 상태, 진행 이벤트, 취소 버튼, 완료 결과
- 보고서 다운로드: 완료된 작업의 text 또는 JSON 결과

서버 렌더링 HTML은 `html/template`의 자동 escaping을 사용하고 정적 자산은 `embed`로
바이너리에 포함합니다.

### API

아래 `/api/v1`은 구현된 로컬 API입니다.

| 메서드/경로 | 용도 | 주요 응답 |
| --- | --- | --- |
| `POST /api/v1/jobs` | 작업 생성 | `202 Accepted`, `422`, `429`, `503` |
| `GET /api/v1/jobs` | 최근 작업 조회 | `200 OK` |
| `GET /api/v1/jobs/{id}` | 상태·요약 조회 | `200 OK`, `404` |
| `GET /api/v1/jobs/{id}/events` | SSE 진행 구독 | `200 OK`, `404` |
| `GET /api/v1/jobs/{id}/result?format=json\|text` | 완료 보고서 다운로드 | `200 OK`, `404`, `409` |
| `POST /api/v1/jobs/{id}/cancel` | 작업 취소 | `200 OK`, `404`, `409` |

`/api/v1`은 성공 작업의 기존 `ScanResult` projection을 유지합니다. 다음 additive v2 read API는
manifest와 독립 artifact를 제공하며 실패·취소 작업도 이미 완료되거나 부분 생성된 artifact를 읽을 수 있습니다.

| 메서드/경로 | 용도 | 주요 응답 |
| --- | --- | --- |
| `GET /api/v2/jobs/{id}` | capability manifest/status | `200 OK`, `404`, `409` |
| `GET /api/v2/jobs/{id}/result` | 전체 `RunRecord` | `200 OK`, `404`, `409` |
| `GET /api/v2/jobs/{id}/artifacts` | artifact bundle | `200 OK`, `404`, `409` |
| `GET /api/v2/jobs/{id}/artifacts/{kind}` | 개별 partial/complete artifact | `200 OK`, `404`, `409` |

생성 요청은 JSON만 받습니다.

```json
{
  "target": "example.com",
  "mode": "active",
  "api_urls": ["https://api.example.com/v1/health"],
  "timeout_seconds": 900,
  "allow_public": true,
  "confirm_active": true,
  "confirm_authorized": true
}
```

- `202`: 유효한 요청이 큐에 등록됨
- `404`: 작업이 없거나 TTL/보관 상한으로 제거됨
- `409`: 현재 작업 상태와 요청이 충돌함
- `422`: target/mode/API URL/확인 값이 유효하지 않음
- `429`: 대기열 상한 초과
- `503`: active 필수 도구가 누락됨(도구별 수동 설치 안내 포함)

오류 응답은 `{error:{code,message,fields?}}`이며 목록은 `limit`(기본 20, 최대 100)을 사용합니다.
SSE 이벤트와 다운로드 헤더는 위 API 계약에 따라 구현되었습니다.

## 8. 안전 규칙

- 1단계 웹 서버는 `127.0.0.1`에만 바인딩합니다. 원격 bind 설정을 제공하지 않습니다.
- 인증, TLS, 프록시 뒤 배포와 다중 사용자는 P4 이전에는 지원하지 않습니다.
- 상태 변경 API는 JSON만 허용하고 열린 CORS를 제공하지 않습니다.
- `Host`/`Origin`을 검증하고 CSRF 토큰을 사용합니다.
- HTML은 `html/template`로 escape하며 진행 메시지와 도구 출력도 신뢰하지 않습니다.
- target과 API URL을 엄격히 검증하고, 공인 대상은 `allow_public`과 권한 확인이 모두 필요합니다.
- active 웹 제출에는 active 실행 확인과 대상 점검 권한 확인이 모두 필요합니다.
- 어떠한 모드나 API에도 exploit 경로를 두지 않습니다.
- 외부 명령은 `exec.CommandContext`와 분리된 argv로만 실행합니다. shell command 문자열을
  조립하지 않습니다.
- 웹은 외부 도구를 자동 설치하지 않고 `sudo`를 사용하지 않습니다. 누락된 도구는 도구명과
  수동 설치 안내를 포함한 명시적 사전 점검 오류로 보고합니다.
- 동시 실행, 큐, 이벤트 buffer, 결과 보관, 요청 본문 크기와 timeout을 제한합니다.
- 취소와 timeout은 모든 자식 프로세스와 세션 정리 경로에 전파합니다.

구현 전 별도 보안 리뷰를 권장합니다. 이 문서 작업에서는 사용자가 보안 리뷰를 요청하지
않았으므로 보안 리뷰는 실행하지 않았습니다.

## 9. 단계별 로드맵과 승인 게이트

| 단계 | 내용 | 승인/완료 조건 |
| --- | --- | --- |
| P0 | 이 계획 문서와 README 링크 추가 | 완료 |
| P1 | 공유 `ScanRunner`/`ScanPlanBuilder` 추출 | 완료 |
| P2 | passive/active, API URL, exploit 경로 제거 구현 | 승인·완료 |
| P3 | 웹/작업 관리자/SSE/취소/다운로드 구현 | 승인·완료 |
| P4 | 필요할 때만 영속화, 원격 다중 사용자 인증/TLS, SPA 검토 | 각각 별도 설계와 승인 |

P1-P3의 최종 계약과 아래 여섯 기능 변경은 구현 전에 사용자 승인을 받았습니다. 이후 변경은
현재 공개 계약을 기준으로 다시 호환성과 영향을 검토합니다.

## 10. 구현 승인 기준

- CLI와 웹이 같은 `ScanRequest`, `ScanRunner`, `ScanPlanBuilder`와 스캔 계획을 사용합니다.
- 웹이 CLI를 실행하거나 CLI 출력을 파싱하지 않습니다.
- passive가 포트, nuclei, MSF, API HTTP 능동 점검을 수행하지 않습니다.
- active가 정확히 passive + `nmap -sV` + 제한된 API 근거 탐색 + nuclei + MSFSearch `check`
  수행합니다.
- production 진입점에서 exploit 실행이 불가능합니다.
- 웹은 loopback 전용이며 새 Go/JS 의존성이 없습니다.
- 큐와 모든 구독/보관 구조가 제한되고 cancel/timeout이 자식 프로세스에 도달합니다.
- `httptest`, 작업 상태 전이, 큐 상한, TTL/보관 상한, 취소, SSE 재연결, HTML escaping,
  Origin/CSRF, URL 검증, 공인 IP 가드, 보고서 다운로드 테스트를 포함합니다.
- `go test ./... -race`가 통과합니다.

## 11. 승인·구현된 기능 변경 기록

다음 여섯 항목은 모두 공개 후 승인되어 P1-P3에서 구현되었습니다. 아래 원문은 변경 근거와
되돌리기 방법을 보존하기 위한 기록입니다.

### 변경 1: CLI 상세 기능 플래그를 passive/active 모드로 단순화

```text
WHAT     : -portscan/-nmap/-nuclei/-msf-search/-full 등 기능 선택을 -mode passive|active 하나로 대체하고 passive를 기본값으로 제안한다. -takeover/-enrich/-nvd/-include-info도 공개 선택에서 제거해 계획의 고정 정책을 따르게 하며, -format/-output/-timeout/-allow-public은 직교 옵션으로 유지한다.
BEFORE   : 예: `recon -domain example.com -nmap -nuclei -msf-search`처럼 사용자가 스캐너 조합을 선택한다. `-full`만 지정하면 현재는 내장 TCP 포트 스캐너+nuclei+MSFSearch를 사용하고, takeover/enrich는 기본 활성, NVD/include-info는 기본 비활성이나 각각 플래그로 바꿀 수 있다.
AFTER    : 같은 능동 점검 의도는 예: `recon -domain example.com -mode active`로 표현하고 항상 nmap -sV+nuclei+MSFSearch check를 사용한다. 기본 `passive`는 저영향 자산 탐색만 수행한다. takeover와 EPSS/KEV 보강은 고정 활성, NVD 보강은 고정 비활성, info 결과는 고정 제외한다. 기존 상세 플래그는 한 릴리스 동안 deprecated 호환 입력으로 받고 경고한 뒤 제거하며, mode와 충돌하면 사용법 오류로 거부한다.
WHY      : CLI와 웹에서 동일한 두 가지 안전 프로필을 제공하고 스캐너 조합 정책의 중복과 잘못된 조합을 줄이기 위해 필요하다.
SCOPE    : `cmd/recon`, `internal/handler/cli.go`, 외부 도구 사전 점검, 새 runner/plan 모듈, CLI 테스트, README 사용 예, 기존 CLI를 호출하는 사용자 스크립트/CI가 영향을 받는다.
COMPAT   : 호환 기간에는 기존 명령이 경고와 함께 동작하지만 상세 플래그 제거 시 하위 호환되지 않는다. 특히 `-full`만 쓰던 환경도 active에서는 nmap 설치가 필요하고, 내장 스캐너와 nmap의 포트 범위·서비스 인식·실행 시간 차이로 결과와 성능이 달라질 수 있다. 비기본 takeover/enrich/NVD/include-info 조합도 제거 후에는 표현할 수 없다.
MIGRATION: 자산 탐색 명령은 `-mode passive` 또는 기본값을 사용한다. 능동 점검 사용자는 nmap을 준비하고 `-mode active`로 이동한다. 출력·timeout·공인 대상 허용 옵션은 그대로 별도 지정한다.
ALTERNATIVES : 기존 플래그 유지, 기능별 preset 추가, 설정 파일 기반 조합을 비교했다. 기존 플래그/설정 파일은 조합 복잡도를 유지하고 preset 추가는 선택지를 더 늘리므로 두 모드로 제한하는 안을 선택했다.
REVERT   : mode 해석과 deprecation을 제거하고 이전 `Options` 및 `buildOrchestrator`의 기능별 플래그 조립을 복원한다.
```

### 변경 2: active 모드의 근거 기반 API 탐색과 URL 점검 추가

> 이 초기 계약은 endpoint 무검증 inventory와 명시 URL 전용 assessment 계약으로 대체되었습니다.

```text
WHAT     : active에서 승인된 origin의 HTML·JavaScript·OpenAPI JSON 근거를 제한적으로 수집하되 발견한 endpoint 후보의 확인 요청을 추가하거나 scanner로 승격하지 않는다. 명시 URL만 별도 승인 subject로 assessment에 전달한다.
BEFORE   : API URL/경로 전용 입력과 자동 근거 수집이 없으며 도메인/발견 자산 중심 흐름만 존재했다.
AFTER    : 예: active 대상의 HTML이 JavaScript와 OpenAPI 문서를 노출하면 bounded collector가 candidate/documented endpoint와 미해결 표현식을 artifact에 기록하고 후보 확인용 추가 요청은 보내지 않는다. 문서나 제한된 같은 origin 리다이렉트의 URL은 후보와 겹칠 수 있다. 명시 `api_urls`만 사전 GET 없이 nuclei에 전달한다.
WHY      : 고정 API 경로명이나 무제한 wordlist 대신 대상이 실제로 노출한 근거만으로 API 인벤토리를 만들기 위해 필요하다.
SCOPE    : CLI/웹 입력 검증, `ScanResult`, formatter, 작업 복사, 웹 결과, `ScanPlanBuilder`, collector, `APIScanner`, runner 결과 취합과 안전성 테스트가 영향을 받는다.
COMPAT   : v1 성공 JSON의 기존 필드는 유지한다. 이전 자동 endpoint 확인과 nuclei 승격으로 발견되던 항목은 사라질 수 있고 active HTTP 요청량은 감소한다. v2는 additive 계약이다.
MIGRATION: 자동 발견 경로를 실제 평가해야 하는 호출자는 권한을 확인한 뒤 해당 절대 URL을 `api_urls`로 명시한다. v1 소비자는 변경이 없고 artifact 상태가 필요한 소비자는 v2를 사용한다.
ALTERNATIVES : 고정 경로 wordlist, 외부 crawler, OpenAPI 전용 탐색을 비교했다. 실제 노출 근거가 없는 요청을 늘리거나 별도 실행 정책을 만들지 않도록 bounded in-process collector를 선택했다.
REVERT   : collector와 interface artifact, `ScanResult.api` projection 및 웹/formatter 표시를 제거하고 명시 URL assessment만 유지한다.
```

### 변경 3: 공개 exploit 실행 경로 제거

```text
WHAT     : production CLI의 `-msf` 옵션과 exploit-capable `MetasploitScanner` 조립 경로를 제거한다. active에는 `MSFSearch`의 `search` + `check`만 포함한다.
BEFORE   : 예: `recon -domain lab.local -portscan -msf`는 고정 카탈로그와 실제 exploit/payload 실행 경로를 활성화할 수 있다.
AFTER    : 같은 옵션은 지원되지 않으며, `recon -domain lab.local -mode active`는 제품 검색과 `check`만 수행한다. exploit을 대신 실행하는 새 옵션이나 웹 경로는 제공하지 않는다.
WHY      : 두 모드와 웹 실행 표면에서 대상에 부작용을 일으키는 경로를 구조적으로 배제하고 active 의미를 비 exploit 점검으로 고정하기 위해 필요하다.
SCOPE    : `internal/handler/cli.go` 옵션/도구 확인/스캐너 조립, `cmd/recon`, MetasploitScanner production wiring과 관련 테스트·문서·사용자 스크립트가 영향을 받는다. 구현체와 관련 exploit 테스트 파일도 삭제했다.
COMPAT   : `-msf` 사용자에게 명시적인 하위 호환 중단이다. `-msf-search`/`-full` 사용자도 변경 1의 mode migration이 필요하다.
MIGRATION: 승인된 능동 검증은 active의 `MSFSearch check`로 이동한다. exploit 사용 사례의 대체 기능은 제공하지 않으며 도구 밖의 별도 승인된 실습 절차로 분리한다.
ALTERNATIVES : 추가 확인 뒤 `-msf` 유지, 숨은 플래그/빌드 태그로 격리, production wiring 완전 제거를 비교했다. 확인 실수와 우회 노출 가능성을 남기지 않기 위해 production 경로 제거를 제안한다.
REVERT   : 명시적인 새 안전성 검토와 승인 후에만 `-msf` 옵션, 도구 확인, `MetasploitScanner` 조립과 관련 문서를 복원한다.
```

### 변경 4: 로컬 비동기 웹 콘솔 추가

```text
WHAT     : loopback 전용 `recon-web` 서버, 서버 렌더링 화면, 미래 `/api/v1`, 비동기 작업 큐, SSE 진행, 취소, text/JSON 다운로드를 추가한다.
BEFORE   : CLI 프로세스가 동기적으로 실행되고 stdout/파일에 결과를 쓰며, 웹 서버·작업 이력·HTTP 계약이 없다.
AFTER    : 예: `POST /api/v1/jobs`가 유효한 JSON 요청을 받으면 `202`와 작업 ID를 반환하고, 화면/상태 API와 SSE로 진행을 확인하며 완료 보고서를 다운로드할 수 있다. 이력은 메모리에만 있어 서버 재시작 시 모두 사라진다.
WHY      : CLI와 같은 정책을 유지하면서 로컬 사용자가 긴 스캔의 진행·취소·보고서를 브라우저에서 관리할 수 있게 하기 위해 필요하다.
SCOPE    : 새 `cmd/recon-web`, web handler/templates/static, `JobManager`, 진행 이벤트, runner cancel 경계, HTTP/SSE 테스트와 운영 문서가 영향을 받는다. 기존 `cmd/recon`과 `ScanResult` 소비자는 공유 경계 추출 외에 독립적으로 유지된다.
COMPAT   : 기존 CLI에는 추가 기능이므로 호환된다. 다만 공개된 `/api/v1`은 이후 소비자가 의존할 미래 계약이므로 필드·상태·오류를 확정한 뒤 버전 규칙을 적용해야 한다. 서버 재시작 복구는 지원하지 않는다.
MIGRATION: 기존 CLI 사용자는 변경이 없다. 웹 사용자는 loopback에서 서버를 별도 시작하고, 재시작 전 필요한 보고서를 다운로드해야 한다.
ALTERNATIVES : 별도 SPA, 웹의 CLI shell-out, 동기 HTTP 요청을 비교했다. SPA는 의존성과 배포 복잡도로 보류하고, shell-out은 정책/파싱 중복 때문에 거부하며, 동기 요청은 timeout·연결 해제·진행 복구에 취약해 비동기 작업을 선택했다.
REVERT   : `cmd/recon-web`, web handler/assets와 job/event 모듈을 제거한다. 공유 `ScanRunner`가 동작 보존 경계라면 CLI는 그대로 유지할 수 있다.
```

### 변경 5: 웹 스캔 timeout 입력 추가

```text
WHAT     : 웹 폼과 `POST /api/v1/jobs`에 선택적 nullable 정수 `timeout_seconds`를 추가하고 1~3600초를 `ScanRequest.Timeout`으로 전달한다.
BEFORE   : 예: active 웹 요청은 사용자가 제한 시간을 지정할 수 없고 항상 900초를 사용한다. passive는 항상 300초를 사용한다.
AFTER    : 같은 요청에 `"timeout_seconds": 60`을 주면 60초 제한을 사용한다. 필드를 생략하거나 `null`로 보내면 기존처럼 passive 300초, active 900초를 사용한다. 0, 음수, 3601 이상은 `422 validation_failed`, 문자열·소수·정수 overflow는 `400 malformed_json`이다.
WHY      : CLI에서 제공하는 실사용 timeout 제어를 공유 `ScanRequest` 경계를 유지한 채 웹에서도 제공하기 위해 필요하다.
SCOPE    : `internal/handler/web.go`, `internal/handler/web_test.go`, `internal/handler/templates/index.html`, `internal/handler/static/app.js`, 웹 API/폼 사용자와 운영 문서가 영향을 받는다.
COMPAT   : 기존 필드 없는 요청과 `null` 요청은 같은 기본값을 사용하므로 하위 호환된다. 새 명시값을 보내는 호출자만 작업 실행 시간이 달라진다.
MIGRATION: 기존 호출자는 변경이 없다. 제한 시간이 필요하면 1~3600 범위의 정수 초를 보내며, 기존 `request.timeout` 응답 형식은 그대로 읽는다.
ALTERNATIVES : 고정 기본값 유지, duration 문자열 수용, 공용 `ScanRequest` 스키마 변경을 비교했다. 고정값은 기능 동등성을 충족하지 않고 문자열은 새 파싱 계약을 만들며 공용 스키마 변경은 불필요해 웹 어댑터의 정수 초 필드를 선택했다.
REVERT   : 웹의 `timeout_seconds` 필드·폼·JavaScript 직렬화·검증을 제거하고 모드별 고정 300/900초 설정으로 복원한다.
```

### 변경 6: active 누락 도구 수동 설치 안내 추가

```text
WHAT     : active 도구 누락 `503 tools_unavailable` 메시지에 각 누락 도구 이름과 `service.InstallHint`의 수동 설치 안내를 포함한다.
BEFORE   : 예: nmap과 nuclei가 없으면 메시지는 `필요한 외부 도구가 없습니다: nmap, nuclei`처럼 이름만 제공한다.
AFTER    : 같은 응답은 `tools_unavailable` 코드와 JSON 구조를 유지하면서 nmap과 nuclei 각각의 수동 설치 안내를 안전한 텍스트로 제공한다. 웹은 설치 명령이나 `InstallTool`을 실행하지 않는다.
WHY      : 웹 사용자가 CLI의 도구 준비 안내와 동등한 문제 해결 정보를 받되 웹 서버의 설치 권한 경계를 유지하기 위해 필요하다.
SCOPE    : `internal/handler/web.go`, `internal/handler/web_test.go`, 오류 메시지를 표시하는 웹 사용자와 운영 문서가 영향을 받는다.
COMPAT   : HTTP 상태, 오류 코드와 JSON 구조는 유지되어 구조화된 호출자는 하위 호환된다. 사람이 읽는 `message` 문자열만 더 구체적으로 바뀐다.
MIGRATION: 구조화된 호출자는 변경이 없다. 메시지 전체를 문자열 일치로 비교하던 호출자는 `error.code`를 사용해야 한다.
ALTERNATIVES : 웹 자동 설치, 설치 버튼/API, 도구 이름만 유지하는 방식을 비교했다. 자동 설치 표면은 권한·명령 실행 위험을 늘리고 이름만으로는 준비 방법이 부족해 텍스트 안내만 추가했다.
REVERT   : 도구별 `InstallHint` 결합을 제거하고 기존 누락 도구 이름 목록 메시지로 복원한다.
```

## 12. 보류 결정과 잔여 위험

### P1-P3에서 확정된 결정

- 최종 `ScanRequest`, 진행 이벤트와 `/api/v1` 오류·상태 응답을 구현 계약대로 확정했습니다.
- deprecated 상세 플래그는 한 릴리스 호환이며 `-mode`와 함께 쓰면 오류입니다.
- API 수집은 최초·매 요청 직전 DNS 주소 클래스를 확인하고 검증된 IP로 연결합니다. 외부 nuclei는
  실행 직전에 URL/DNS를 재검증하지만 nuclei 자체의 DNS 고정은 주장하지 않습니다.
- active 도구가 하나라도 빠지면 전체 실행을 거부합니다.
- TTL 24시간, 32자리 hex ID, 목록 최대 100, 이벤트 ring 256으로 확정했습니다.
- 프로세스별 CSRF 토큰과 loopback Host/Origin만 허용합니다.
- 부분 API 실패는 `api_scan_failed` 경고와 성공 결과로, timeout은 실패로 표현합니다.

### P4 보류 범위

- 영구 저장과 재시작 복구
- 원격 bind, 인증, TLS와 다중 사용자 운영
- 별도 SPA와 프런트엔드 빌드 체인

### 잔여 위험

- collector는 최초·매 요청 직전 DNS 주소 클래스를 비교하고 검증한 IP로 직접 연결하지만,
  같은 주소 클래스 안의 DNS 변경은 허용합니다. 외부 nuclei 자체는 DNS-pinned가 아니므로 실행
  직전 재검증 이후 같은 클래스 안에서 주소가 바뀔 수 있습니다.
- nuclei, nmap, msfconsole의 자식 프로세스/세션이 context 취소를 완전히 따르는지 도구별 검증이
  필요합니다.
- 느리거나 끊긴 SSE 구독자의 이벤트 손실은 의도된 bounded 동작이므로 polling 복구가 반드시
  작동해야 합니다.
- 메모리 전용 저장은 재시작 손실과 보고서 보존 한계가 있으며 UI에서 이를 명확히 알려야 합니다.
- active 확인 UI만으로 법적 권한을 증명할 수 없으므로 권한 확인 문구와 감사 가능한 최소 기록
  범위를 구현 전에 결정해야 합니다.
- 표준 라이브러리만 사용해도 HTTP 입력, 템플릿, 명령 실행 경계에 대한 독립 보안 리뷰와
  race/부하 테스트가 필요합니다.
