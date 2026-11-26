# 웹 콘솔 및 스캔 모드 단순화 계획

> **상태: 계획 / 미구현 / 승인 전**
>
> 이 문서는 향후 구현 방향을 검토하기 위한 설계안이며 구현 약속이나 현재 사용법이 아닙니다.
> 현재 동작과 옵션의 기준은 `backend/README.md`와 현재 CLI 구현입니다. 아래의 타입, 파일,
> 명령, HTTP 경로, 기본값은 모두 제안이며 각 단계의 승인 게이트를 통과하기 전에는 사용할 수 없습니다.

## 1. 현재 상태와 변경 동기

현재 저장소에서 확인되는 구현은 다음과 같습니다.

- `cmd/recon`에서 시작하는 CLI만 제공됩니다. 웹 서버와 웹 API는 없습니다.
- `internal/handler/cli.go`의 평면 `Options`가 기능별 플래그를 받고, 외부 도구 확인부터
  스캐너 조립, 실행, 파일/표준 출력까지 담당합니다.
- `internal/service/orchestrator.go`의 `Recon`/`Orchestrator`가 도메인 기반 자산 식별과
  자산별 병렬 점검 흐름을 실행합니다.
- `internal/service/scanner.go`가 DNS, 서브도메인, 포트, 취약점 스캐너 인터페이스를 정의합니다.
- 결과는 `internal/model/result.go`의 `ScanResult`로 모이고 `model/output.go`가 text/JSON으로
  출력합니다.
- `ScanRunner`, `ScanPlanBuilder`, `APIScanner`, 작업 관리자와 웹 핸들러는 아직 없습니다.

기능별 CLI 플래그가 늘어난 상태에서 API 경로 점검과 웹 콘솔을 각자 조립하면 실행 정책이
CLI와 웹 사이에서 달라질 수 있습니다. 따라서 먼저 `passive`/`active` 두 모드로 기능 선택을
단순화하고, 두 어댑터가 같은 요청·실행·계획 경계를 사용하도록 만드는 것을 목표로 합니다.

## 2. 목표와 비목표

### 목표

- 사용자가 선택하는 스캔 기능을 `passive` 또는 `active` 두 모드로 제한합니다.
- CLI와 향후 웹 콘솔이 같은 `ScanRequest`, `ScanRunner`, `ScanPlanBuilder`를 사용합니다.
- 명시적으로 입력한 API URL을 active 모드에서 nuclei로 점검할 수 있는 별도 경계를 둡니다.
- 웹 요청은 비동기 작업으로 실행하고 상태, 진행 상황, 취소, 결과 다운로드를 제공합니다.
- 현재 `ScanResult`와 text/JSON 보고서 흐름을 가능한 한 유지합니다.
- 기본 안전장치, 실행 상한, 취소 전파와 테스트 기준을 구현 전에 명시합니다.

### 비목표

- 이 문서 단계에서 Go 코드, CLI 동작, 결과 스키마 또는 의존성을 변경하지 않습니다.
- 1단계 API 점검에서 OpenAPI/Swagger 문서를 수집하거나 엔드포인트를 자동 생성하지 않습니다.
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

## 4. 제안 아키텍처와 데이터 흐름

아래 구조 전체는 **제안이며 미구현**입니다.

```text
cmd/recon ───────> CLI handler ──┐
                                 ├─> service.ScanRunner
cmd/recon-web ───> Web handler ──┘          │
                                            v
                                  service.ScanPlanBuilder
                                      │            │
                                      v            v
                              existing Orchestrator  APIScanner
                                      │            │
                                      └─────┬──────┘
                                            v
                                     model.ScanResult
                                      │            │
                                      v            v
                               CLI formatter   web response/download
```

공유 경계의 원칙은 다음과 같습니다.

1. CLI와 웹은 입력 검증·표현 변환만 담당하고 동일한 `ScanRequest`를 만듭니다.
2. `ScanRunner`가 timeout/cancel/progress 생명주기를 소유합니다.
3. `ScanPlanBuilder`만 모드에서 실제 스캐너 구성을 결정합니다. 어댑터가 스캐너를 직접
   선택하지 않습니다.
4. 기존 `Orchestrator`는 도메인/자산 흐름을 담당하고, API URL은 별도 `APIScanner`가 담당합니다.
5. 두 실행 결과는 기존 `ScanResult`로 취합하며 CLI와 웹이 같은 결과 의미를 공유합니다.
6. CLI와 웹은 서로를 실행하지 않고, 스캔 정책을 복제하지 않습니다.

### 제안 선언

정확한 Go 시그니처는 구현 승인 시 확정합니다. 의도한 최소 경계는 다음과 같습니다.

```go
type ScanMode string // "passive" | "active"

type ScanRequest struct {
    Target      string
    Mode        ScanMode
    APIURLs     []string
    AllowPublic bool
}

type ProgressEvent struct {
    ID      uint64
    Kind    string
    Message string
}

type ProgressSink interface {
    Publish(ProgressEvent)
}

type ScanRunner interface {
    Run(context.Context, ScanRequest, ProgressSink) (model.ScanResult, error)
}

type APIScanner interface {
    Scan(context.Context, []string, ProgressSink) ([]model.Vulnerability, error)
}
```

`format`, `output`, `timeout`, 공인 대상 허용은 스캐너 기능 선택과 섞지 않는 직교 제어입니다.
`format`/`output`은 어댑터의 결과 표현에, `timeout`은 실행 context에, `allow_public`은 공인 IP
가드에 적용합니다. `ScanRequest`의 최종 필드와 오류 계약은 구현 전 별도 승인 대상입니다.

현재의 나머지 기능 토글도 공개 기능 선택으로 남기지 않는 것을 제안합니다. `takeover`와
EPSS/KEV 보강은 현재 기본값처럼 활성화하고, NVD 보강은 비활성화하며, info 결과는 제외하는
고정 정책을 `ScanPlanBuilder`가 적용합니다. 이 정책 변경과 상세 플래그 제거 역시 P2 승인
대상이며, 호환 기간 동안에는 아래의 [가정]에 따라 기존 값을 번역합니다.

### 제안 파일과 책임

| 제안 경로 | 책임 | 현재 상태 |
| --- | --- | --- |
| `internal/service/scan.go` | `ScanMode`, `ScanRequest`, `ScanRunner`, 진행 이벤트 경계 | 미구현 |
| `internal/service/scanplan.go` | 모드별 고정 스캐너 계획 생성과 검증 | 미구현 |
| `internal/service/job.go` | 큐, 상태, 취소, 결과/오류, 이벤트 구독 관리 | 미구현 |
| `internal/service/nuclei_api.go` | 명시적 HTTP(S) API URL을 처리하는 `APIScanner` | 미구현 |
| `internal/handler/web.go` | 화면과 `/api/v1` HTTP 어댑터 | 미구현 |
| `internal/handler/templates/`, `internal/handler/static/` | `embed` 대상 서버 렌더링 자산 | 미구현 |
| `cmd/recon-web/main.go` | loopback 전용 웹 프로세스 진입점 | 미구현 |

기존 `Orchestrator`, 스캐너 인터페이스와 `ScanResult`는 재사용 대상으로 둡니다. P1에서는 동작을
바꾸지 않고 현재 CLI 조립을 공유 runner/plan 경계로 옮긴 뒤 동등성 테스트를 먼저 확보합니다.

## 5. 스캔 모드와 API 점검 계약

### `passive` (기본)

`passive`는 저영향 자산 탐색 모드입니다. DNS 레코드, 서브도메인, dangling CNAME과 현재
TLS 인증서 SAN 탐색을 공인 IP 가드 아래 수행합니다. DNS 질의와 허용된 대상에 대한 TLS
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
- 명시적으로 입력한 API URL에 대한 별도 `APIScanner`/nuclei 점검

실제 exploit을 실행할 수 있는 `MetasploitScanner`는 active 계획에 포함하지 않습니다. 웹에서는
`confirm_active`와 `confirm_authorized`가 모두 참이어야 active 작업을 생성합니다.

### API 점검 1단계

- 입력은 반복 가능한 **명시적 절대 HTTP(S) URL/경로**만 받습니다.
- API URL은 active 모드에서만 허용합니다. passive와 함께 입력하면 검증 오류로 거부합니다.
- OpenAPI 문서 수집, 사양 해석, 경로 자동 확장은 하지 않습니다.
- URL의 호스트는 대상과 같거나 같은 대상의 서브도메인이어야 합니다.
- userinfo(`user:pass@host`)와 fragment(`#...`)가 있는 URL은 거부합니다.
- URL이 해석한 IP에도 기존 공인 IP 가드를 적용합니다. 공인 대상은 `allow_public`과 권한 확인이
  모두 있어야 합니다.
- redirect, DNS 재해석 시점과 IP 고정 방식은 구현 전 보안 검토에서 확정합니다.

### 공개 실행 입력의 직교성

| 제어 | 의미 | 기능 선택 여부 |
| --- | --- | --- |
| `target` | 기준 도메인/대상 | 아니요 |
| `mode` | `passive` 또는 `active` | **유일한 기능 선택** |
| `api_urls` | active에서 점검할 명시적 URL | 아니요 |
| `format`/`output` | 결과 표현과 저장 위치 | 아니요 |
| `timeout` | 실행 제한 시간 | 아니요 |
| `allow_public` | 공인 IP 실행의 명시적 허용 | 아니요 |

## 6. 비동기 작업 상태와 실행 가정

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

### 초기 운영 가정

다음 값은 요구 사항이 아니라 구현 전에 검증할 **[가정]** 입니다.

| 항목 | [가정] 기본값 | 결과 |
| --- | --- | --- |
| listen 주소 | `127.0.0.1:8080` | loopback에서만 접근 가능 |
| 저장소 | 메모리 전용 | 프로세스 재시작 시 작업·결과·이벤트 이력 소실 |
| 동시 실행 작업 | 1 | 외부 도구 자원 경합 제한 |
| 대기열 크기 | 20 | 초과 요청은 `429 Too Many Requests` |
| 종료 작업 보관 | 최근 100개 | 오래된 항목부터 제거 |
| 종료 작업 TTL | 24시간 | 만료 후 목록·결과에서 제거 |
| passive timeout | 5분 | 초과 시 context 취소 |
| active timeout | 15분 | 초과 시 context 취소 |

영구 저장과 재시작 복구는 P4 결정 전까지 제공하지 않습니다.

## 7. 웹 화면과 제안 HTTP 경로

### 화면

- `/`: 새 스캔 폼과 최근 작업 목록
- `/jobs/{id}`: 상태, 진행 이벤트, 취소 버튼, 완료 결과
- 보고서 다운로드: 완료된 작업의 text 또는 JSON 결과

서버 렌더링 HTML은 `html/template`의 자동 escaping을 사용하고 정적 자산은 `embed`로
바이너리에 포함합니다.

### 제안 API

아래 `/api/v1`은 **미승인 미래 계약**입니다. 현재 호출 가능한 API가 아닙니다.

| 메서드/경로 | 용도 | 주요 응답 |
| --- | --- | --- |
| `POST /api/v1/jobs` | 작업 생성 | `202 Accepted`, `422`, `429` |
| `GET /api/v1/jobs` | 최근 작업 조회 | `200 OK` |
| `GET /api/v1/jobs/{id}` | 상태·요약 조회 | `200 OK`, `404` |
| `GET /api/v1/jobs/{id}/events` | SSE 진행 구독 | `200 OK`, `404` |
| `GET /api/v1/jobs/{id}/result?format=json\|text` | 완료 보고서 다운로드 | `200 OK`, `404`, `409` |
| `POST /api/v1/jobs/{id}/cancel` | 작업 취소 | `200 OK`, `404`, `409` |

제안 생성 요청은 JSON만 받습니다.

```json
{
  "target": "example.com",
  "mode": "active",
  "api_urls": ["https://api.example.com/v1/health"],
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

오류 응답 스키마, pagination, 이벤트 종류와 다운로드 헤더는 구현 승인 시 확정합니다.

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
- 웹은 외부 도구를 자동 설치하지 않고 `sudo`를 사용하지 않습니다. 누락된 도구는 명시적
  사전 점검 오류로 보고합니다.
- 동시 실행, 큐, 이벤트 buffer, 결과 보관, 요청 본문 크기와 timeout을 제한합니다.
- 취소와 timeout은 모든 자식 프로세스와 세션 정리 경로에 전파합니다.

구현 전 별도 보안 리뷰를 권장합니다. 이 문서 작업에서는 사용자가 보안 리뷰를 요청하지
않았으므로 보안 리뷰는 실행하지 않았습니다.

## 9. 단계별 로드맵과 승인 게이트

| 단계 | 내용 | 승인/완료 조건 |
| --- | --- | --- |
| P0 | 이 계획 문서와 README 링크 추가 | 문서만 변경, 현재 동작 불변 |
| P1 | 공유 `ScanRunner`/`ScanPlanBuilder` 추출 | 기존 CLI 동작과 결과가 보존됨을 테스트로 입증 |
| P2 | 승인 후 passive/active, API URL, exploit 경로 제거 구현 | 아래 기능 변경 공개 1~3을 별도 승인 |
| P3 | 웹/작업 관리자/SSE/취소/다운로드 구현 | 아래 기능 변경 공개 4 승인, HTTP·race 테스트 통과 |
| P4 | 필요할 때만 영속화, OpenAPI, 원격 다중 사용자 인증/TLS, SPA 검토 | 각각 별도 설계와 승인 |

P1은 동작 보존 리팩터링만 허용합니다. P2와 P3는 이 문서가 존재한다는 이유만으로 승인된
것이 아니며, 구현 직전에 영향 범위와 최종 계약을 다시 제시하고 사용자 승인을 받아야 합니다.

## 10. 구현 승인 기준

- CLI와 웹이 같은 `ScanRequest`, `ScanRunner`, `ScanPlanBuilder`와 스캔 계획을 사용합니다.
- 웹이 CLI를 실행하거나 CLI 출력을 파싱하지 않습니다.
- passive가 포트, nuclei, MSF, API HTTP 능동 점검을 수행하지 않습니다.
- active가 정확히 passive + `nmap -sV` + nuclei + MSFSearch `check` + 명시적 API URL 점검만
  수행합니다.
- production 진입점에서 exploit 실행이 불가능합니다.
- 웹은 loopback 전용이며 새 Go/JS 의존성이 없습니다.
- 큐와 모든 구독/보관 구조가 제한되고 cancel/timeout이 자식 프로세스에 도달합니다.
- `httptest`, 작업 상태 전이, 큐 상한, TTL/보관 상한, 취소, SSE 재연결, HTML escaping,
  Origin/CSRF, URL 검증, 공인 IP 가드, 보고서 다운로드 테스트를 포함합니다.
- `go test ./... -race`가 통과합니다.

## 11. 기능 변경 공개와 구현 전 승인 항목

다음 네 항목은 모두 **제안이며 아직 승인·구현되지 않았습니다.** 각 항목은 해당 단계의 구현
전에 다시 공개하고 명시적으로 승인받아야 합니다.

### 변경 1: CLI 상세 기능 플래그를 passive/active 모드로 단순화

```text
WHAT     : -portscan/-nmap/-nuclei/-msf-search/-full 등 기능 선택을 -mode passive|active 하나로 대체하고 passive를 기본값으로 제안한다. -takeover/-enrich/-nvd/-include-info도 공개 선택에서 제거해 계획의 고정 정책을 따르게 하며, -format/-output/-timeout/-allow-public은 직교 옵션으로 유지한다.
BEFORE   : 예: `recon -domain example.com -nmap -nuclei -msf-search`처럼 사용자가 스캐너 조합을 선택한다. `-full`만 지정하면 현재는 내장 TCP 포트 스캐너+nuclei+MSFSearch를 사용하고, takeover/enrich는 기본 활성, NVD/include-info는 기본 비활성이나 각각 플래그로 바꿀 수 있다.
AFTER    : 같은 능동 점검 의도는 예: `recon -domain example.com -mode active`로 표현하고 항상 nmap -sV+nuclei+MSFSearch check를 사용한다. 기본 `passive`는 저영향 자산 탐색만 수행한다. takeover와 EPSS/KEV 보강은 고정 활성, NVD 보강은 고정 비활성, info 결과는 고정 제외한다. [가정] 기존 상세 플래그는 한 릴리스 동안 deprecated 호환 입력으로 받고 경고한 뒤 제거하며, mode와 충돌하면 사용법 오류로 거부한다.
WHY      : CLI와 웹에서 동일한 두 가지 안전 프로필을 제공하고 스캐너 조합 정책의 중복과 잘못된 조합을 줄이기 위해 필요하다.
SCOPE    : `cmd/recon`, `internal/handler/cli.go`, 외부 도구 사전 점검, 새 runner/plan 모듈, CLI 테스트, README 사용 예, 기존 CLI를 호출하는 사용자 스크립트/CI가 영향을 받는다.
COMPAT   : [가정] 호환 기간에는 기존 명령이 경고와 함께 동작하지만 상세 플래그 제거 시 하위 호환되지 않는다. 특히 `-full`만 쓰던 환경도 active에서는 nmap 설치가 필요하고, 내장 스캐너와 nmap의 포트 범위·서비스 인식·실행 시간 차이로 결과와 성능이 달라질 수 있다. 비기본 takeover/enrich/NVD/include-info 조합도 제거 후에는 표현할 수 없다.
MIGRATION: 자산 탐색 명령은 `-mode passive` 또는 기본값을 사용한다. 능동 점검 사용자는 nmap을 준비하고 `-mode active`로 이동한다. 비기본 보강/필터 정책이 필요한 사용자는 P2 승인 전에 요구를 제기해야 하며, 출력·timeout·공인 대상 허용 옵션은 그대로 별도 지정한다.
ALTERNATIVES : 기존 플래그 유지, 기능별 preset 추가, 설정 파일 기반 조합을 비교했다. 기존 플래그/설정 파일은 조합 복잡도를 유지하고 preset 추가는 선택지를 더 늘리므로 두 모드로 제한하는 안을 선택했다.
REVERT   : mode 해석과 deprecation을 제거하고 현재 `Options` 및 `buildOrchestrator`의 기능별 플래그 조립을 복원한다.
```

### 변경 2: active 모드의 명시적 API URL 점검 추가

```text
WHAT     : 사용자가 반복 입력한 절대 HTTP(S) URL을 active에서 별도 `APIScanner`가 nuclei로 점검한다. 기존 JSON `ScanResult` 스키마는 유지한다.
BEFORE   : API URL/경로 전용 입력과 `APIScanner`가 없으며 도메인/발견 자산 중심 흐름만 존재한다. 예: `/v1/health` 하나만 명시해 점검할 수 없다.
AFTER    : 예: 대상 `example.com`과 `https://api.example.com/v1/health`를 active 요청에 함께 주면 검증을 통과한 URL만 nuclei API 단계가 점검하고 취약점을 기존 결과에 취합한다. URL이 없으면 기존 도메인 active 계획만 수행한다.
WHY      : 자동 탐색 범위를 무제한으로 넓히지 않고 사용자가 권한을 가진 구체적 API 경로를 점검하기 위해 필요하다.
SCOPE    : CLI/웹 입력 검증, `ScanRequest`, `ScanPlanBuilder`, 새 `APIScanner`/`nuclei_api.go`, runner 결과 취합, URL·공인 IP 가드 테스트와 문서가 영향을 받는다. `ScanResult` 소비자는 스키마 변경 없이 추가 vulnerability 항목을 받을 수 있다.
COMPAT   : API URL을 주지 않는 기존 실행에는 추가 요청이 없어 하위 호환된다. 결과 스키마는 유지하지만 active 실행의 결과 건수·시간·네트워크 요청은 API URL 입력 시 증가한다.
MIGRATION: API 점검 사용자는 대상과 같은 도메인/서브도메인의 절대 HTTP(S) URL을 반복 지정하고 active 및 권한 확인을 사용한다. 기존 사용자는 변경이 필요 없다.
ALTERNATIVES : OpenAPI 즉시 수집, 기존 `VulnerabilityScanner`에 URL 의미 추가, 사용자가 nuclei를 별도 실행하는 방식을 비교했다. OpenAPI는 범위·보안 검증이 커서 보류하고, 기존 인터페이스 확장은 포트와 URL 의미를 섞으며, 별도 실행은 결과 취합을 잃으므로 분리된 `APIScanner`를 선택했다.
REVERT   : API URL 입력과 `APIScanner` 계획/취합을 제거한다. 도메인 기반 active/passive 결과 경로는 유지한다.
```

### 변경 3: 공개 exploit 실행 경로 제거

```text
WHAT     : production CLI의 `-msf` 옵션과 exploit-capable `MetasploitScanner` 조립 경로를 제거한다. active에는 `MSFSearch`의 `search` + `check`만 포함한다.
BEFORE   : 예: `recon -domain lab.local -portscan -msf`는 고정 카탈로그와 실제 exploit/payload 실행 경로를 활성화할 수 있다.
AFTER    : 같은 옵션은 지원되지 않으며, `recon -domain lab.local -mode active`는 제품 검색과 `check`만 수행한다. exploit을 대신 실행하는 새 옵션이나 웹 경로는 제공하지 않는다.
WHY      : 두 모드와 웹 실행 표면에서 대상에 부작용을 일으키는 경로를 구조적으로 배제하고 active 의미를 비 exploit 점검으로 고정하기 위해 필요하다.
SCOPE    : `internal/handler/cli.go` 옵션/도구 확인/스캐너 조립, `cmd/recon`, MetasploitScanner production wiring과 관련 테스트·문서·사용자 스크립트가 영향을 받는다. 구현체 파일 자체의 삭제 여부는 구현 승인 때 결정한다.
COMPAT   : `-msf` 사용자에게 명시적인 하위 호환 중단이다. `-msf-search`/`-full` 사용자도 변경 1의 mode migration이 필요하다.
MIGRATION: 승인된 능동 검증은 active의 `MSFSearch check`로 이동한다. exploit 사용 사례의 대체 기능은 제공하지 않으며 도구 밖의 별도 승인된 실습 절차로 분리한다.
ALTERNATIVES : 추가 확인 뒤 `-msf` 유지, 숨은 플래그/빌드 태그로 격리, production wiring 완전 제거를 비교했다. 확인 실수와 우회 노출 가능성을 남기지 않기 위해 production 경로 제거를 제안한다.
REVERT   : 명시적인 새 안전성 검토와 승인 후에만 `-msf` 옵션, 도구 확인, `MetasploitScanner` 조립과 관련 문서를 복원한다.
```

### 변경 4: 로컬 비동기 웹 콘솔 추가

```text
WHAT     : loopback 전용 `recon-web` 서버, 서버 렌더링 화면, 미래 `/api/v1`, 비동기 작업 큐, SSE 진행, 취소, text/JSON 다운로드를 추가한다.
BEFORE   : CLI 프로세스가 동기적으로 실행되고 stdout/파일에 결과를 쓰며, 웹 서버·작업 이력·HTTP 계약이 없다.
AFTER    : 예: `POST /api/v1/jobs`가 유효한 JSON 요청을 받으면 `202`와 작업 ID를 반환하고, 화면/상태 API와 SSE로 진행을 확인하며 완료 보고서를 다운로드할 수 있다. [가정] 이력은 메모리에만 있어 서버 재시작 시 모두 사라진다.
WHY      : CLI와 같은 정책을 유지하면서 로컬 사용자가 긴 스캔의 진행·취소·보고서를 브라우저에서 관리할 수 있게 하기 위해 필요하다.
SCOPE    : 새 `cmd/recon-web`, web handler/templates/static, `JobManager`, 진행 이벤트, runner cancel 경계, HTTP/SSE 테스트와 운영 문서가 영향을 받는다. 기존 `cmd/recon`과 `ScanResult` 소비자는 공유 경계 추출 외에 독립적으로 유지된다.
COMPAT   : 기존 CLI에는 추가 기능이므로 호환된다. 다만 공개된 `/api/v1`은 이후 소비자가 의존할 미래 계약이므로 필드·상태·오류를 확정한 뒤 버전 규칙을 적용해야 한다. 서버 재시작 복구는 지원하지 않는다.
MIGRATION: 기존 CLI 사용자는 변경이 없다. 웹 사용자는 loopback에서 서버를 별도 시작하고, 재시작 전 필요한 보고서를 다운로드해야 한다.
ALTERNATIVES : 별도 SPA, 웹의 CLI shell-out, 동기 HTTP 요청을 비교했다. SPA는 의존성과 배포 복잡도로 보류하고, shell-out은 정책/파싱 중복 때문에 거부하며, 동기 요청은 timeout·연결 해제·진행 복구에 취약해 비동기 작업을 선택했다.
REVERT   : `cmd/recon-web`, web handler/assets와 job/event 모듈을 제거한다. 공유 `ScanRunner`가 동작 보존 경계라면 CLI는 그대로 유지할 수 있다.
```

## 12. 보류 결정과 잔여 위험

### P2/P3 전에 확정할 결정

- 최종 `ScanRequest`, `ProgressEvent`, 오류 타입과 `/api/v1` 응답 스키마
- deprecated 상세 플래그의 실제 호환 기간과 충돌 규칙
- API redirect 허용 여부, DNS rebinding 방지와 URL별 IP 고정 시점
- 도구 일부 누락 시 전체 거부 또는 가능한 단계만 실행할지 여부
- TTL 청소 주기, 작업 ID 형식, 목록 pagination과 이벤트 ring 크기
- CSRF 토큰 전달/회전 방식과 허용할 Host/Origin 집합
- 다운로드 파일명, media type, 부분 실패를 결과에 표현하는 방식

### 잔여 위험

- 이름 검증 뒤 DNS 결과가 바뀌면 공인/내부 주소 가드를 우회할 수 있어 연결 시점 재검증이 필요합니다.
- nuclei, nmap, msfconsole의 자식 프로세스/세션이 context 취소를 완전히 따르는지 도구별 검증이
  필요합니다.
- 느리거나 끊긴 SSE 구독자의 이벤트 손실은 의도된 bounded 동작이므로 polling 복구가 반드시
  작동해야 합니다.
- 메모리 전용 저장은 재시작 손실과 보고서 보존 한계가 있으며 UI에서 이를 명확히 알려야 합니다.
- active 확인 UI만으로 법적 권한을 증명할 수 없으므로 권한 확인 문구와 감사 가능한 최소 기록
  범위를 구현 전에 결정해야 합니다.
- 표준 라이브러리만 사용해도 HTTP 입력, 템플릿, 명령 실행 경계에 대한 독립 보안 리뷰와
  race/부하 테스트가 필요합니다.
