# recon

`recon`은 도메인 또는 IP 하나를 입력받아 관련 DNS 레코드, 메일 서버, 서브도메인과 TLS SAN을 찾는 Go 도구입니다.

active 모드에서는 `nmap -sV`로 열린 포트와 서비스 버전을 식별하고, 노출된 HTML·정적 JavaScript·Swagger 2·OpenAPI 3 JSON에서 API 엔드포인트를 수집합니다. 이어 nuclei와 Metasploit `search`·`check`로 취약점을 확인하고 EPSS·CISA KEV 정보를 더합니다.

각 단계는 독립적으로 내보낼 수 있는 자산·서비스·인터페이스·취약점·우선순위 artifact를 만듭니다. 기존 text/JSON 보고서는 이 artifact를 v1 형식으로 투영하며, CLI `json-v2`와 웹 `/api/v2`는 실행 manifest와 부분 artifact를 그대로 제공합니다.

소유하거나 명시적으로 점검 권한을 받은 대상에서만 사용하세요.

## 무엇을 수집하나

| 구분 | 보고서 내용 |
| --- | --- |
| 자산 | DNS 레코드, 메일 서버, 서브도메인, TLS SAN, dangling CNAME |
| 포트·서비스 | 열린 포트, 프로토콜, 서비스, 제품과 버전 |
| API | 정적 발견 근거와 `candidate`/`documented` 상태가 포함된 API 문서·엔드포인트·미해결 표현식 |
| 취약점 | nuclei와 Metasploit `check`로 확인한 항목 |
| 우선순위·출력 | EPSS·CISA KEV 정보, text·JSON 보고서 |

## 실행 모드

| 모드 | 범위 |
| --- | --- |
| `passive` | 자산과 API 문서 탐색 |
| `api` | API 목록만 수집 |
| `active` | 자산 탐색 + 포트·서비스·API·취약점 점검과 우선순위 정보 |

## 처리 흐름

```mermaid
flowchart LR
    CLI[CLI] --> V[입력 검증·모드 선택]
    WEB[웹 콘솔] --> Q[비동기 작업 큐] --> V
    V --> P[passive 자산·API 탐색]
    V --> I[api 인터페이스 탐색]
    V --> A[active 5단계 artifact 구성]
    P --> R[결과 취합·정렬]
    I --> R
    A --> R
    R --> O[text / JSON]
```

## 구현 포인트

- API 인벤토리는 `candidate`·`documented` 정적 근거만 기록합니다. 발견한 후보를 확인하기 위한 추가 요청을 보내거나 nuclei 입력으로 넘기지 않습니다.
- 수집기는 승인된 origin의 루트, 연결된 script, 명시적·제한된 기본 API 문서와 같은 origin 안의 제한된 리다이렉트만 가져옵니다. 문서 URL이나 리다이렉트 대상이 API 경로와 겹칠 수 있습니다. 일반 HTML anchor는 재귀 탐색하지 않습니다.
- 검증된 명시적 `-api-url`만 별도 승인 URL subject로 nuclei에 직접 전달합니다. 발견된 API 엔드포인트는 nuclei 입력으로 승격하지 않습니다.
- 단계는 `asset → service → interface → assessment → enrichment` 순으로 구성하지만 interface artifact와 assessment 사이에는 데이터 의존성이 없습니다.
- 웹 작업은 크기가 제한된 메모리 큐에서 비동기로 처리하며 취소를 지원합니다.
- 진행 상황은 SSE로 전송합니다. 서버는 `Last-Event-ID` 기반 재연결 복구를 제공하고, 웹 화면은 연결 오류 시 상태 조회로 전환합니다.
- `nmap`, nuclei, `msfconsole` 프로세스는 요청 컨텍스트와 제한 시간을 따릅니다.
- 병렬 수집한 포트는 대상·포트 번호, 취약점은 대상·식별자·탐지 도구 순으로 정렬합니다. text 보고서의 취약점은 KEV, CVSS, EPSS 순으로 표시합니다.
- 대상, API URL과 문서 origin의 호스트 범위를 검증하고, 공인 IP는 `-allow-public`을 명시한 경우에만 점검합니다.

## 기술 구성

| 영역 | 사용 기술 |
| --- | --- |
| 언어 | Go 1.25 |
| 웹 콘솔 | `net/http`, `html/template`, `embed` |
| 진행 이벤트 | Server-Sent Events (SSE) |
| DNS | `github.com/miekg/dns` |
| HTML 분석 | `golang.org/x/net/html` |
| 외부 도구 연동 | nmap, nuclei, Metasploit Framework |

## 요구 사항

- Go 1.25 이상
- active 모드: `nmap`, `nuclei`, `msfconsole`

passive와 api 모드는 위 외부 도구 없이 실행할 수 있습니다. 두 모드의 API 문서 탐색은 제한된 HTTP GET 요청을 수행합니다.

## 빠른 실행

저장소 루트에서 실행합니다.

```bash
cd backend

# passive
go run ./cmd/recon -domain 127.0.0.1

# API 목록만
go run ./cmd/recon -domain 127.0.0.1 -mode api -origin http://127.0.0.1:8081/

# 공인 대상 active
go run ./cmd/recon -domain example.com -mode active -allow-public

# JSON 파일 출력
go run ./cmd/recon -domain 127.0.0.1 -format json -output report.json

# 실행 manifest와 독립 artifact 출력
go run ./cmd/recon -domain 127.0.0.1 -format json-v2 -output run-v2.json
```

웹 콘솔도 저장소 루트에서 시작합니다.

```bash
cd backend
go run ./cmd/recon-web
```

브라우저에서 `http://127.0.0.1:8080`을 엽니다.

## 제약 사항

- JavaScript는 정적 문자열만 분석하며 실행하지 않습니다.
- OpenAPI YAML은 결과에 기록하지만 파싱하지 않습니다.
- `-api-url`은 대상 또는 그 서브도메인의 절대 HTTP(S) URL만 허용합니다.
- `-origin`은 문서 수집용 루트 HTTP(S) URL이며, 지정하면 해당 origin만 수집합니다. 생략하면 api는 대상의 HTTP 80/HTTPS 443, passive는 대상과 발견한 서브도메인의 양쪽 기본 포트를 최대 64개까지 사용합니다.
- 웹 콘솔은 `127.0.0.1:8080`에서만 실행되며 작업 이력과 결과는 메모리에만 보관합니다.
- active는 Metasploit `check`까지만 사용하며 exploit을 실행하지 않습니다.

## 검증

```bash
cd backend
go build ./...
go vet ./...
go test ./... -count=1
go test ./... -race -count=1
```

전체 CLI 옵션과 웹 API는 [backend/README.md](backend/README.md)를 참고하세요.
