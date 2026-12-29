package model

// APIInventory는 능동 웹 탐색에서 수집한 API 문서와 엔드포인트 목록이다.
type APIInventory struct {
	Performed bool          `json:"performed"`
	Endpoints []APIEndpoint `json:"endpoints"`
	Documents []APIDocument `json:"documents"`
}

// APIEndpoint는 노출된 근거에서 식별한 하나의 API 엔드포인트이다.
type APIEndpoint struct {
	URL          string        `json:"url"`
	Path         string        `json:"path"`
	Method       string        `json:"method"`
	Sources      []string      `json:"sources"`
	Evidence     []APIEvidence `json:"evidence"`
	Verification string        `json:"verification"`           // candidate|documented
	Verified     bool          `json:"verified"`               // v1 호환 필드: 새 discovery는 항상 false
	StatusCode   int           `json:"status_code,omitempty"`  // v1 호환 필드
	ContentType  string        `json:"content_type,omitempty"` // v1 호환 필드
	Confidence   string        `json:"confidence"`
}

// APIEvidence는 응답 원문을 보관하지 않고 발견 위치와 일치 값만 제한해 표현한다.
type APIEvidence struct {
	Kind          string `json:"kind"`
	DocumentURL   string `json:"document_url"`
	Locator       string `json:"locator"`
	ObservedValue string `json:"observed_value"`
}

// APIDocument는 발견한 OpenAPI/Swagger 문서와 파싱 결과이다.
type APIDocument struct {
	URL         string `json:"url"`
	Source      string `json:"source"`
	Format      string `json:"format"`
	Version     string `json:"version,omitempty"`
	ParseStatus string `json:"parse_status"`
	StatusCode  int    `json:"status_code,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}
