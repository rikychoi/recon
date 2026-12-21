package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

type sequenceAPIResolver struct {
	answers [][]string
	calls   int
}

type recordingURLScanner struct {
	urls []string
}

type blockingAPIResolver struct{}

func (blockingAPIResolver) LookupHost(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *recordingURLScanner) ScanURLs(_ context.Context, urls []string) ([]model.Vulnerability, error) {
	s.urls = append([]string(nil), urls...)
	return nil, nil
}

func (r *sequenceAPIResolver) LookupHost(context.Context, string) ([]string, error) {
	index := r.calls
	r.calls++
	if index >= len(r.answers) {
		index = len(r.answers) - 1
	}
	return append([]string(nil), r.answers[index]...), nil
}

func TestParseHTMLAPIFirstSameOriginBaseAndEvidence(t *testing.T) {
	body := []byte(`<html><head><base href="https://other.example/"><base href="/app/"><link rel="service-desc" href="openapi.json"></head><body><a href="page">page</a><script src="app.js"></script><script>fetch('/v1')</script></body></html>`)
	links, scripts, inline, docs, err := parseHTMLAPI(body, "https://example.com/root/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(links, []string{"https://example.com/app/openapi.json", "https://example.com/app/page"}) {
		t.Fatalf("links = %#v", links)
	}
	if !reflect.DeepEqual(scripts, []string{"https://example.com/app/app.js"}) || len(inline) != 1 {
		t.Fatalf("scripts/inline = %#v / %#v", scripts, inline)
	}
	if !reflect.DeepEqual(docs, []string{"https://example.com/app/openapi.json"}) {
		t.Fatalf("docs = %#v", docs)
	}
}

func TestParseHTMLAPIMalformedAndCrossOriginExcluded(t *testing.T) {
	body := []byte(`<html><a href="/same"><a href="https://other.example/path"><script src="https://other.example/app.js"><script>SwaggerUIBundle({url:"https://other.example/spec"})`)
	links, scripts, _, docs, err := parseHTMLAPI(body, "https://example.com/index")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(links, []string{"https://example.com/same"}) || len(scripts) != 0 || len(docs) != 0 {
		t.Fatalf("cross-origin output links=%#v scripts=%#v docs=%#v", links, scripts, docs)
	}
}

func TestExtractJSMethodsDynamicExclusionAndRedaction(t *testing.T) {
	state := &apiCollectState{allowed: map[string]bool{"https://example.com:443": true}}
	state.extractJS("https://example.com/app/app.js", "fetch('/v1?q=secret'); axios.post('/v2'); xhr.open('GET','/v3'); fetch('/v4',{method:'POST'}); fetch('/v5',{method: verb}); fetch(`${dynamic}`); const x='/low'; const escaped='\\/escaped'; const a='./relative'; const b='../parent'; const c='api/v6'; const prose='hello'; const dynamic='/v7/{id}';", "javascript")
	methods := make(map[string]map[string]bool)
	for _, candidate := range state.candidates {
		canonical, _ := canonicalAPIURL(candidate.url)
		if methods[canonical] == nil {
			methods[canonical] = make(map[string]bool)
		}
		methods[canonical][candidate.method] = true
		if strings.Contains(candidate.evidence.ObservedValue, "secret") {
			t.Fatal("evidence에 query 값이 남았다")
		}
	}
	if !methods["https://example.com/v1"][http.MethodGet] || !methods["https://example.com/v2"][http.MethodPost] || !methods["https://example.com/v3"][http.MethodGet] {
		t.Fatalf("methods = %#v", methods)
	}
	if !methods["https://example.com/escaped"]["UNKNOWN"] {
		t.Fatalf("escaped URL이 누락됨: %#v", methods)
	}
	if !methods["https://example.com/v4"][http.MethodPost] || !methods["https://example.com/v5"]["UNKNOWN"] {
		t.Fatalf("fetch method가 보존되지 않음: %#v", methods)
	}
	for _, raw := range []string{"https://example.com/app/relative", "https://example.com/parent", "https://example.com/app/api/v6"} {
		if !methods[raw]["UNKNOWN"] {
			t.Fatalf("상대 URL %q가 누락됨: %#v", raw, methods)
		}
	}
	if methods["https://example.com/app/hello"] != nil || methods["https://example.com/v7/%7Bid%7D"] != nil {
		t.Fatalf("일반 문장/동적 URL이 포함됨: %#v", methods)
	}
	for raw := range methods {
		if strings.Contains(raw, "dynamic") {
			t.Fatal("동적 template URL이 후보에 포함되었다")
		}
	}
}

func TestSwaggerConfigURLsStrictContext(t *testing.T) {
	base, _ := url.Parse("https://example.com/docs/")
	source := `const generic = {url: "/not-a-spec"}; SwaggerUIBundle({presets: [factory()], url: "/spec"}); Redoc.init("../redoc-spec", {});`
	got := swaggerConfigURLs(source, base)
	want := []string{"https://example.com/spec", "https://example.com/redoc-spec"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Swagger config URLs = %#v, want %#v", got, want)
	}
	if got := swaggerConfigURLs(`const generic = {url: "/not-a-spec"}`, base); len(got) != 0 {
		t.Fatalf("generic url 필드가 spec으로 오인됨: %#v", got)
	}
	if got := swaggerConfigURLs(`SwaggerUIBundle({url: "https://other.example/spec"})`, base); len(got) != 0 {
		t.Fatalf("cross-origin spec이 허용됨: %#v", got)
	}
}

func TestExtractJSOversizeIsRejected(t *testing.T) {
	state := &apiCollectState{allowed: map[string]bool{"https://example.com:443": true}, warnings: make(map[string]ScanWarning)}
	state.extractJS("https://example.com/app.js", strings.Repeat("x", (2<<20)+1)+`"/v1"`, "javascript")
	if len(state.candidates) != 0 || state.warnings["js_too_large"].Code == "" {
		t.Fatalf("oversize candidates/warnings = %#v / %#v", state.candidates, state.warnings)
	}
}

func TestParseOpenAPIJSONAndTemplates(t *testing.T) {
	allowed := map[string]bool{"https://example.com:443": true}
	body := []byte(`{"openapi":"3.1.0","servers":[{"url":"/v1"}],"paths":{"/pets/{id}":{"get":{}},"/pets":{"get":{},"post":{},"parameters":[]}}}`)
	version, candidates, err := parseOpenAPI(body, "https://example.com/openapi.json", allowed)
	if err != nil || version != "3.1.0" {
		t.Fatalf("parse = %q, %v", version, err)
	}
	if len(candidates) != 3 {
		t.Fatalf("candidates = %#v", candidates)
	}
	if candidates[0].url != "https://example.com/v1/pets" || candidates[0].method != http.MethodGet {
		t.Fatalf("first = %#v", candidates[0])
	}
	if !hasAPIPlaceholder(candidates[2].url) {
		t.Fatalf("template 후보가 유지되지 않았다: %#v", candidates)
	}
	if _, _, err := parseOpenAPI([]byte(`openapi: 3.0.0`), "https://example.com/openapi.yaml", allowed); err == nil {
		t.Fatal("YAML이 JSON으로 파싱되었다")
	}
}

func TestParseOpenAPISwaggerDefaultServerAndScope(t *testing.T) {
	allowed := map[string]bool{"https://example.com:443": true}
	swagger := []byte(`{"swagger":"2.0","basePath":"/v2","paths":{"/health":{"get":{},"parameters":[]}}}`)
	_, candidates, err := parseOpenAPI(swagger, "https://example.com/docs/swagger.json", allowed)
	if err != nil || len(candidates) != 1 || candidates[0].url != "https://example.com/v2/health" {
		t.Fatalf("swagger candidates = %#v, %v", candidates, err)
	}
	crossScope := []byte(`{"swagger":"2.0","host":"evil.example","schemes":["https"],"paths":{"/health":{"get":{}}}}`)
	_, candidates, err = parseOpenAPI(crossScope, "https://example.com/swagger.json", allowed)
	if err != nil || len(candidates) != 0 {
		t.Fatalf("cross-scope candidates = %#v, %v", candidates, err)
	}
	if _, _, err := parseOpenAPI([]byte(`{"openapi":"3.2.0","paths":{}}`), "https://example.com/openapi.json", allowed); err == nil {
		t.Fatal("지원하지 않는 OpenAPI 버전이 허용되었다")
	}
}

func TestAPICollectorDiscoversAndVerifiesObservedGETOnly(t *testing.T) {
	var postHits int
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<link href="/openapi.json"><script src="/app.js"></script>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch('/v1/users?token=secret'); axios.post('/v1/change')`)
	})
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"openapi":"3.0.0","paths":{"/v1/users":{"get":{}},"/v1/change":{"post":{}}}}`)
	})
	mux.HandleFunc("/v1/users", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	mux.HandleFunc("/v1/change", func(w http.ResponseWriter, r *http.Request) { postHits++; w.WriteHeader(http.StatusOK) })
	server := httptest.NewServer(mux)
	defer server.Close()
	u, _ := url.Parse(server.URL)
	port, _ := net.LookupPort("tcp", u.Port())
	collector := NewAPICollector()
	asset := model.Asset{Domain: u.Hostname(), Ports: []model.Port{{Target: u.Hostname(), Number: port, State: "open", Service: "http"}}}
	inventory, warnings := collector.Discover(context.Background(), ScanRequest{Target: u.Hostname(), Mode: ScanModeActive, Timeout: time.Second}, asset, nil)
	if !inventory.Performed || len(inventory.Documents) != 1 {
		t.Fatalf("inventory = %#v, warnings = %#v", inventory, warnings)
	}
	var users, change *model.APIEndpoint
	for i := range inventory.Endpoints {
		endpoint := &inventory.Endpoints[i]
		if endpoint.Path == "/v1/users" && endpoint.Method == http.MethodGet {
			users = endpoint
		}
		if endpoint.Path == "/v1/change" && endpoint.Method == http.MethodPost {
			change = endpoint
		}
	}
	if users == nil || !users.Verified || users.StatusCode != http.StatusUnauthorized {
		t.Fatalf("users = %#v", users)
	}
	if change == nil || change.Verified || postHits != 0 {
		t.Fatalf("change = %#v, postHits = %d", change, postHits)
	}
}

func TestClassifyAPIAddressesRejectsMixedAndDocumentation(t *testing.T) {
	if _, err := classifyAPIAddresses([]string{"127.0.0.1", "8.8.8.8"}, true); err == nil {
		t.Fatal("mixed address classes가 허용되었다")
	}
	if _, err := classifyAPIAddresses([]string{"192.0.2.1"}, true); err == nil {
		t.Fatal("documentation 주소가 허용되었다")
	}
	if got, err := classifyAPIAddresses([]string{"127.0.0.1"}, false); err != nil || got.class != "loopback" {
		t.Fatalf("loopback = %#v, %v", got, err)
	}
}

func TestRejectedDiscoveryIPSpecialUseMatrix(t *testing.T) {
	tests := []struct {
		name   string
		ip     string
		reject bool
	}{
		{"IPv4 unspecified", "0.0.0.1", true},
		{"IPv4 private", "10.0.0.1", false},
		{"IPv4 loopback", "127.0.0.1", false},
		{"IPv4 shared", "100.64.0.1", true},
		{"IPv4 link-local", "169.254.1.1", true},
		{"IPv4 protocol assignment", "192.0.0.1", true},
		{"IPv4 documentation", "198.51.100.1", true},
		{"IPv4 benchmark", "198.18.0.1", true},
		{"IPv4 multicast", "224.0.0.1", true},
		{"IPv4 reserved", "240.0.0.1", true},
		{"IPv4 public", "8.8.8.8", false},
		{"IPv6 unspecified", "::", true},
		{"IPv6 loopback", "::1", false},
		{"IPv6 private", "fd00::1", false},
		{"IPv6 link-local", "fe80::1", true},
		{"IPv6 discard", "100::1", true},
		{"IPv6 Teredo", "2001::1", true},
		{"IPv6 benchmark", "2001:2::1", true},
		{"IPv6 ORCHID", "2001:20::1", true},
		{"IPv6 documentation", "2001:db8::1", true},
		{"IPv6 6to4", "2002::1", true},
		{"IPv6 documentation 3fff", "3fff::1", true},
		{"IPv6 multicast", "ff02::1", true},
		{"IPv6 public", "2606:4700:4700::1111", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rejectedDiscoveryIP(net.ParseIP(tt.ip)); got != tt.reject {
				t.Fatalf("rejectedDiscoveryIP(%s) = %t, want %t", tt.ip, got, tt.reject)
			}
		})
	}
}

func TestAPICollectorPreservesHostAndRejectsRebinding(t *testing.T) {
	var receivedHost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	asset := model.Asset{DNSRecords: []model.DNSRecord{{Type: "A", Value: "127.0.0.1"}}, Ports: []model.Port{{Target: "127.0.0.1", Number: port, Service: "http"}}}
	collector := NewAPICollector()
	collector.resolver = staticHostResolver{"target.test": {"127.0.0.1"}}
	inventory, _ := collector.Discover(context.Background(), ScanRequest{Target: "target.test", Mode: ScanModeActive}, asset, nil)
	if !inventory.Performed || receivedHost != net.JoinHostPort("target.test", u.Port()) {
		t.Fatalf("performed/Host = %t / %q", inventory.Performed, receivedHost)
	}

	rebinding := NewAPICollector()
	rebinding.resolver = &sequenceAPIResolver{answers: [][]string{{"127.0.0.1"}, {"8.8.8.8"}}}
	_, warnings := rebinding.Discover(context.Background(), ScanRequest{Target: "target.test", Mode: ScanModeActive, AllowPublic: true}, asset, nil)
	if len(warnings) == 0 {
		t.Fatal("DNS 주소 클래스 변경이 경고 없이 허용되었다")
	}
}

func TestBuildAPIOriginsRootThenSharedIPSubdomainAndHTTPOnly(t *testing.T) {
	asset := model.Asset{
		DNSRecords: []model.DNSRecord{{Type: "A", Value: "10.0.0.1"}},
		Subdomains: []model.Subdomain{{Name: "api.example.test", IPs: []string{"10.0.0.1"}}},
		Ports: []model.Port{
			{Target: "10.0.0.1", Number: 8080, Service: "http-alt"},
			{Target: "10.0.0.1", Number: 22, Service: "ssh"},
		},
	}
	origins := buildAPIOrigins("example.test", asset, []string{"https://seed.example.test/path"})
	got := make([]string, 0, len(origins))
	for _, origin := range origins {
		got = append(got, origin.url.String())
	}
	want := []string{"https://seed.example.test/", "http://example.test:8080/", "http://api.example.test:8080/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("origins = %#v, want %#v", got, want)
	}
}

func TestBuildAPIOriginsIPv6DefaultPort(t *testing.T) {
	asset := model.Asset{Ports: []model.Port{{Target: "::1", Number: 80, Service: "http"}}}
	origins := buildAPIOrigins("::1", asset, nil)
	if len(origins) != 1 || origins[0].url.String() != "http://[::1]/" {
		t.Fatalf("IPv6 origins = %#v", origins)
	}
}

func TestMergeAPIEndpointsDeterministicAndNucleiPriority(t *testing.T) {
	candidates := []apiCandidate{
		{url: "HTTP://Example.COM:80/v1?q=secret", method: "GET", source: "javascript", verification: "candidate", confidence: "medium", evidence: newAPIEvidence("js", "http://example.com/app.js", "fetch", "/v1?q=secret")},
		{url: "http://example.com/v1", method: "GET", source: "openapi:observed:200:application/json", verification: "observed", confidence: "high", evidence: newAPIEvidence("http_response", "http://example.com/v1", "status", "200")},
		{url: "http://example.com/v1", method: "UNKNOWN", source: "javascript", verification: "candidate", confidence: "low"},
	}
	endpoints := mergeAPIEndpoints(candidates)
	if len(endpoints) != 2 || endpoints[0].Method != "GET" || !endpoints[0].Verified || endpoints[1].Method != "UNKNOWN" {
		t.Fatalf("endpoints = %#v", endpoints)
	}
	urls := nucleiAPIURLs([]string{"http://example.com/v1?seed=1"}, endpoints)
	if !reflect.DeepEqual(urls, []string{"http://example.com/v1"}) {
		t.Fatalf("nuclei URLs = %#v", urls)
	}
}

func TestNucleiAPIURLsExplicitPriorityAndMaximum(t *testing.T) {
	var endpoints []model.APIEndpoint
	var explicit []string
	for i := 0; i < 60; i++ {
		raw := fmt.Sprintf("http://example.com/v%d", i)
		endpoints = append(endpoints, model.APIEndpoint{URL: raw, Verified: true})
		if i >= 55 {
			explicit = append(explicit, raw)
		}
	}
	urls := nucleiAPIURLs(explicit, endpoints)
	if len(urls) != 50 || urls[0] != "http://example.com/v55" || urls[4] != "http://example.com/v59" {
		t.Fatalf("nuclei priority/max = %d %#v", len(urls), urls[:min(len(urls), 6)])
	}
}

func TestNucleiAPIURLsRejectsUnverifiedAndTemplates(t *testing.T) {
	endpoints := []model.APIEndpoint{
		{URL: "http://example.test/unverified", Verified: false},
		{URL: "http://example.test/users/{id}", Verified: true},
		{URL: "http://example.test/observed", Verified: true},
	}
	if got := nucleiAPIURLs(nil, endpoints); !reflect.DeepEqual(got, []string{"http://example.test/observed"}) {
		t.Fatalf("eligible nuclei URLs = %#v", got)
	}
}

func TestValidatedAPIScannerRevalidatesBeforeNuclei(t *testing.T) {
	recorder := &recordingURLScanner{}
	scanner := &validatedAPIScanner{
		scanner:  recorder,
		resolver: staticHostResolver{"api.example.test": {"8.8.8.8"}},
		request:  ScanRequest{Target: "example.test", Mode: ScanModeActive},
	}
	if _, err := scanner.ScanURLs(context.Background(), []string{"http://api.example.test/v1"}); err == nil {
		t.Fatal("nuclei 직전 공인 IP 재검증이 누락되었다")
	}
	if len(recorder.urls) != 0 {
		t.Fatalf("검증 실패 URL이 nuclei로 전달됨: %#v", recorder.urls)
	}
	scanner.resolver = staticHostResolver{"api.example.test": {"127.0.0.1"}}
	if _, err := scanner.ScanURLs(context.Background(), []string{"http://api.example.test/v1"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(recorder.urls, []string{"http://api.example.test/v1"}) {
		t.Fatalf("validated URLs = %#v", recorder.urls)
	}
}

func newAPIStateForURL(raw string) *apiCollectState {
	u, _ := url.Parse(raw)
	collector := NewAPICollector()
	collector.resolver = staticHostResolver{u.Hostname(): {u.Hostname()}}
	return &apiCollectState{
		collector: collector,
		req:       ScanRequest{Mode: ScanModeActive},
		allowed:   map[string]bool{originKey(u): true},
		snapshots: make(map[string]apiSnapshot),
		warnings:  make(map[string]ScanWarning),
	}
}

func TestAPIDiscoveryRequestBodyAggregateAndVerificationBounds(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, strings.Repeat("x", 32))
	}))
	defer server.Close()

	state := newAPIStateForURL(server.URL)
	if _, _, _, _, err := state.get(context.Background(), server.URL, 8); err == nil {
		t.Fatal("본문 크기 상한을 넘은 응답이 허용되었다")
	}
	if state.bytes != 9 {
		t.Fatalf("overflow detection bytes = %d, want 9", state.bytes)
	}
	state = newAPIStateForURL(server.URL)
	state.requests = maxAPIRequests
	if _, _, _, _, err := state.get(context.Background(), server.URL, 64); err == nil || state.warnings["api_request_cap"].Code == "" {
		t.Fatalf("request cap = %v, warnings = %#v", err, state.warnings)
	}
	state = newAPIStateForURL(server.URL)
	state.bytes = maxAPIAggregate - 4
	if _, _, _, _, err := state.get(context.Background(), server.URL, 64); err == nil || state.warnings["api_response_bytes_cap"].Code == "" {
		t.Fatalf("aggregate cap = %v, warnings = %#v", err, state.warnings)
	}
	if state.bytes != maxAPIAggregate {
		t.Fatalf("aggregate bytes = %d, want %d", state.bytes, maxAPIAggregate)
	}

	state = newAPIStateForURL(server.URL)
	state.verified = maxAPIVerifications
	state.candidates = []apiCandidate{{url: server.URL + "/candidate", method: http.MethodGet, source: "test", verification: "candidate", confidence: "low"}}
	state.verifyCandidates(context.Background())
	if state.requests != 0 || state.warnings["api_verification_cap"].Code == "" {
		t.Fatalf("verification cap requests=%d warnings=%#v", state.requests, state.warnings)
	}
}

func TestAPIDiscoveryApprovedBounds(t *testing.T) {
	if maxAPIOrigins != 64 || maxAPIRequests != 256 || maxAPIHTMLPages != 64 || maxAPIScripts != 64 || maxAPIDocuments != 16 || maxAPIVerifications != 64 {
		t.Fatal("request/object bounds changed")
	}
	if maxAPIEndpoints != 500 || maxAPIRawURLs != 1024 || maxAPIURLLength != 2048 || maxAPIAggregate != 32<<20 || maxAPIEvidence != 8 || maxAPIEvidenceText != 256 {
		t.Fatal("inventory/evidence bounds changed")
	}
}

func TestAPICollectorEnforcesHTMLJSAndOpenAPIBodyCaps(t *testing.T) {
	tests := []struct {
		name        string
		handler     http.Handler
		warningCode string
	}{
		{
			name: "HTML",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, strings.Repeat("x", (1<<20)+1))
			}),
			warningCode: "html_fetch_failed",
		},
		{
			name: "JavaScript",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<script src="/app.js"></script>`)
					return
				}
				if r.URL.Path != "/app.js" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/javascript")
				fmt.Fprint(w, strings.Repeat("x", (2<<20)+1))
			}),
			warningCode: "js_fetch_failed",
		},
		{
			name: "OpenAPI",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<link href="/openapi.json">`)
					return
				}
				if r.URL.Path != "/openapi.json" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, strings.Repeat("x", (4<<20)+1))
			}),
			warningCode: "openapi_fetch_failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.handler)
			defer server.Close()
			u, _ := url.Parse(server.URL)
			port, _ := strconv.Atoi(u.Port())
			asset := model.Asset{Ports: []model.Port{{Target: u.Hostname(), Number: port, Service: "http"}}}
			_, warnings := NewAPICollector().Discover(context.Background(), ScanRequest{Target: u.Hostname(), Mode: ScanModeActive}, asset, nil)
			found := false
			for _, warning := range warnings {
				found = found || warning.Code == tt.warningCode
			}
			if !found {
				t.Fatalf("warnings = %#v, want %s", warnings, tt.warningCode)
			}
		})
	}
}

func TestFailedAndOversizedResponsesConsumeAttemptAndAggregateBudgets(t *testing.T) {
	t.Run("failed HTML", func(t *testing.T) {
		var hits atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			if r.URL.Path == "/" {
				for i := 0; i < maxAPIHTMLPages+20; i++ {
					fmt.Fprintf(w, `<a href="/failure/%d">p</a>`, i)
				}
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "failed")
		}))
		defer server.Close()
		u, _ := url.Parse(server.URL)
		state := newAPIStateForURL(server.URL)
		state.crawlOrigin(context.Background(), apiOrigin{url: u, root: true})
		if state.htmlPages != maxAPIHTMLPages || state.requests != maxAPIHTMLPages || hits.Load() != maxAPIHTMLPages {
			t.Fatalf("failed HTML attempts/requests/hits = %d/%d/%d", state.htmlPages, state.requests, hits.Load())
		}
	})

	t.Run("HTML", func(t *testing.T) {
		var hits atomic.Int32
		overflow := strings.Repeat("x", (1<<20)+1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			if r.URL.Path == "/" {
				for i := 0; i < maxAPIHTMLPages+20; i++ {
					fmt.Fprintf(w, `<a href="/page/%d">p</a>`, i)
				}
				return
			}
			fmt.Fprint(w, overflow)
		}))
		defer server.Close()
		u, _ := url.Parse(server.URL)
		state := newAPIStateForURL(server.URL)
		state.crawlOrigin(context.Background(), apiOrigin{url: u, root: true})
		if state.htmlPages != maxAPIHTMLPages || state.bytes > maxAPIAggregate || state.requests > maxAPIHTMLPages {
			t.Fatalf("HTML attempts/bytes/requests = %d/%d/%d", state.htmlPages, state.bytes, state.requests)
		}
		if hits.Load() >= maxAPIHTMLPages || state.warnings["api_response_bytes_cap"].Code == "" {
			t.Fatalf("HTML hits/warnings = %d/%#v", hits.Load(), state.warnings)
		}
	})

	t.Run("JavaScript", func(t *testing.T) {
		var hits atomic.Int32
		overflow := strings.Repeat("x", (2<<20)+1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html")
				for i := 0; i < maxAPIScripts+20; i++ {
					fmt.Fprintf(w, `<script src="/script/%d"></script>`, i)
				}
				return
			}
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, overflow)
		}))
		defer server.Close()
		u, _ := url.Parse(server.URL)
		state := newAPIStateForURL(server.URL)
		state.crawlOrigin(context.Background(), apiOrigin{url: u, root: true})
		if state.scripts != maxAPIScripts || state.bytes > maxAPIAggregate || state.requests > maxAPIScripts+1 {
			t.Fatalf("script attempts/bytes/requests = %d/%d/%d", state.scripts, state.bytes, state.requests)
		}
		if hits.Load() >= maxAPIScripts+1 || state.warnings["api_response_bytes_cap"].Code == "" {
			t.Fatalf("script hits/warnings = %d/%#v", hits.Load(), state.warnings)
		}
	})

	t.Run("OpenAPI", func(t *testing.T) {
		var hits atomic.Int32
		overflow := strings.Repeat("x", (4<<20)+1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path == "/" {
				w.Header().Set("Content-Type", "text/html")
				for i := 0; i < maxAPIDocuments+10; i++ {
					fmt.Fprintf(w, `<link href="/openapi-%d.json">`, i)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, overflow)
		}))
		defer server.Close()
		u, _ := url.Parse(server.URL)
		state := newAPIStateForURL(server.URL)
		state.crawlOrigin(context.Background(), apiOrigin{url: u, root: true})
		if state.docs != maxAPIDocuments || state.bytes > maxAPIAggregate || state.requests > maxAPIDocuments+1 {
			t.Fatalf("document attempts/bytes/requests = %d/%d/%d", state.docs, state.bytes, state.requests)
		}
		if hits.Load() >= maxAPIDocuments+1 || state.warnings["api_response_bytes_cap"].Code == "" {
			t.Fatalf("document hits/warnings = %d/%#v", hits.Load(), state.warnings)
		}
	})

	t.Run("verification", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "missing")
		}))
		defer server.Close()
		state := newAPIStateForURL(server.URL)
		for i := 0; i < maxAPIVerifications+20; i++ {
			state.candidates = append(state.candidates, apiCandidate{url: fmt.Sprintf("%s/v/%d", server.URL, i), method: http.MethodGet, source: "test", verification: "candidate", confidence: "low"})
		}
		state.verifyCandidates(context.Background())
		if state.verified != maxAPIVerifications || state.requests != maxAPIVerifications {
			t.Fatalf("verification attempts/requests = %d/%d", state.verified, state.requests)
		}
	})
}

func TestAPIDiscoveryOriginDocumentAndEndpointBounds(t *testing.T) {
	var explicit []string
	for port := 10000; port < 10100; port++ {
		explicit = append(explicit, fmt.Sprintf("http://example.test:%d/path", port))
	}
	if got := len(buildAPIOrigins("example.test", model.Asset{}, explicit)); got != maxAPIOrigins {
		t.Fatalf("origin count = %d, want %d", got, maxAPIOrigins)
	}

	state := &apiCollectState{allowed: map[string]bool{"https://example.test:443": true}, warnings: make(map[string]ScanWarning), docs: maxAPIDocuments}
	state.addDocumentCandidate("https://example.test/spec", "test")
	if len(state.pendingDocuments) != 0 || state.warnings["openapi_document_cap"].Code == "" {
		t.Fatalf("document cap = %#v / %#v", state.pendingDocuments, state.warnings)
	}

	var candidates []apiCandidate
	for i := 0; i < maxAPIEndpoints+100; i++ {
		candidates = append(candidates, apiCandidate{url: fmt.Sprintf("https://example.test/v/%d", i), method: http.MethodGet, source: "test", verification: "candidate", confidence: "low"})
	}
	if got := len(mergeAPIEndpoints(candidates)); got != maxAPIEndpoints {
		t.Fatalf("endpoint count = %d, want %d", got, maxAPIEndpoints)
	}
	var evidenceCandidates []apiCandidate
	for i := 0; i < maxAPIEvidence+3; i++ {
		evidenceCandidates = append(evidenceCandidates, apiCandidate{url: "https://example.test/v1", method: http.MethodGet, source: "test", verification: "candidate", confidence: "low", evidence: newAPIEvidence("test", "https://example.test/app.js", fmt.Sprintf("line-%d", i), "/v1")})
	}
	if got := len(mergeAPIEndpoints(evidenceCandidates)[0].Evidence); got != maxAPIEvidence {
		t.Fatalf("evidence count = %d, want %d", got, maxAPIEvidence)
	}
}

func TestOpenAPIFallbackIsLimitedToSixRootRequests(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	u, _ := url.Parse(server.URL)
	state := newAPIStateForURL(server.URL)
	state.origins = []apiOrigin{{url: u, root: true}, {url: u, root: true}, {url: u, root: true}}
	state.discoverFallbackDocuments(context.Background())
	if state.fallback != 6 || state.requests != 6 {
		t.Fatalf("fallback/requests = %d/%d, want 6/6", state.fallback, state.requests)
	}
}

func TestAPIDiscoveryHTMLScriptPageAndQueueBounds(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/script/") {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `const value = "safe";`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			for i := 0; i < maxAPIScripts+1; i++ {
				fmt.Fprintf(w, `<script src="/script/%d"></script>`, i)
			}
			for i := 0; i < maxAPIRawURLs+100; i++ {
				fmt.Fprintf(w, `<a href="/page/%d">p</a>`, i)
			}
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	state := newAPIStateForURL(server.URL)
	state.crawlOrigin(context.Background(), apiOrigin{url: &url.URL{Scheme: "http", Host: u.Host, Path: "/"}, root: true})
	if state.scripts != maxAPIScripts || state.rawURLs > maxAPIRawURLs || state.htmlPages > maxAPIHTMLPages {
		t.Fatalf("bounds scripts=%d raw=%d pages=%d", state.scripts, state.rawURLs, state.htmlPages)
	}
	if state.warnings["api_script_cap"].Code == "" || state.warnings["api_html_cap"].Code == "" {
		t.Fatalf("bound warnings = %#v", state.warnings)
	}
}

func TestAPIHTTPRedirectCancellationAndInvalidURL(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/one":
			http.Redirect(w, r, "/two", http.StatusFound)
		case "/two":
			http.Redirect(w, r, "/three", http.StatusTemporaryRedirect)
		case "/three":
			http.Redirect(w, r, "/ok", http.StatusPermanentRedirect)
		case "/too-many-1":
			http.Redirect(w, r, "/too-many-2", http.StatusFound)
		case "/too-many-2":
			http.Redirect(w, r, "/too-many-3", http.StatusFound)
		case "/too-many-3":
			http.Redirect(w, r, "/too-many-4", http.StatusFound)
		case "/too-many-4":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/cross":
			u, _ := url.Parse(server.URL)
			http.Redirect(w, r, "http://localhost:"+u.Port()+"/ok", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ok")
		}
	}))
	defer server.Close()
	state := newAPIStateForURL(server.URL)
	if body, finalURL, _, _, err := state.get(context.Background(), server.URL+"/one", 64); err != nil || string(body) != "ok" || !strings.HasSuffix(finalURL, "/ok") {
		t.Fatalf("redirect chain = %q %q %v", body, finalURL, err)
	}
	if _, _, _, _, err := state.get(context.Background(), server.URL+"/loop", 64); err == nil {
		t.Fatal("redirect loop가 허용되었다")
	}
	if _, _, _, _, err := state.get(context.Background(), server.URL+"/cross", 64); err == nil {
		t.Fatal("cross-origin redirect가 허용되었다")
	}
	if _, _, _, _, err := state.get(context.Background(), server.URL+"/too-many-1", 64); err == nil {
		t.Fatal("redirect hop 상한 초과가 허용되었다")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, _, err := state.get(canceled, server.URL+"/ok", 64); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request error = %v", err)
	}

	for _, raw := range []string{"ftp://example.test/x", "http://user@example.test/x", "http://example.test/x#fragment", "//example.test/x", "http://example.test:0/x"} {
		if _, err := validateDiscoveryURL(raw); err == nil {
			t.Errorf("validateDiscoveryURL(%q)가 성공함", raw)
		}
	}
}

func TestAPICollectorHonorsParentDeadlineAndDNSFailure(t *testing.T) {
	collector := NewAPICollector()
	collector.resolver = blockingAPIResolver{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	inventory, warnings := collector.Discover(ctx, ScanRequest{Target: "example.test", Mode: ScanModeActive}, model.Asset{Ports: []model.Port{{Target: "example.test", Number: 80, Service: "http"}}}, nil)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("canceled discovery took %s", elapsed)
	}
	if !inventory.Performed || len(warnings) == 0 || warnings[0].Code != "origin_rejected" {
		t.Fatalf("deadline inventory/warnings = %#v / %#v", inventory, warnings)
	}

	collector = NewAPICollector()
	collector.resolver = staticHostResolver{}
	_, warnings = collector.Discover(context.Background(), ScanRequest{Target: "missing.example", Mode: ScanModeActive}, model.Asset{Ports: []model.Port{{Target: "missing.example", Number: 80, Service: "http"}}}, nil)
	if len(warnings) == 0 || warnings[0].Code != "origin_rejected" {
		t.Fatalf("DNS failure warnings = %#v", warnings)
	}
}

func TestAPICollectorRecordsYAMLAndMIMEIssues(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<link href="/openapi.yaml"><script>SwaggerUIBundle({url: "/spec"})</script>`)
		case "/openapi.yaml":
			w.Header().Set("Content-Type", "application/yaml")
			fmt.Fprint(w, "openapi: 3.0.0")
		case "/spec":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	asset := model.Asset{Ports: []model.Port{{Target: u.Hostname(), Number: port, Service: "http"}}}
	inventory, warnings := NewAPICollector().Discover(context.Background(), ScanRequest{Target: u.Hostname(), Mode: ScanModeActive}, asset, nil)
	statuses := make(map[string]string)
	for _, document := range inventory.Documents {
		statuses[document.URL] = document.ParseStatus
	}
	if statuses[server.URL+"/openapi.yaml"] != "unsupported_yaml" || statuses[server.URL+"/spec"] != "unsupported_content_type" {
		t.Fatalf("document statuses = %#v", statuses)
	}
	codes := make(map[string]bool)
	for _, warning := range warnings {
		codes[warning.Code] = true
	}
	if !codes["openapi_yaml_unsupported"] || !codes["openapi_mime_unsupported"] {
		t.Fatalf("warning codes = %#v", codes)
	}
}

func TestObservedAPIStatusMatrix(t *testing.T) {
	for _, status := range []int{200, 204, 401, 403, 405, 415, 422, 429, 500, 599} {
		if !observedAPIStatus(status) {
			t.Errorf("status %d should be observed", status)
		}
	}
	for _, status := range []int{100, 300, 302, 400, 404, 410, 418} {
		if observedAPIStatus(status) {
			t.Errorf("status %d should remain unverified", status)
		}
	}
}

func TestAPICollectorPreservesTLSSNI(t *testing.T) {
	var mu sync.Mutex
	var gotSNI string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "ok")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		gotSNI = info.ServerName
		mu.Unlock()
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	u, _ := url.Parse(server.URL)
	port, _ := strconv.Atoi(u.Port())
	collector := NewAPICollector()
	collector.resolver = staticHostResolver{"example.com": {"127.0.0.1"}}
	collector.tls = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	asset := model.Asset{DNSRecords: []model.DNSRecord{{Type: "A", Value: "127.0.0.1"}}, Ports: []model.Port{{Target: "127.0.0.1", Number: port, Service: "https"}}}
	collector.Discover(context.Background(), ScanRequest{Target: "example.com", Mode: ScanModeActive}, asset, nil)
	mu.Lock()
	defer mu.Unlock()
	if gotSNI != "example.com" {
		t.Fatalf("TLS SNI = %q, want example.com", gotSNI)
	}
}
