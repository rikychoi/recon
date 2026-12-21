package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

type staticHostResolver map[string][]string

func (r staticHostResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	values, ok := r[host]
	if !ok {
		return nil, errors.New("not found")
	}
	return append([]string(nil), values...), nil
}

func TestValidateAPIURLs(t *testing.T) {
	runner := NewScanRunner(nil)
	runner.resolver = staticHostResolver{"api.example.com": {"127.0.0.1"}}
	req := ScanRequest{Target: "Example.COM.", Mode: ScanModeActive, APIURLs: []string{"http://api.example.com/v1?q=1", "http://api.example.com/v1?q=1"}, Timeout: time.Second}
	if err := runner.Validate(context.Background(), req); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	got, err := validateAPIURLs(context.Background(), req, runner.resolver)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://api.example.com/v1?q=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("URLs = %#v, want %#v", got, want)
	}

	req.APIURLs = []string{"http://evil-example.com/v1"}
	if err := runner.Validate(context.Background(), req); err == nil {
		t.Fatal("target 밖 URL이 허용되었다")
	}
	req.APIURLs = []string{"http://api.example.com/v1"}
	runner.resolver = staticHostResolver{"api.example.com": {"8.8.8.8"}}
	if err := runner.Validate(context.Background(), req); err == nil {
		t.Fatal("공인 IP URL이 allow_public 없이 허용되었다")
	}
}

func TestValidateAPIURLsRejectsInvalidHostnames(t *testing.T) {
	overlongLabel := strings.Repeat("a", 64) + ".example.com"
	overlongHost := strings.Repeat("a.", 126) + "aa"
	for _, host := range []string{
		"_api.example.com",
		"한글.example.com",
		"-api.example.com",
		"api-.example.com",
		"api..example.com",
		overlongLabel,
		overlongHost,
	} {
		t.Run(host, func(t *testing.T) {
			req := ScanRequest{Target: "example.com", Mode: ScanModeActive, APIURLs: []string{"http://" + host + "/v1"}, Timeout: time.Second, AllowPublic: true}
			if _, err := validateAPIURLs(context.Background(), req, staticHostResolver{}); err == nil {
				t.Fatalf("잘못된 API URL 호스트 %q가 허용됨", host)
			}
		})
	}
}

func TestValidateAPIURLsPreservesExactIPTargetSemantics(t *testing.T) {
	tests := []struct {
		target string
		url    string
		host   string
	}{
		{"127.0.0.1", "http://127.0.0.1/v1", "127.0.0.1"},
		{"::1", "http://[::1]/v1", "::1"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			req := ScanRequest{Target: tt.target, Mode: ScanModeActive, APIURLs: []string{tt.url}, Timeout: time.Second}
			if _, err := validateAPIURLs(context.Background(), req, staticHostResolver{tt.host: {tt.target}}); err != nil {
				t.Fatalf("정확히 일치하는 IP URL이 거부됨: %v", err)
			}
			req.APIURLs = []string{"http://localhost/v1"}
			if _, err := validateAPIURLs(context.Background(), req, staticHostResolver{"localhost": {tt.target}}); err == nil {
				t.Fatal("IP target에 호스트명 URL이 허용됨")
			}
		})
	}
}

type fakePlanBuilder struct {
	closeCount *int
	api        APIScanner
}

func (b fakePlanBuilder) Build(context.Context, ScanRequest, io.Writer) (*ScanPlan, error) {
	return &ScanPlan{Orchestrator: NewOrchestrator(nil, nil, nil), API: b.api, closeFn: func() { *b.closeCount++ }}, nil
}

type failingAPIScanner struct{}

func (failingAPIScanner) ScanURLs(context.Context, []string) ([]model.Vulnerability, error) {
	return nil, errors.New("api failure")
}

type orderedVulnerabilityScanner struct{ order *[]string }

func (s orderedVulnerabilityScanner) Scan(context.Context, []model.Port) ([]model.Vulnerability, error) {
	*s.order = append(*s.order, "host-wide")
	return nil, nil
}

type orderedAPIDiscoverer struct{ order *[]string }

func (d orderedAPIDiscoverer) Discover(context.Context, ScanRequest, model.Asset, []string) (model.APIInventory, []ScanWarning) {
	*d.order = append(*d.order, "discovery")
	return model.APIInventory{Performed: true, Endpoints: []model.APIEndpoint{{URL: "http://127.0.0.1/v1", Method: http.MethodGet, Verified: true, Verification: "observed"}}}, nil
}

type orderedAPIScanner struct{ order *[]string }

func (s orderedAPIScanner) ScanURLs(context.Context, []string) ([]model.Vulnerability, error) {
	*s.order = append(*s.order, "endpoint-nuclei")
	return nil, nil
}

type orderedPlanBuilder struct{ order *[]string }

func (b orderedPlanBuilder) Build(context.Context, ScanRequest, io.Writer) (*ScanPlan, error) {
	orch := NewOrchestrator(nil, nil, orderedVulnerabilityScanner{order: b.order})
	return &ScanPlan{Orchestrator: orch, Discovery: orderedAPIDiscoverer{order: b.order}, API: orderedAPIScanner{order: b.order}}, nil
}

func TestScanRunnerBuildsInventoryBeforeEndpointNuclei(t *testing.T) {
	var order []string
	runner := NewScanRunner(orderedPlanBuilder{order: &order})
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"host-wide", "discovery", "endpoint-nuclei"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("execution order = %#v, want %#v", order, want)
	}
	if !outcome.Result.API.Performed || !outcome.Result.API.Endpoints[0].Verified {
		t.Fatalf("API inventory = %#v", outcome.Result.API)
	}
}

func TestScanRunnerClosesPlanOnce(t *testing.T) {
	closed := 0
	runner := NewScanRunner(fakePlanBuilder{closeCount: &closed})
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModePassive, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Result.Target != "127.0.0.1" {
		t.Fatalf("target = %q", outcome.Result.Target)
	}
	if outcome.Result.API.Performed {
		t.Fatal("passive 실행이 API 탐색을 수행한 것으로 표시되었다")
	}
	if closed != 1 {
		t.Fatalf("Close 호출 = %d, want 1", closed)
	}
}

func TestNormalizeTarget(t *testing.T) {
	for _, invalid := range []string{" example.com", "https://example.com", "a/b", "한글.example"} {
		if _, err := normalizeTarget(invalid); err == nil {
			t.Errorf("normalizeTarget(%q)가 성공했다", invalid)
		}
	}
	if got, err := normalizeTarget("Example.COM."); err != nil || got != "example.com" {
		t.Fatalf("got %q, %v", got, err)
	}
}

type fakePlanSession struct {
	closed   int
	startErr error
}

func (s *fakePlanSession) Start(context.Context) error                    { return s.startErr }
func (*fakePlanSession) RunMSF(context.Context, []string) (string, error) { return "", nil }
func (s *fakePlanSession) Close() error                                   { s.closed++; return nil }
func (*fakePlanSession) SetProgress(io.Writer)                            {}

func TestScanPlanModes(t *testing.T) {
	builder := NewScanPlanBuilder()
	builder.toolPath = func(name string) string { return "/tools/" + name }
	session := &fakePlanSession{}
	builder.newSession = func(string) planMSFSession { return session }
	passive, err := builder.Build(context.Background(), ScanRequest{Mode: ScanModePassive}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if passive.Orchestrator.port != nil || passive.Orchestrator.vuln != nil || passive.API != nil || passive.Discovery != nil || passive.Enricher != nil {
		t.Fatal("passive 계획에 능동 단계가 포함되었다")
	}
	if passive.Orchestrator.takeover == nil {
		t.Fatal("passive takeover가 누락되었다")
	}

	active, err := builder.Build(context.Background(), ScanRequest{Mode: ScanModeActive}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := active.Orchestrator.port.(*NmapScanner); !ok {
		t.Fatalf("active port = %T", active.Orchestrator.port)
	}
	multi, ok := active.Orchestrator.vuln.(*MultiScanner)
	if !ok || len(multi.scanners) != 2 {
		t.Fatalf("active vuln = %#v", active.Orchestrator.vuln)
	}
	if _, ok := multi.scanners[0].(*NucleiScanner); !ok {
		t.Fatalf("scanner[0] = %T", multi.scanners[0])
	}
	if _, ok := multi.scanners[1].(*MSFSearchScanner); !ok {
		t.Fatalf("scanner[1] = %T", multi.scanners[1])
	}
	if active.API == nil || active.Discovery == nil || active.Enricher == nil {
		t.Fatal("active API discovery/enricher가 누락되었다")
	}
	active.Close()
	active.Close()
	if session.closed != 1 {
		t.Fatalf("session Close = %d, want 1", session.closed)
	}
}

func TestScanPlanSessionFallback(t *testing.T) {
	builder := NewScanPlanBuilder()
	builder.toolPath = func(name string) string { return "/tools/" + name }
	session := &fakePlanSession{startErr: errors.New("start failed")}
	builder.newSession = func(string) planMSFSession { return session }
	plan, err := builder.Build(context.Background(), ScanRequest{Mode: ScanModeActive}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if session.closed != 1 {
		t.Fatalf("failed session Close = %d", session.closed)
	}
	if len(plan.Warnings) != 1 || plan.Warnings[0].Code != "msf_session_fallback" {
		t.Fatalf("warnings = %#v", plan.Warnings)
	}
	plan.Close()
	if session.closed != 1 {
		t.Fatalf("fallback plan이 session을 다시 닫았다: %d", session.closed)
	}
}
