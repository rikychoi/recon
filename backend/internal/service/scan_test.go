package service

import (
	"context"
	"errors"
	"fmt"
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
	return &ScanPlan{Orchestrator: NewOrchestrator(nil, nil, nil), Interfaces: emptyInterfaceCapability{}, API: b.api, closeFn: func() { *b.closeCount++ }}, nil
}

type emptyInterfaceCapability struct{}

func (emptyInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	meta := completedMeta(model.CapabilityInterfaces, "interface_artifact", "i-empty")
	if input.AssetSource != nil {
		meta.Inputs = []model.ArtifactRef{input.AssetSource.Meta.Ref()}
	}
	return model.InterfaceArtifact{Meta: meta, Origins: input.Origins}, nil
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
	return model.APIInventory{Performed: true, Endpoints: []model.APIEndpoint{{URL: "http://127.0.0.1/v1", Method: http.MethodGet, Verification: "documented"}}}, nil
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

func TestScanRunnerDoesNotPromoteDiscoveryEndpointsToNuclei(t *testing.T) {
	var order []string
	runner := NewScanRunner(orderedPlanBuilder{order: &order})
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"host-wide"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("execution order = %#v, want %#v", order, want)
	}
	if outcome.Result.API.Performed {
		t.Fatalf("legacy untyped discovery must not be invoked by typed runner: %#v", outcome.Result.API)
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
	if !outcome.Result.API.Performed {
		t.Fatal("passive 실행이 API 탐색을 수행하지 않은 것으로 표시되었다")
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

func TestValidateOriginURLAndModes(t *testing.T) {
	runner := NewScanRunner(nil)
	runner.resolver = staticHostResolver{"api.example.com": {"127.0.0.1"}, "example.com": {"8.8.8.8"}}
	for _, mode := range []ScanMode{ScanModePassive, ScanModeAPI, ScanModeActive} {
		req := ScanRequest{Target: "example.com", Mode: mode, OriginURL: "https://api.example.com:8443/", Timeout: time.Second}
		if err := runner.Validate(context.Background(), req); err != nil {
			t.Fatalf("mode %s: %v", mode, err)
		}
		if mode != ScanModeActive {
			req.APIURLs = []string{"https://api.example.com/v1"}
			if err := runner.Validate(context.Background(), req); err == nil {
				t.Fatalf("%s accepted active assessment URL", mode)
			}
		}
	}
	for _, raw := range []string{"http://api.example.com/v1", "ftp://api.example.com/", "http://api.example.com/?q=1", "http://api.example.com/?", "http://api.example.com/#", "http://user@api.example.com/", "http://evil-example.com/", "http://api.example.com:0/", "http://api.example.com:65536/"} {
		req := ScanRequest{Target: "example.com", Mode: ScanModeAPI, OriginURL: raw, Timeout: time.Second}
		if err := runner.Validate(context.Background(), req); err == nil {
			t.Fatalf("accepted invalid origin %q", raw)
		}
	}
	if err := runner.Validate(context.Background(), ScanRequest{Target: "example.com", Mode: ScanModeAPI, OriginURL: "http://example.com/", Timeout: time.Second}); err == nil {
		t.Fatal("public origin accepted without allow_public")
	}
	got, err := validateOriginURL(context.Background(), ScanRequest{Target: "example.com", OriginURL: "https://api.example.com:8443"}, runner.resolver)
	if err != nil || got != "https://api.example.com:8443/" {
		t.Fatalf("origin = %q, %v", got, err)
	}
}

func TestDiscoveryOriginsScopeOrderAndCap(t *testing.T) {
	asset := &model.AssetArtifact{Assets: model.Asset{Subdomains: []model.Subdomain{{Name: "z.example.com"}, {Name: "a.example.com"}, {Name: "evil-example.com"}}}}
	got := webOriginsForDiscovery("example.com", "", asset)
	want := model.WebOriginSet{{URL: "http://example.com/", Source: "root"}, {URL: "https://example.com/", Source: "root"}, {URL: "http://a.example.com/", Source: "subdomain"}, {URL: "https://a.example.com/", Source: "subdomain"}, {URL: "http://z.example.com/", Source: "subdomain"}, {URL: "https://z.example.com/", Source: "subdomain"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("origins = %#v", got)
	}
	got = webOriginsForDiscovery("example.com", "https://a.example.com:8443/", asset)
	if len(got) != 1 || got[0].URL != "https://a.example.com:8443/" {
		t.Fatalf("explicit origin = %#v", got)
	}
	asset.Assets.Subdomains = nil
	for i := 0; i < 100; i++ {
		asset.Assets.Subdomains = append(asset.Assets.Subdomains, model.Subdomain{Name: fmt.Sprintf("s%03d.example.com", i)})
	}
	if got := webOriginsForDiscovery("example.com", "", asset); len(got) != maxAPIOrigins || got[len(got)-1].URL != "https://s030.example.com/" {
		t.Fatalf("capped origins = %#v", got)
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

func TestAPIAndPassivePlansDoNotInspectActiveTools(t *testing.T) {
	builder := NewScanPlanBuilder()
	calls := 0
	builder.toolPath = func(string) string { calls++; return "" }
	for _, mode := range []ScanMode{ScanModeAPI, ScanModePassive} {
		plan, err := builder.Build(context.Background(), ScanRequest{Mode: mode}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if plan.Interfaces == nil || plan.Services != nil || plan.Assessment != nil || plan.Enrichment != nil || plan.API != nil {
			t.Fatalf("%s plan = %#v", mode, plan)
		}
		if mode == ScanModeAPI && plan.Assets != nil || mode == ScanModePassive && plan.Assets == nil {
			t.Fatalf("%s assets = %#v", mode, plan.Assets)
		}
	}
	if calls != 0 {
		t.Fatalf("active tool lookups = %d", calls)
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
