package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rikychoi/recon/internal/model"
	"github.com/rikychoi/recon/internal/service"
)

type webTestRunner struct{}

func (webTestRunner) Validate(context.Context, service.ScanRequest) error { return nil }
func (webTestRunner) Run(_ context.Context, req service.ScanRequest, sink service.ProgressSink) (service.ScanOutcome, error) {
	sink.Publish(service.ProgressEvent{Phase: "complete", Message: "done"})
	record := model.RunRecord{SchemaVersion: "2.0", ID: "run", Request: model.RunRequestSummary{Target: req.Target, Profile: string(req.Mode)}, Manifest: []model.CapabilityExecution{{Capability: model.CapabilityAssets, Status: model.CapabilityComplete}}, Artifacts: model.ArtifactBundle{Assets: &model.AssetArtifact{Meta: model.ArtifactMeta{ID: "a", Kind: "asset_artifact", SchemaVersion: "2.0", Producer: model.CapabilityAssets, Status: model.ArtifactComplete}, Root: req.Target, Assets: model.Asset{Domain: req.Target}}}}
	return service.ScanOutcome{Result: model.ScanResult{Target: req.Target, StartedAt: time.Now(), FinishedAt: time.Now()}, Record: &record}, nil
}

type webValidationRunner struct{}

type webPartialRunner struct{}

func (webPartialRunner) Validate(context.Context, service.ScanRequest) error { return nil }
func (webPartialRunner) Run(context.Context, service.ScanRequest, service.ProgressSink) (service.ScanOutcome, error) {
	record := model.RunRecord{SchemaVersion: "2.0", ID: "partial", Manifest: []model.CapabilityExecution{{Capability: model.CapabilityAssets, Status: model.CapabilityCanceled}}, Artifacts: model.ArtifactBundle{Assets: &model.AssetArtifact{Meta: model.ArtifactMeta{ID: "a", Kind: "asset_artifact", SchemaVersion: "2.0", Producer: model.CapabilityAssets, Status: model.ArtifactCanceled}, Root: "127.0.0.1"}}}
	return service.ScanOutcome{Record: &record}, context.DeadlineExceeded
}

func (webValidationRunner) Validate(context.Context, service.ScanRequest) error {
	return &service.ValidationError{Field: "target", Message: "가짜 target 오류"}
}
func (webValidationRunner) Run(context.Context, service.ScanRequest, service.ProgressSink) (service.ScanOutcome, error) {
	panic("validation 실패 후 Run이 호출되면 안 됨")
}

type webRecordingRunner struct {
	mu        sync.Mutex
	validated []service.ScanRequest
}

func (r *webRecordingRunner) Validate(_ context.Context, req service.ScanRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.validated = append(r.validated, req)
	return nil
}

func (*webRecordingRunner) Run(_ context.Context, req service.ScanRequest, _ service.ProgressSink) (service.ScanOutcome, error) {
	return service.ScanOutcome{Result: model.ScanResult{Target: req.Target}}, nil
}

func (r *webRecordingRunner) lastValidated(t *testing.T) service.ScanRequest {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.validated) == 0 {
		t.Fatal("검증된 요청이 없다")
	}
	return r.validated[len(r.validated)-1]
}

func newWebTestHandler(t *testing.T) (*WebHandler, *service.JobManager) {
	t.Helper()
	return newWebTestHandlerWithRunner(t, webTestRunner{}, service.WithJobRetention(time.Hour, time.Hour))
}

func newWebTestHandlerWithRunner(t *testing.T, runner service.ScanRunner, options ...service.JobManagerOption) (*WebHandler, *service.JobManager) {
	t.Helper()
	m := service.NewJobManager(runner, options...)
	h, err := newWebHandler(m, bytes.NewReader(make([]byte, 32)))
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	return h, m
}

func request(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "127.0.0.1:8080"
	return r
}

func TestWebSessionHeadersAndHost(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v1/session", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if w.Header().Get("Content-Security-Policy") != contentSecurityPolicy {
		t.Fatal("CSP가 누락되었다")
	}

	bad := request(http.MethodGet, "http://127.0.0.1:8080/", "")
	bad.Host = "evil.example"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, bad)
	if w.Code != http.StatusForbidden {
		t.Fatalf("bad Host status = %d", w.Code)
	}

	badOrigin := request(http.MethodGet, "http://127.0.0.1:8080/", "")
	badOrigin.Header.Set("Origin", "http://evil.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, badOrigin)
	if w.Code != http.StatusForbidden {
		t.Fatalf("bad Origin status = %d", w.Code)
	}
}

func TestWebCreateAndResult(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	body := `{"target":"127.0.0.1","mode":"passive"}`
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", body)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	r.Header.Set("X-Recon-CSRF-Token", h.token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		job, _ := manager.Get(created.ID)
		if job.State == service.JobSucceeded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("작업 완료 대기 시간 초과")
		}
		time.Sleep(time.Millisecond)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+created.ID+"/result?format=json", ""))
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), created.ID) {
		t.Fatalf("result status=%d headers=%v", w.Code, w.Header())
	}
	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("result 보안/형식 헤더 = %v", w.Header())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+created.ID+"/result?format=text", ""))
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || !strings.Contains(w.Header().Get("Content-Disposition"), ".txt") {
		t.Fatalf("text result status=%d headers=%v", w.Code, w.Header())
	}
}

func TestWebV2StatusArtifactAndResult(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	job, err := manager.Submit(service.ScanRequest{Target: "127.0.0.1", Mode: service.ScanModePassive})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		job, _ = manager.Get(job.ID)
		if job.Terminal() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job timeout")
		}
		time.Sleep(time.Millisecond)
	}
	for _, path := range []string{"/api/v2/jobs/" + job.ID, "/api/v2/jobs/" + job.ID + "/result", "/api/v2/jobs/" + job.ID + "/artifacts", "/api/v2/jobs/" + job.ID + "/artifacts/assets"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080"+path, ""))
		if w.Code != http.StatusOK || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("%s status/body = %d/%q", path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v2/jobs/"+job.ID+"/artifacts/services", ""))
	if w.Code != http.StatusConflict {
		t.Fatalf("missing artifact status = %d", w.Code)
	}
}

func TestWebV2ExposesFailedPartialWhileV1RemainsUnavailable(t *testing.T) {
	h, manager := newWebTestHandlerWithRunner(t, webPartialRunner{}, service.WithJobRetention(time.Hour, time.Hour))
	defer manager.Close()
	job, err := manager.Submit(service.ScanRequest{Target: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		job, _ = manager.Get(job.ID)
		if job.Terminal() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job timeout")
		}
		time.Sleep(time.Millisecond)
	}
	if job.State != service.JobFailed || job.Result != nil || job.Run == nil {
		t.Fatalf("job = %#v", job)
	}
	for _, path := range []string{"/api/v2/jobs/" + job.ID + "/result", "/api/v2/jobs/" + job.ID + "/artifacts/assets"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080"+path, ""))
		if w.Code != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", path, w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+job.ID+"/result", ""))
	if w.Code != http.StatusConflict {
		t.Fatalf("v1 partial status = %d", w.Code)
	}
}

func TestWebCreateTimeoutDefaultsAndBounds(t *testing.T) {
	tests := []struct {
		name string
		body string
		want time.Duration
	}{
		{"passive 생략", `{"target":"127.0.0.1","mode":"passive"}`, 300 * time.Second},
		{"passive null", `{"target":"127.0.0.1","mode":"passive","timeout_seconds":null}`, 300 * time.Second},
		{"api 생략", `{"target":"127.0.0.1","mode":"api"}`, 300 * time.Second},
		{"active 생략", `{"target":"127.0.0.1","mode":"active","confirm_active":true,"confirm_authorized":true}`, 900 * time.Second},
		{"active null", `{"target":"127.0.0.1","mode":"active","confirm_active":true,"confirm_authorized":true,"timeout_seconds":null}`, 900 * time.Second},
		{"최솟값", `{"target":"127.0.0.1","mode":"passive","timeout_seconds":1}`, time.Second},
		{"최댓값", `{"target":"127.0.0.1","mode":"passive","timeout_seconds":3600}`, time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := &webRecordingRunner{}
			h, manager := newWebTestHandlerWithRunner(t, runner, service.WithJobRetention(time.Hour, time.Hour))
			defer manager.Close()
			h.missingActiveTools = func() []string { return nil }
			r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", tt.body)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Recon-CSRF-Token", h.token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusAccepted {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			var created struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
			}
			if got := runner.lastValidated(t).Timeout; got != tt.want {
				t.Fatalf("timeout=%s want=%s", got, tt.want)
			}
			job, err := manager.Get(created.ID)
			if err != nil {
				t.Fatal(err)
			}
			if job.Request.Timeout != tt.want {
				t.Fatalf("job timeout=%s want=%s", job.Request.Timeout, tt.want)
			}
		})
	}
}

func TestWebCreateRejectsInvalidTimeout(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	for _, seconds := range []string{"0", "-1", "3601"} {
		t.Run(seconds, func(t *testing.T) {
			body := `{"target":"127.0.0.1","mode":"passive","timeout_seconds":` + seconds + `}`
			r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", body)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Recon-CSRF-Token", h.token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			var payload struct {
				Error struct {
					Code    string            `json:"code"`
					Message string            `json:"message"`
					Fields  map[string]string `json:"fields"`
				} `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Error.Code != "validation_failed" || payload.Error.Message != webTimeoutValidationMessage || payload.Error.Fields["timeout_seconds"] != webTimeoutValidationMessage {
				t.Fatalf("오류 응답=%+v", payload.Error)
			}
		})
	}
}

func TestWebCreateRejectsMalformedTimeout(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	for _, value := range []string{`"10"`, "1.5", "9223372036854775808"} {
		t.Run(value, func(t *testing.T) {
			body := `{"target":"127.0.0.1","mode":"passive","timeout_seconds":` + value + `}`
			r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", body)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Recon-CSRF-Token", h.token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"malformed_json"`) {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestWebActiveToolsUnavailableIncludesInstallHints(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	missing := []string{"nmap", "nuclei", "msfconsole"}
	h.missingActiveTools = func() []string { return append([]string(nil), missing...) }
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.1","mode":"active","confirm_active":true,"confirm_authorized":true}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", h.token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error.Code != "tools_unavailable" {
		t.Fatalf("code=%q", payload.Error.Code)
	}
	for _, tool := range missing {
		if !strings.Contains(payload.Error.Message, tool) || !strings.Contains(payload.Error.Message, service.InstallHint(tool)) {
			t.Errorf("%s 설치 안내 누락: %q", tool, payload.Error.Message)
		}
	}
}

func TestWebMethodAllowAndBodyContracts(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodPut, "http://127.0.0.1:8080/api/v1/jobs", ""))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("method status=%d Allow=%q", w.Code, w.Header().Get("Allow"))
	}

	tests := []struct {
		name        string
		contentType string
		body        string
		want        int
	}{
		{"잘못된 media type", "text/plain", `{}`, http.StatusUnsupportedMediaType},
		{"unknown field", "application/json", `{"target":"127.0.0.1","unknown":true}`, http.StatusBadRequest},
		{"extra JSON", "application/json", `{"target":"127.0.0.1"} {}`, http.StatusBadRequest},
		{"64KiB 초과", "application/json", `{"target":"` + strings.Repeat("a", 70*1024) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", tt.body)
			r.Header.Set("Content-Type", tt.contentType)
			r.Header.Set("X-Recon-CSRF-Token", h.token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tt.want, w.Body.String())
			}
		})
	}
}

func TestWebConfirmRulesAndStatusMappings(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	for _, body := range []string{
		`{"target":"127.0.0.1","mode":"active"}`,
		`{"target":"127.0.0.1","mode":"passive","allow_public":true}`,
	} {
		r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", body)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Recon-CSRF-Token", h.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("확인 규칙 status=%d body=%s", w.Code, w.Body.String())
		}
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/00000000000000000000000000000000", ""))
	if w.Code != http.StatusNotFound {
		t.Fatalf("없는 작업 status=%d", w.Code)
	}

	validationHandler, validationManager := newWebTestHandlerWithRunner(t, webValidationRunner{}, service.WithJobRetention(time.Hour, time.Hour))
	defer validationManager.Close()
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"bad","mode":"passive"}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", validationHandler.token)
	w = httptest.NewRecorder()
	validationHandler.ServeHTTP(w, r)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "가짜 target 오류") {
		t.Fatalf("validation status=%d body=%s", w.Code, w.Body.String())
	}

	closedHandler, closedManager := newWebTestHandler(t)
	if err := closedManager.Close(); err != nil {
		t.Fatal(err)
	}
	r = request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.1","mode":"passive"}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", closedHandler.token)
	w = httptest.NewRecorder()
	closedHandler.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed manager status=%d body=%s", w.Code, w.Body.String())
	}

	blocking := &webBlockingRunner{started: make(chan struct{}, 1), release: make(chan struct{})}
	h2, manager2 := newWebTestHandlerWithRunner(t, blocking, service.WithJobLimits(1, 1, 10, 8, 2, 2), service.WithJobRetention(time.Hour, time.Hour))
	defer manager2.Close()
	created := createWebJob(t, h2, `{"target":"127.0.0.1","mode":"passive"}`)
	<-blocking.started
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+created+"/result", ""))
	if w.Code != http.StatusConflict {
		t.Fatalf("미완료 result status=%d", w.Code)
	}
	queued := createWebJob(t, h2, `{"target":"127.0.0.2","mode":"passive"}`)
	_ = queued
	r = request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.3","mode":"passive"}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", h2.token)
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("queue full status=%d body=%s", w.Code, w.Body.String())
	}
	close(blocking.release)
}

type webBlockingRunner struct {
	started chan struct{}
	release chan struct{}
}

func (*webBlockingRunner) Validate(context.Context, service.ScanRequest) error { return nil }
func (r *webBlockingRunner) Run(ctx context.Context, req service.ScanRequest, _ service.ProgressSink) (service.ScanOutcome, error) {
	select {
	case r.started <- struct{}{}:
	default:
	}
	select {
	case <-r.release:
		return service.ScanOutcome{Result: model.ScanResult{Target: req.Target}}, nil
	case <-ctx.Done():
		return service.ScanOutcome{}, ctx.Err()
	}
}

func createWebJob(t *testing.T, h *WebHandler, body string) string {
	t.Helper()
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", body)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", h.token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("작업 생성 status=%d body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	return payload.ID
}

func TestWebSSELastEventIDAndTerminalClose(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	job, err := manager.Submit(service.ScanRequest{Target: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		job, err = manager.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.Terminal() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("작업 종료 대기 시간 초과")
		}
		time.Sleep(time.Millisecond)
	}

	bad := request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+job.ID+"/events", "")
	bad.Header.Set("Last-Event-ID", "invalid")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, bad)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid Last-Event-ID status=%d", w.Code)
	}

	stream := request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+job.ID+"/events", "")
	stream.Header.Set("Last-Event-ID", "0")
	w = httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, stream)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("terminal SSE 연결이 닫히지 않았다")
	}
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event: state") || !strings.Contains(w.Body.String(), string(service.JobSucceeded)) {
		t.Fatalf("SSE replay 응답 = status:%d body:%s", w.Code, w.Body.String())
	}

	stream = request(http.MethodGet, "http://127.0.0.1:8080/api/v1/jobs/"+job.ID+"/events", "")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, stream)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "event: snapshot") || !strings.Contains(w.Body.String(), "event: state") {
		t.Fatalf("초기 terminal SSE 응답 = status:%d body:%s", w.Code, w.Body.String())
	}
}

func TestStaticAppHasFetchFailureRecovery(t *testing.T) {
	data, err := webAssets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	for _, required := range []string{"requestJSON", "작업 생성 실패", "상태 조회 실패", "취소 실패", "setInterval(renderStatus, 2000)", "textContent", "timeoutSeconds !== ''", "body.timeout_seconds = Number(timeoutSeconds)"} {
		if !strings.Contains(script, required) {
			t.Errorf("app.js 복구 계약 누락: %q", required)
		}
	}
	if strings.Contains(script, "innerHTML") {
		t.Fatal("app.js가 innerHTML을 사용함")
	}
}

func TestWebIndexHasTimeoutInputAndDefaults(t *testing.T) {
	data, err := webAssets.ReadFile("templates/index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, required := range []string{`type="number"`, `name="timeout_seconds"`, `min="1"`, `max="3600"`, `step="1"`, "passive는 300초", "active는 900초"} {
		if !strings.Contains(page, required) {
			t.Errorf("timeout UI 계약 누락: %q", required)
		}
	}
}

func TestWebAPIModeOriginAndNoActiveToolCheck(t *testing.T) {
	runner := &webRecordingRunner{}
	h, manager := newWebTestHandlerWithRunner(t, runner, service.WithJobRetention(time.Hour, time.Hour))
	defer manager.Close()
	h.missingActiveTools = func() []string { t.Fatal("active tool check in api mode"); return nil }
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.1","mode":"api","origin_url":"http://127.0.0.1:8081/"}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", h.token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	got := runner.lastValidated(t)
	if got.Mode != service.ScanModeAPI || got.OriginURL != "http://127.0.0.1:8081/" {
		t.Fatalf("request = %#v", got)
	}
	page, err := webAssets.ReadFile("templates/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{`value="api"`, `name="origin_url"`, "API 목록만", "자산 + API 문서 수집", "취약점 점검 포함"} {
		if !strings.Contains(string(page), required) {
			t.Fatalf("missing UI label %q", required)
		}
	}
}

func TestWebRejectsInvalidOriginInOriginURLField(t *testing.T) {
	h, manager := newWebTestHandlerWithRunner(t, service.NewScanRunner(nil), service.WithJobRetention(time.Hour, time.Hour))
	defer manager.Close()
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.1","mode":"api","origin_url":"http://127.0.0.1/v1"}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", h.token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"origin_url"`) {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestWebRejectsUnknownJSONAndCSRF(t *testing.T) {
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	r := request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.1"}`)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("CSRF status = %d", w.Code)
	}
	r = request(http.MethodPost, "http://127.0.0.1:8080/api/v1/jobs", `{"target":"127.0.0.1","unknown":true}`)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Recon-CSRF-Token", h.token)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d", w.Code)
	}
}

func TestJobStatusIncludesAPIInventoryCounts(t *testing.T) {
	job := service.Job{Result: &model.ScanResult{API: model.APIInventory{
		Performed: true,
		Documents: []model.APIDocument{{URL: "http://example.test/openapi.json"}},
		Endpoints: []model.APIEndpoint{{URL: "http://example.test/v1", Verified: true}, {URL: "http://example.test/v2"}},
	}}}
	status := jobStatus(job)
	counts, ok := status["counts"].(map[string]int)
	if !ok || counts["api_endpoints"] != 2 || counts["verified_api_endpoints"] != 1 || counts["api_documents"] != 1 {
		t.Fatalf("counts = %#v", status["counts"])
	}
	api, ok := status["api"].(model.APIInventory)
	if !ok || !api.Performed {
		t.Fatalf("api = %#v", status["api"])
	}
}

func TestAPIInventoryRenderingUsesTextContentAndCSP(t *testing.T) {
	script, err := webAssets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	if !strings.Contains(text, "li.textContent") || !strings.Contains(text, "run.manifest") || strings.Contains(text, "innerHTML") {
		t.Fatalf("API inventory rendering is not text-only: %q", text)
	}
	css, err := webAssets.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	jobTemplate, err := webAssets.ReadFile("templates/job.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".api-inventory") || !strings.Contains(string(css), "overflow-wrap: anywhere") || !strings.Contains(string(css), "min-width: 0") || !strings.Contains(string(jobTemplate), `class="api-inventory"`) {
		t.Fatalf("API inventory wrapping contract missing: css=%q template=%q", css, jobTemplate)
	}
	h, manager := newWebTestHandler(t)
	defer manager.Close()
	r := request(http.MethodGet, "http://127.0.0.1:8080/", "")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got := w.Header().Get("Content-Security-Policy"); got != contentSecurityPolicy || !strings.Contains(got, "script-src 'self'") {
		t.Fatalf("CSP = %q", got)
	}
}
