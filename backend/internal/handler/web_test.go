package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rikychoi/recon/internal/model"
	"github.com/rikychoi/recon/internal/service"
)

type webTestRunner struct{}

func (webTestRunner) Validate(context.Context, service.ScanRequest) error { return nil }
func (webTestRunner) Run(_ context.Context, req service.ScanRequest, sink service.ProgressSink) (service.ScanOutcome, error) {
	sink.Publish(service.ProgressEvent{Phase: "complete", Message: "done"})
	return service.ScanOutcome{Result: model.ScanResult{Target: req.Target, StartedAt: time.Now(), FinishedAt: time.Now()}}, nil
}

type webValidationRunner struct{}

func (webValidationRunner) Validate(context.Context, service.ScanRequest) error {
	return &service.ValidationError{Field: "target", Message: "가짜 target 오류"}
}
func (webValidationRunner) Run(context.Context, service.ScanRequest, service.ProgressSink) (service.ScanOutcome, error) {
	panic("validation 실패 후 Run이 호출되면 안 됨")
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
	for _, required := range []string{"requestJSON", "작업 생성 실패", "상태 조회 실패", "취소 실패", "setInterval(renderStatus, 2000)", "textContent"} {
		if !strings.Contains(script, required) {
			t.Errorf("app.js 복구 계약 누락: %q", required)
		}
	}
	if strings.Contains(script, "innerHTML") {
		t.Fatal("app.js가 innerHTML을 사용함")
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
