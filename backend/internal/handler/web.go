package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rikychoi/recon/internal/model"
	"github.com/rikychoi/recon/internal/service"
)

//go:embed templates/*.html static/*
var webAssets embed.FS

var jobIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

const contentSecurityPolicy = "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'"

// WebHandler는 loopback 웹 콘솔과 JSON API를 제공한다.
type WebHandler struct {
	manager            *service.JobManager
	token              string
	tmpl               *template.Template
	static             http.Handler
	missingActiveTools func() []string
}

// NewWebHandler는 새 CSRF 토큰을 만들고 웹 핸들러를 생성한다.
func NewWebHandler(manager *service.JobManager) (*WebHandler, error) {
	return newWebHandler(manager, rand.Reader)
}

func newWebHandler(manager *service.JobManager, random io.Reader) (*WebHandler, error) {
	if manager == nil {
		return nil, errors.New("job manager가 필요합니다")
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(random, buf); err != nil {
		return nil, fmt.Errorf("CSRF 토큰 생성 실패: %w", err)
	}
	tmpl, err := template.ParseFS(webAssets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	staticFS, err := fs.Sub(webAssets, "static")
	if err != nil {
		return nil, err
	}
	return &WebHandler{
		manager:            manager,
		token:              base64.RawURLEncoding.EncodeToString(buf),
		tmpl:               tmpl,
		static:             http.FileServer(http.FS(staticFS)),
		missingActiveTools: service.MissingActiveTools,
	}, nil
}

func (h *WebHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setCommonHeaders(w.Header())
	if !validHostOrigin(r) {
		h.writeError(w, http.StatusForbidden, "forbidden", "허용되지 않은 Host 또는 Origin입니다", nil)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/static/") {
		h.serveStatic(w, r)
		return
	}
	switch {
	case r.URL.Path == "/":
		h.index(w, r)
	case strings.HasPrefix(r.URL.Path, "/jobs/"):
		h.jobPage(w, r)
	case r.URL.Path == "/api/v1/session":
		h.session(w, r)
	case r.URL.Path == "/api/v1/jobs":
		h.jobs(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/v1/jobs/"):
		h.jobAPI(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/v2/jobs/"):
		h.jobV2API(w, r)
	default:
		h.writeError(w, http.StatusNotFound, "not_found", "경로를 찾을 수 없습니다", nil)
	}
}

func setCommonHeaders(header http.Header) {
	header.Set("Content-Security-Policy", contentSecurityPolicy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Cache-Control", "no-store")
}

func validHostOrigin(r *http.Request) bool {
	if r.Host != "127.0.0.1:8080" && r.Host != "localhost:8080" {
		return false
	}
	origin := r.Header.Get("Origin")
	return origin == "" || origin == "http://"+r.Host
}

func (h *WebHandler) requireMethod(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, method := range methods {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "허용되지 않은 메서드입니다", nil)
	return false
}

func (h *WebHandler) requireCSRF(w http.ResponseWriter, r *http.Request) bool {
	provided := r.Header.Get("X-Recon-CSRF-Token")
	if subtle.ConstantTimeCompare([]byte(provided), []byte(h.token)) != 1 {
		h.writeError(w, http.StatusForbidden, "csrf_failed", "CSRF 토큰이 유효하지 않습니다", nil)
		return false
	}
	return true
}

func (h *WebHandler) serveStatic(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	r.URL.Path = strings.TrimPrefix(r.URL.Path, "/static")
	h.static.ServeHTTP(w, r)
}

func (h *WebHandler) index(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data := struct {
		Token string
		Jobs  []service.Job
	}{h.token, h.manager.List(20)}
	if err := h.tmpl.ExecuteTemplate(w, "index.html", data); err != nil {
		return
	}
}

func (h *WebHandler) jobPage(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/jobs/")
	if !jobIDPattern.MatchString(id) || strings.Contains(id, "/") {
		h.writeError(w, http.StatusNotFound, "not_found", "작업을 찾을 수 없습니다", nil)
		return
	}
	job, err := h.manager.Get(id)
	if err != nil {
		h.writeError(w, http.StatusNotFound, "not_found", "작업을 찾을 수 없습니다", nil)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = h.tmpl.ExecuteTemplate(w, "job.html", struct {
		Token string
		Job   service.Job
	}{h.token, job})
}

func (h *WebHandler) session(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) {
		return
	}
	if len(r.URL.Query()) != 0 {
		h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"csrf_token": h.token})
}

func (h *WebHandler) jobs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.listJobs(w, r)
	case http.MethodPost:
		if !h.requireCSRF(w, r) {
			return
		}
		if len(r.URL.Query()) != 0 {
			h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
			return
		}
		h.createJob(w, r)
	default:
		h.requireMethod(w, r, http.MethodGet, http.MethodPost)
	}
}

type createJobRequest struct {
	Target            string   `json:"target"`
	Mode              string   `json:"mode"`
	APIURLs           []string `json:"api_urls"`
	OriginURL         string   `json:"origin_url"`
	AllowPublic       bool     `json:"allow_public"`
	ConfirmActive     bool     `json:"confirm_active"`
	ConfirmAuthorized bool     `json:"confirm_authorized"`
	TimeoutSeconds    *int     `json:"timeout_seconds"`
}

const webTimeoutValidationMessage = "timeout_seconds는 1초 이상 3600초 이하여야 합니다"

func webScanTimeout(mode service.ScanMode, seconds *int) (time.Duration, error) {
	if seconds == nil {
		if mode == service.ScanModeActive {
			return 15 * time.Minute, nil
		}
		return 5 * time.Minute, nil
	}
	if *seconds < 1 || *seconds > 3600 {
		return 0, errors.New(webTimeoutValidationMessage)
	}
	return time.Duration(*seconds) * time.Second, nil
}

func activeToolsUnavailableMessage(missing []string) string {
	items := make([]string, 0, len(missing))
	for _, tool := range missing {
		items = append(items, tool+": "+service.InstallHint(tool))
	}
	return "필요한 외부 도구가 없습니다: " + strings.Join(items, "; ")
}

func (h *WebHandler) createJob(w http.ResponseWriter, r *http.Request) {
	var body createJobRequest
	if !decodeJSONBody(w, r, &body, h.writeError) {
		return
	}
	if body.Mode == "" {
		body.Mode = string(service.ScanModePassive)
	}
	mode := service.ScanMode(body.Mode)
	timeout, err := webScanTimeout(mode, body.TimeoutSeconds)
	if err != nil {
		h.writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), map[string]string{"timeout_seconds": err.Error()})
		return
	}
	fields := make(map[string]string)
	if mode == service.ScanModeActive && !body.ConfirmActive {
		fields["confirm_active"] = "active 실행 확인이 필요합니다"
	}
	if (mode == service.ScanModeActive || body.AllowPublic) && !body.ConfirmAuthorized {
		fields["confirm_authorized"] = "대상 점검 권한 확인이 필요합니다"
	}
	if len(fields) > 0 {
		h.writeError(w, http.StatusUnprocessableEntity, "validation_failed", "확인 항목이 필요합니다", fields)
		return
	}
	req := service.ScanRequest{Target: body.Target, Mode: mode, APIURLs: append([]string(nil), body.APIURLs...), OriginURL: body.OriginURL, AllowPublic: body.AllowPublic, Timeout: timeout}
	if err := h.manager.Validate(r.Context(), req); err != nil {
		field := "request"
		var validation *service.ValidationError
		if errors.As(err, &validation) {
			field = validation.Field
		}
		h.writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error(), map[string]string{field: err.Error()})
		return
	}
	if mode == service.ScanModeActive {
		if missing := h.missingActiveTools(); len(missing) > 0 {
			h.writeError(w, http.StatusServiceUnavailable, "tools_unavailable", activeToolsUnavailableMessage(missing), nil)
			return
		}
	}
	job, err := h.manager.Submit(req)
	if err != nil {
		if errors.Is(err, service.ErrQueueFull) {
			h.writeError(w, http.StatusTooManyRequests, "queue_full", err.Error(), nil)
			return
		}
		if errors.Is(err, service.ErrManagerClosed) {
			h.writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error(), nil)
			return
		}
		h.writeError(w, http.StatusInternalServerError, "internal_error", "작업 생성에 실패했습니다", nil)
		return
	}
	w.Header().Set("Location", "/api/v1/jobs/"+job.ID)
	h.writeJSON(w, http.StatusAccepted, map[string]any{"id": job.ID, "state": job.State, "status_url": "/api/v1/jobs/" + job.ID, "events_url": "/api/v1/jobs/" + job.ID + "/events"})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, target any, writeError func(http.ResponseWriter, int, string, string, map[string]string)) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type은 application/json이어야 합니다", nil)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "요청 본문이 너무 큽니다", nil)
		} else {
			writeError(w, http.StatusBadRequest, "malformed_json", "JSON 본문을 읽을 수 없습니다", nil)
		}
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		writeError(w, http.StatusBadRequest, "malformed_json", "JSON 객체 하나가 필요합니다", nil)
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "malformed_json", "JSON 본문이 유효하지 않습니다", nil)
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "malformed_json", "JSON 객체는 하나만 허용됩니다", nil)
		return false
	}
	return true
}

func (h *WebHandler) listJobs(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			h.writeError(w, http.StatusBadRequest, "bad_query", "limit은 1..100이어야 합니다", nil)
			return
		}
		limit = value
	}
	if len(r.URL.Query()) > 1 || (len(r.URL.Query()) == 1 && (!r.URL.Query().Has("limit") || len(r.URL.Query()["limit"]) != 1)) {
		h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
		return
	}
	jobs := h.manager.List(limit)
	items := make([]any, 0, len(jobs))
	for _, job := range jobs {
		items = append(items, jobStatus(job))
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"jobs": items})
}

func (h *WebHandler) jobAPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/jobs/")
	parts := strings.Split(rest, "/")
	if len(parts) > 2 || !jobIDPattern.MatchString(parts[0]) {
		h.writeError(w, http.StatusNotFound, "not_found", "작업을 찾을 수 없습니다", nil)
		return
	}
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		if parts[1] == "" {
			h.writeError(w, http.StatusNotFound, "not_found", "경로를 찾을 수 없습니다", nil)
			return
		}
		action = parts[1]
	}
	switch action {
	case "":
		if !h.requireMethod(w, r, http.MethodGet) {
			return
		}
		if len(r.URL.Query()) != 0 {
			h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
			return
		}
		h.getJob(w, id)
	case "events":
		if !h.requireMethod(w, r, http.MethodGet) {
			return
		}
		if len(r.URL.Query()) != 0 {
			h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
			return
		}
		h.events(w, r, id)
	case "result":
		if !h.requireMethod(w, r, http.MethodGet) {
			return
		}
		h.result(w, r, id)
	case "cancel":
		if !h.requireMethod(w, r, http.MethodPost) || !h.requireCSRF(w, r) {
			return
		}
		if len(r.URL.Query()) != 0 {
			h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
			return
		}
		var body struct{}
		if !decodeJSONBody(w, r, &body, h.writeError) {
			return
		}
		h.cancel(w, id)
	default:
		h.writeError(w, http.StatusNotFound, "not_found", "경로를 찾을 수 없습니다", nil)
	}
}

func (h *WebHandler) getJob(w http.ResponseWriter, id string) {
	job, err := h.manager.Get(id)
	if err != nil {
		h.writeError(w, http.StatusNotFound, "not_found", "작업을 찾을 수 없습니다", nil)
		return
	}
	h.writeJSON(w, http.StatusOK, jobStatus(job))
}

func jobStatus(job service.Job) map[string]any {
	counts := map[string]int{}
	if job.Result != nil {
		counts["subdomains"] = len(job.Result.Asset.Subdomains)
		counts["ports"] = len(job.Result.Asset.Ports)
		counts["vulnerabilities"] = len(job.Result.Vulnerabilities)
		counts["api_endpoints"] = len(job.Result.API.Endpoints)
		counts["api_documents"] = len(job.Result.API.Documents)
		for _, endpoint := range job.Result.API.Endpoints {
			if endpoint.Verified {
				counts["verified_api_endpoints"]++
			}
		}
	}
	status := map[string]any{
		"id": job.ID, "request": job.Request, "state": job.State, "created_at": job.CreatedAt,
		"started_at": job.StartedAt, "finished_at": job.FinishedAt, "cancel_requested": job.CancelRequested,
		"phase": job.Phase, "sequence": job.Sequence, "warnings": job.Warnings, "error": job.Error, "counts": counts,
		"links": map[string]string{"self": "/api/v1/jobs/" + job.ID, "events": "/api/v1/jobs/" + job.ID + "/events", "result": "/api/v1/jobs/" + job.ID + "/result"},
	}
	if job.Result != nil {
		status["api"] = job.Result.API
	}
	return status
}

func (h *WebHandler) jobV2API(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodGet) {
		return
	}
	if len(r.URL.Query()) != 0 {
		h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v2/jobs/")
	parts := strings.Split(rest, "/")
	if len(parts) < 1 || len(parts) > 3 || !jobIDPattern.MatchString(parts[0]) {
		h.writeError(w, http.StatusNotFound, "not_found", "경로를 찾을 수 없습니다", nil)
		return
	}
	job, err := h.manager.Get(parts[0])
	if err != nil {
		h.writeError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		return
	}
	if job.Run == nil {
		h.writeError(w, http.StatusConflict, "run_unavailable", "아직 공개된 v2 실행 기록이 없습니다", nil)
		return
	}
	if len(parts) == 1 {
		h.writeJSON(w, http.StatusOK, map[string]any{"schema_version": job.Run.SchemaVersion, "id": job.ID, "request": job.Run.Request, "state": job.State, "manifest": job.Run.Manifest, "warnings": job.Run.Warnings, "started_at": job.Run.StartedAt, "finished_at": job.Run.FinishedAt, "links": map[string]string{"result": "/api/v2/jobs/" + job.ID + "/result", "artifacts": "/api/v2/jobs/" + job.ID + "/artifacts"}})
		return
	}
	switch parts[1] {
	case "result":
		if len(parts) != 2 {
			h.writeError(w, http.StatusNotFound, "not_found", "경로를 찾을 수 없습니다", nil)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="recon-%s-v2.json"`, job.ID))
		h.writeJSON(w, http.StatusOK, job.Run)
	case "artifacts":
		if len(parts) == 2 {
			h.writeJSON(w, http.StatusOK, job.Run.Artifacts)
			return
		}
		var artifact any
		switch parts[2] {
		case "assets":
			if job.Run.Artifacts.Assets != nil {
				artifact = job.Run.Artifacts.Assets
			}
		case "services":
			if job.Run.Artifacts.Services != nil {
				artifact = job.Run.Artifacts.Services
			}
		case "interfaces":
			if job.Run.Artifacts.Interfaces != nil {
				artifact = job.Run.Artifacts.Interfaces
			}
		case "findings":
			if job.Run.Artifacts.Findings != nil {
				artifact = job.Run.Artifacts.Findings
			}
		case "enrichment":
			if job.Run.Artifacts.Enrichment != nil {
				artifact = job.Run.Artifacts.Enrichment
			}
		default:
			h.writeError(w, http.StatusNotFound, "not_found", "artifact를 찾을 수 없습니다", nil)
			return
		}
		if artifact == nil {
			h.writeError(w, http.StatusConflict, "artifact_unavailable", "artifact가 생성되지 않았습니다", nil)
			return
		}
		h.writeJSON(w, http.StatusOK, artifact)
	default:
		h.writeError(w, http.StatusNotFound, "not_found", "경로를 찾을 수 없습니다", nil)
	}
}

func (h *WebHandler) cancel(w http.ResponseWriter, id string) {
	job, err := h.manager.Cancel(id)
	if errors.Is(err, service.ErrJobNotFound) {
		h.writeError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		return
	}
	if errors.Is(err, service.ErrJobConflict) {
		h.writeError(w, http.StatusConflict, "state_conflict", err.Error(), nil)
		return
	}
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal_error", "취소에 실패했습니다", nil)
		return
	}
	h.writeJSON(w, http.StatusOK, jobStatus(job))
}

func (h *WebHandler) result(w http.ResponseWriter, r *http.Request, id string) {
	job, err := h.manager.Get(id)
	if err != nil {
		h.writeError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		return
	}
	if job.State != service.JobSucceeded || job.Result == nil {
		h.writeError(w, http.StatusConflict, "result_unavailable", "성공한 작업만 결과를 내려받을 수 있습니다", nil)
		return
	}
	format := r.URL.Query().Get("format")
	if len(r.URL.Query()) > 1 || (len(r.URL.Query()) == 1 && (!r.URL.Query().Has("format") || len(r.URL.Query()["format"]) != 1)) {
		h.writeError(w, http.StatusBadRequest, "bad_query", "지원하지 않는 쿼리입니다", nil)
		return
	}
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "text" {
		h.writeError(w, http.StatusBadRequest, "bad_query", "format은 json 또는 text여야 합니다", nil)
		return
	}
	formatter, _ := model.NewFormatter(format)
	if format == "json" {
		w.Header().Set("Content-Type", "application/json")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="recon-%s.%s"`, id, map[string]string{"json": "json", "text": "txt"}[format]))
	if err := formatter.Format(w, *job.Result); err != nil {
		return
	}
}

func (h *WebHandler) events(w http.ResponseWriter, r *http.Request, id string) {
	after, supplied := uint64(0), false
	if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			h.writeError(w, http.StatusBadRequest, "bad_last_event_id", "Last-Event-ID가 유효하지 않습니다", nil)
			return
		}
		after, supplied = value, true
	}
	sub, err := h.manager.Subscribe(id, after, supplied)
	if errors.Is(err, service.ErrJobNotFound) {
		h.writeError(w, http.StatusNotFound, "not_found", err.Error(), nil)
		return
	}
	if errors.Is(err, service.ErrSubscriberLimit) {
		h.writeError(w, http.StatusTooManyRequests, "subscriber_limit", err.Error(), nil)
		return
	}
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal_error", "이벤트 구독에 실패했습니다", nil)
		return
	}
	defer sub.Close()
	flusher, ok := w.(http.Flusher)
	if !ok {
		h.writeError(w, http.StatusInternalServerError, "stream_unsupported", "스트리밍을 지원하지 않습니다", nil)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fmt.Fprint(w, "retry: 3000\n\n")
	if sub.Reset {
		h.writeSSE(w, service.JobEvent{Type: "reset", StatusURL: "/api/v1/jobs/" + id})
	}
	job, getErr := h.manager.Get(id)
	if getErr != nil {
		// 구독 성공 뒤 즉시 종료·보관 상한 정리가 일어나도 구독 채널에는 terminal 상태가 남는다.
		for _, event := range sub.Replay {
			h.writeSSE(w, event)
		}
		for event := range sub.Events {
			h.writeSSE(w, event)
		}
		flusher.Flush()
		return
	}
	if !supplied || sub.Reset {
		h.writeSSE(w, service.JobEvent{Sequence: sub.Current, Type: "snapshot", Message: mustJSON(jobStatus(job))})
	}
	for _, event := range sub.Replay {
		h.writeSSE(w, event)
	}
	flusher.Flush()
	if job.Terminal() {
		// 구독 직후 종료된 작업이면 Get에는 종료 상태가 보이지만 terminal 이벤트는
		// 실시간 채널에 들어 있을 수 있다. 버퍼를 비차단으로 비워 state 이벤트를 전달한다.
		for {
			select {
			case event, ok := <-sub.Events:
				if !ok {
					return
				}
				h.writeSSE(w, event)
				flusher.Flush()
			default:
				return
			}
		}
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			fmt.Fprint(w, ": heartbeat\n\n")
			flusher.Flush()
		case event, ok := <-sub.Events:
			if !ok {
				return
			}
			h.writeSSE(w, event)
			flusher.Flush()
			if event.Type == "state" && (event.State == service.JobSucceeded || event.State == service.JobFailed || event.State == service.JobCanceled) {
				return
			}
		}
	}
}

func (h *WebHandler) writeSSE(w io.Writer, event service.JobEvent) {
	name := event.Type
	if name == "" {
		name = "progress"
	}
	if event.Sequence > 0 {
		fmt.Fprintf(w, "id: %d\n", event.Sequence)
	}
	data := mustJSON(event)
	if event.Type == "snapshot" && json.Valid([]byte(event.Message)) {
		data = event.Message
	}
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data)
}

func mustJSON(value any) string { data, _ := json.Marshal(value); return string(data) }

func (h *WebHandler) writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (h *WebHandler) writeError(w http.ResponseWriter, status int, code, message string, fields map[string]string) {
	value := map[string]any{"code": code, "message": message}
	if len(fields) > 0 {
		value["fields"] = fields
	}
	h.writeJSON(w, status, map[string]any{"error": value})
}
