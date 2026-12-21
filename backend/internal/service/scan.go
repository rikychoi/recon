package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/rikychoi/recon/internal/model"
)

// ScanMode는 공개 스캔 정책을 나타낸다.
type ScanMode string

const (
	ScanModePassive ScanMode = "passive"
	ScanModeActive  ScanMode = "active"
)

// ScanRequest는 CLI와 웹이 공유하는 스캔 요청이다.
type ScanRequest struct {
	Target      string        `json:"target"`
	Mode        ScanMode      `json:"mode"`
	APIURLs     []string      `json:"api_urls,omitempty"`
	AllowPublic bool          `json:"allow_public"`
	Timeout     time.Duration `json:"timeout"`
}

// ScanWarning은 일부 단계 실패처럼 결과를 무효화하지 않는 경고이다.
type ScanWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ScanOutcome은 스캔 결과와 비치명 경고를 함께 반환한다.
type ScanOutcome struct {
	Result   model.ScanResult
	Warnings []ScanWarning
}

// ProgressEvent는 실행 중 발생하는 구조화된 진행 이벤트이다.
type ProgressEvent struct {
	Sequence uint64    `json:"sequence"`
	Time     time.Time `json:"time"`
	Phase    string    `json:"phase"`
	Level    string    `json:"level"`
	Message  string    `json:"message"`
}

// ProgressSink는 진행 이벤트를 받는 최소 인터페이스이다.
type ProgressSink interface {
	Publish(ProgressEvent)
}

// ScanRunner는 검증과 실행을 제공하는 공유 서비스 경계이다.
type ScanRunner interface {
	Validate(context.Context, ScanRequest) error
	Run(context.Context, ScanRequest, ProgressSink) (ScanOutcome, error)
}

// ScanPlanBuilder는 요청 모드에 맞는 실행 계획을 만든다.
type ScanPlanBuilder interface {
	Build(context.Context, ScanRequest, io.Writer) (*ScanPlan, error)
}

// APIScanner는 명시적으로 입력된 URL 목록을 점검한다.
type APIScanner interface {
	ScanURLs(context.Context, []string) ([]model.Vulnerability, error)
}

// ToolUnavailableError는 active 실행에 필요한 외부 도구가 없음을 나타낸다.
type ToolUnavailableError struct {
	Tools []string
}

func (e *ToolUnavailableError) Error() string {
	return "필요한 외부 도구를 찾을 수 없습니다: " + strings.Join(e.Tools, ", ")
}

// ValidationError는 공개 입력의 의미 검증 실패를 나타낸다.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

// DefaultScanRunner는 기본 실행 계획을 사용하는 ScanRunner 구현이다.
type DefaultScanRunner struct {
	builder  ScanPlanBuilder
	resolver hostResolver
	now      func() time.Time
}

// NewScanRunner는 기본 공유 스캔 실행기를 생성한다.
func NewScanRunner(builder ScanPlanBuilder) *DefaultScanRunner {
	if builder == nil {
		builder = NewScanPlanBuilder()
	}
	return &DefaultScanRunner{builder: builder, resolver: net.DefaultResolver, now: time.Now}
}

type hostResolver interface {
	LookupHost(context.Context, string) ([]string, error)
}

// Validate는 대상, 모드, 제한 시간과 API URL을 검증한다.
func (r *DefaultScanRunner) Validate(ctx context.Context, req ScanRequest) error {
	if _, err := normalizeTarget(req.Target); err != nil {
		return err
	}
	if req.Mode != ScanModePassive && req.Mode != ScanModeActive {
		return &ValidationError{Field: "mode", Message: "mode는 passive 또는 active여야 합니다"}
	}
	if req.Timeout < time.Second || req.Timeout > time.Hour {
		return &ValidationError{Field: "timeout", Message: "timeout은 1초 이상 1시간 이하여야 합니다"}
	}
	if req.Mode == ScanModePassive && len(req.APIURLs) > 0 {
		return &ValidationError{Field: "api_urls", Message: "API URL은 active 모드에서만 사용할 수 있습니다"}
	}
	_, err := validateAPIURLs(ctx, req, r.resolver)
	return err
}

// Run은 요청 제한 시간 안에서 계획을 만들고 실행하며, 모든 자원을 정확히 한 번 정리한다.
func (r *DefaultScanRunner) Run(parent context.Context, req ScanRequest, sink ProgressSink) (ScanOutcome, error) {
	pub := newProgressPublisher(sink, r.now)
	ctx, cancel := context.WithTimeout(parent, req.Timeout)
	defer cancel()
	pub.event("validation", "info", "입력 검증 중")
	if err := r.Validate(ctx, req); err != nil {
		return ScanOutcome{}, err
	}
	target, _ := normalizeTarget(req.Target)
	urls, err := validateAPIURLs(ctx, req, r.resolver)
	if err != nil {
		return ScanOutcome{}, err
	}
	req.Target, req.APIURLs = target, urls

	writer := newProgressLineWriter(pub)
	plan, err := r.builder.Build(ctx, req, writer)
	if err != nil {
		return ScanOutcome{}, err
	}
	defer plan.Close()

	pub.event("discovery", "info", "자산 탐색 시작")
	if req.Mode == ScanModeActive {
		pub.event("active-scan", "info", "능동 점검 시작")
	}
	result, err := plan.Orchestrator.Run(ctx, req.Target)
	if err != nil {
		return ScanOutcome{}, err
	}
	if err := ctx.Err(); err != nil {
		return ScanOutcome{}, err
	}

	outcome := ScanOutcome{Result: result, Warnings: append([]ScanWarning(nil), plan.Warnings...)}
	if req.Mode == ScanModeActive && plan.Discovery != nil {
		pub.event("api-discovery", "info", "HTML/JavaScript/OpenAPI 근거 수집 시작")
		inventory, warnings := plan.Discovery.Discover(ctx, req, outcome.Result.Asset, req.APIURLs)
		outcome.Result.API = inventory
		outcome.Warnings = append(outcome.Warnings, warnings...)
		if err := ctx.Err(); err != nil {
			return ScanOutcome{}, err
		}
	}
	apiTargets := nucleiAPIURLs(req.APIURLs, outcome.Result.API.Endpoints)
	if len(apiTargets) > 0 && plan.API != nil {
		pub.event("api-scan", "info", "검증된 API URL 점검 시작")
		vulns, apiErr := plan.API.ScanURLs(ctx, apiTargets)
		if apiErr != nil {
			if err := ctx.Err(); err != nil {
				return ScanOutcome{}, err
			}
			outcome.Warnings = append(outcome.Warnings, ScanWarning{Code: "api_scan_failed", Message: apiErr.Error()})
			pub.event("api-scan", "warning", "API URL 점검 실패: "+apiErr.Error())
		} else {
			outcome.Result.Vulnerabilities = append(outcome.Result.Vulnerabilities, vulns...)
		}
	}
	if plan.Enricher != nil && len(outcome.Result.Vulnerabilities) > 0 {
		pub.event("enrichment", "info", "EPSS/KEV 보강 시작")
		outcome.Result.Vulnerabilities = plan.Enricher.Enrich(ctx, outcome.Result.Vulnerabilities)
		if err := ctx.Err(); err != nil {
			return ScanOutcome{}, err
		}
	}
	outcome.Result.Vulnerabilities = filterOutInfo(outcome.Result.Vulnerabilities)
	sortVulns(outcome.Result.Vulnerabilities)
	outcome.Result.FinishedAt = r.now()
	pub.event("complete", "info", "점검 완료")
	return outcome, nil
}

func nucleiAPIURLs(explicit []string, endpoints []model.APIEndpoint) []string {
	verified := make(map[string]string)
	for _, endpoint := range endpoints {
		if !endpoint.Verified || hasAPIPlaceholder(endpoint.URL) {
			continue
		}
		if canonical, err := canonicalAPIURL(endpoint.URL); err == nil {
			verified[canonical] = canonical
		}
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 50)
	add := func(raw string) {
		canonical, err := canonicalAPIURL(raw)
		if err != nil || verified[canonical] == "" || seen[canonical] || len(out) >= 50 {
			return
		}
		seen[canonical] = true
		out = append(out, verified[canonical])
	}
	for _, raw := range explicit {
		add(raw)
	}
	for _, endpoint := range endpoints {
		if containsString(endpoint.Sources, "explicit") {
			add(endpoint.URL)
		}
	}
	for _, endpoint := range endpoints {
		add(endpoint.URL)
	}
	return out
}

type progressPublisher struct {
	sink ProgressSink
	now  func() time.Time
	seq  atomic.Uint64
}

func newProgressPublisher(sink ProgressSink, now func() time.Time) *progressPublisher {
	return &progressPublisher{sink: sink, now: now}
}

func (p *progressPublisher) event(phase, level, message string) {
	if p.sink == nil {
		return
	}
	p.sink.Publish(ProgressEvent{Sequence: p.seq.Add(1), Time: p.now(), Phase: phase, Level: level, Message: message})
}

const maxProgressLine = 4 * 1024

type progressLineWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
	pub *progressPublisher
}

func newProgressLineWriter(pub *progressPublisher) io.Writer { return &progressLineWriter{pub: pub} }

func (w *progressLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			w.flush()
			continue
		}
		if w.buf.Len() < maxProgressLine {
			w.buf.WriteByte(b)
		}
	}
	return len(p), nil
}

func (w *progressLineWriter) flush() {
	line := strings.TrimSpace(w.buf.String())
	w.buf.Reset()
	if line == "" {
		return
	}
	level := "info"
	if strings.Contains(line, "[!]") || strings.Contains(line, "실패") {
		level = "warning"
	}
	w.pub.event("discovery", level, line)
}

func normalizeTarget(raw string) (string, error) {
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", &ValidationError{Field: "target", Message: "target 앞뒤에 공백을 둘 수 없습니다"}
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII {
			return "", &ValidationError{Field: "target", Message: "target은 공백 없는 ASCII 호스트명 또는 IP여야 합니다"}
		}
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#") {
		return "", &ValidationError{Field: "target", Message: "target에는 스킴, 경로, 쿼리 또는 fragment를 사용할 수 없습니다"}
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), nil
	}
	target := strings.TrimSuffix(strings.ToLower(raw), ".")
	if len(target) == 0 || len(target) > 253 {
		return "", &ValidationError{Field: "target", Message: "target 호스트명 길이가 유효하지 않습니다"}
	}
	for _, label := range strings.Split(target, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", &ValidationError{Field: "target", Message: "target 호스트명 라벨이 유효하지 않습니다"}
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", &ValidationError{Field: "target", Message: "target 호스트명에는 영문자, 숫자, 하이픈만 사용할 수 있습니다"}
			}
		}
	}
	return target, nil
}

func validateAPIURLs(ctx context.Context, req ScanRequest, resolver hostResolver) ([]string, error) {
	if len(req.APIURLs) > 50 {
		return nil, &ValidationError{Field: "api_urls", Message: "API URL은 최대 50개까지 지정할 수 있습니다"}
	}
	target, err := normalizeTarget(req.Target)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(req.APIURLs))
	out := make([]string, 0, len(req.APIURLs))
	for _, raw := range req.APIURLs {
		if len(raw) == 0 || len(raw) > 2048 || strings.TrimSpace(raw) != raw {
			return nil, &ValidationError{Field: "api_urls", Message: "API URL 길이 또는 공백이 유효하지 않습니다"}
		}
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, &ValidationError{Field: "api_urls", Message: "API URL은 절대 http/https URL이어야 합니다"}
		}
		if u.User != nil || u.Fragment != "" {
			return nil, &ValidationError{Field: "api_urls", Message: "API URL에 userinfo 또는 fragment를 사용할 수 없습니다"}
		}
		host, hostErr := normalizeTarget(strings.ToLower(u.Hostname()))
		if hostErr != nil {
			return nil, &ValidationError{Field: "api_urls", Message: "API URL 호스트명이 유효하지 않습니다"}
		}
		if !hostMatchesTarget(host, target) {
			return nil, &ValidationError{Field: "api_urls", Message: "API URL 호스트는 target 또는 그 서브도메인이어야 합니다"}
		}
		if port := u.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return nil, &ValidationError{Field: "api_urls", Message: "API URL 포트가 유효하지 않습니다"}
			}
		}
		ips, err := resolver.LookupHost(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, &ValidationError{Field: "api_urls", Message: "API URL 호스트를 해석할 수 없습니다: " + host}
		}
		if !req.AllowPublic {
			for _, rawIP := range ips {
				if isPublicIP(net.ParseIP(rawIP)) {
					return nil, &ValidationError{Field: "api_urls", Message: "공인 IP API URL에는 allow_public이 필요합니다"}
				}
			}
		}
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	return out, nil
}

func hostMatchesTarget(host, target string) bool {
	if targetIP := net.ParseIP(target); targetIP != nil {
		hostIP := net.ParseIP(host)
		return hostIP != nil && hostIP.Equal(targetIP)
	}
	return host == target || strings.HasSuffix(host, "."+target)
}

// IsToolUnavailable은 오류가 외부 도구 누락인지 판정한다.
func IsToolUnavailable(err error) bool {
	var target *ToolUnavailableError
	return errors.As(err, &target)
}
