package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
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
	ScanModeAPI     ScanMode = "api"
	ScanModeActive  ScanMode = "active"
)

// ScanRequest는 CLI와 웹이 공유하는 스캔 요청이다.
type ScanRequest struct {
	Target      string        `json:"target"`
	Mode        ScanMode      `json:"mode"`
	APIURLs     []string      `json:"api_urls,omitempty"`
	OriginURL   string        `json:"origin_url,omitempty"`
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
	Record   *model.RunRecord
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

// Validate는 대상, 모드, 제한 시간, origin과 API URL을 검증한다.
func (r *DefaultScanRunner) Validate(ctx context.Context, req ScanRequest) error {
	if _, err := normalizeTarget(req.Target); err != nil {
		return err
	}
	if req.Mode != ScanModePassive && req.Mode != ScanModeAPI && req.Mode != ScanModeActive {
		return &ValidationError{Field: "mode", Message: "mode는 passive, api 또는 active여야 합니다"}
	}
	if req.Timeout < time.Second || req.Timeout > time.Hour {
		return &ValidationError{Field: "timeout", Message: "timeout은 1초 이상 1시간 이하여야 합니다"}
	}
	if req.Mode != ScanModeActive && len(req.APIURLs) > 0 {
		return &ValidationError{Field: "api_urls", Message: "API URL은 active 모드에서만 사용할 수 있습니다"}
	}
	if _, err := validateOriginURL(ctx, req, r.resolver); err != nil {
		return err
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
	origin, err := validateOriginURL(ctx, req, r.resolver)
	if err != nil {
		return ScanOutcome{}, err
	}
	req.Target, req.APIURLs, req.OriginURL = target, urls, origin
	scope := ScopeDecision{Root: target, AllowPublic: req.AllowPublic}

	writer := newProgressLineWriter(pub)
	plan, err := r.builder.Build(ctx, req, writer)
	if err != nil {
		return ScanOutcome{}, err
	}
	defer plan.Close()

	started := r.now()
	record := model.RunRecord{SchemaVersion: "2.0", ID: fmt.Sprintf("run-%d", started.UnixNano()), Request: model.RunRequestSummary{Target: req.Target, Profile: string(req.Mode), OriginURL: req.OriginURL, ApprovedURLSubjects: append([]string(nil), req.APIURLs...), AllowPublic: req.AllowPublic}, StartedAt: started}
	record.Manifest = newExecutionManifest(req.Mode)
	outcome := ScanOutcome{Record: &record, Warnings: append([]ScanWarning(nil), plan.Warnings...)}
	for _, warning := range plan.Warnings {
		record.Warnings = append(record.Warnings, warning.Message)
	}
	reporter := capabilityProgressReporter{publisher: pub}
	var runErrors []error
	if req.Mode == ScanModeAPI {
		origins := webOriginsForDiscovery(req.Target, req.OriginURL, nil)
		return r.runDiscoveryOnly(ctx, req, pub, &record, &outcome, plan.Interfaces, origins, nil, scope)
	}

	if plan.Assets == nil && plan.Orchestrator != nil {
		plan.Assets = &assetCapability{dns: plan.Orchestrator.dns, subs: plan.Orchestrator.subs, now: r.now}
	}
	if plan.Assets == nil {
		setCapabilityState(&record, model.CapabilityAssets, model.CapabilityFailed, r.now(), nil, "capability unavailable")
		return outcome, errors.New("asset discovery capability unavailable")
	}
	setCapabilityState(&record, model.CapabilityAssets, model.CapabilityRunning, r.now(), nil, "")
	asset, assetErr := plan.Assets.Discover(ctx, AssetDiscoveryInput{Root: req.Target}, reporter)
	normalizeCanceledArtifact(&asset.Meta, assetErr, r.now())
	record.Artifacts.Assets = &asset
	appendArtifactWarnings(&outcome, &record, asset.Meta)
	setCapabilityState(&record, model.CapabilityAssets, capabilityStatus(asset.Meta.Status), r.now(), refPointer(asset.Meta.Ref()), "")
	if assetErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return finishOutcome(outcome, record, r.now()), ctxErr
		}
		if isContextError(assetErr) {
			return finishOutcome(outcome, record, r.now()), assetErr
		}
		runErrors = append(runErrors, fmt.Errorf("asset discovery: %w", assetErr))
	}
	if req.Mode == ScanModePassive {
		var assetSource *model.AssetArtifact
		if artifactUsable(asset.Meta.Status) {
			assetSource = &asset
		}
		origins := webOriginsForDiscovery(req.Target, req.OriginURL, assetSource)
		passiveOutcome, discoveryErr := r.runDiscoveryOnly(ctx, req, pub, &record, &outcome, plan.Interfaces, origins, assetSource, scope)
		return passiveOutcome, errors.Join(append(runErrors, discoveryErr)...)
	}

	var serviceSource *model.ServiceArtifact
	if !artifactUsable(asset.Meta.Status) {
		setCapabilityState(&record, model.CapabilityServices, model.CapabilitySkippedMissingInput, r.now(), nil, "usable asset artifact unavailable")
	} else {
		if plan.Services == nil && plan.Orchestrator != nil {
			plan.Services = &serviceCapability{port: plan.Orchestrator.port, resolver: plan.Orchestrator.resolver, allowPublic: req.AllowPublic, now: r.now}
		}
		if plan.Services == nil {
			setCapabilityState(&record, model.CapabilityServices, model.CapabilityFailed, r.now(), nil, "capability unavailable")
			runErrors = append(runErrors, errors.New("service discovery capability unavailable"))
		} else {
			setCapabilityState(&record, model.CapabilityServices, model.CapabilityRunning, r.now(), nil, "")
			services, serviceErr := plan.Services.Discover(ctx, ServiceDiscoveryInput{Source: &asset, Scope: scope}, reporter)
			normalizeCanceledArtifact(&services.Meta, serviceErr, r.now())
			record.Artifacts.Services = &services
			appendArtifactWarnings(&outcome, &record, services.Meta)
			setCapabilityState(&record, model.CapabilityServices, capabilityStatus(services.Meta.Status), r.now(), refPointer(services.Meta.Ref()), "")
			if serviceErr != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return finishOutcome(outcome, record, r.now()), ctxErr
				}
				if isContextError(serviceErr) {
					return finishOutcome(outcome, record, r.now()), serviceErr
				}
				runErrors = append(runErrors, fmt.Errorf("service discovery: %w", serviceErr))
			}
			if artifactUsable(services.Meta.Status) {
				serviceSource = &services
			} else if serviceErr == nil {
				runErrors = append(runErrors, errors.New("service discovery produced an unusable artifact"))
			}
		}
	}

	origins := webOriginsFromService(serviceSource, req.APIURLs)
	if req.OriginURL != "" {
		origins = webOriginsForDiscovery(req.Target, req.OriginURL, nil)
	}
	if plan.Interfaces == nil {
		setCapabilityState(&record, model.CapabilityInterfaces, model.CapabilitySkippedMissingInput, r.now(), nil, "capability unavailable")
	} else if len(origins) == 0 {
		setCapabilityState(&record, model.CapabilityInterfaces, model.CapabilitySkippedMissingInput, r.now(), nil, "missing_artifact")
	} else {
		setCapabilityState(&record, model.CapabilityInterfaces, model.CapabilityRunning, r.now(), nil, "")
		interfaces, interfaceErr := plan.Interfaces.DiscoverInterface(ctx, InterfaceDiscoveryInput{Source: serviceSource, Origins: origins, Scope: scope}, reporter)
		normalizeCanceledArtifact(&interfaces.Meta, interfaceErr, r.now())
		record.Artifacts.Interfaces = &interfaces
		appendArtifactWarnings(&outcome, &record, interfaces.Meta)
		setCapabilityState(&record, model.CapabilityInterfaces, capabilityStatus(interfaces.Meta.Status), r.now(), refPointer(interfaces.Meta.Ref()), "")
		if interfaceErr != nil && !errors.Is(interfaceErr, ErrMissingArtifact) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return finishOutcome(outcome, record, r.now()), ctxErr
			}
			if isContextError(interfaceErr) {
				return finishOutcome(outcome, record, r.now()), interfaceErr
			}
			runErrors = append(runErrors, fmt.Errorf("interface discovery: %w", interfaceErr))
		}
	}

	if plan.Assessment == nil && plan.Orchestrator != nil {
		plan.Assessment = &assessmentCapability{vulnerability: plan.Orchestrator.vuln, api: plan.API, takeover: plan.Orchestrator.takeover, now: r.now}
	}
	approved := make([]model.ApprovedURLSubject, 0, len(req.APIURLs))
	for _, raw := range req.APIURLs {
		approved = append(approved, model.ApprovedURLSubject{URL: raw})
	}
	if plan.Assessment == nil {
		setCapabilityState(&record, model.CapabilityAssessment, model.CapabilitySkippedMissingInput, r.now(), nil, "capability unavailable")
	} else if (serviceSource == nil || len(serviceSource.Targets) == 0) && len(approved) == 0 {
		setCapabilityState(&record, model.CapabilityAssessment, model.CapabilitySkippedMissingInput, r.now(), nil, "missing_artifact")
	} else {
		setCapabilityState(&record, model.CapabilityAssessment, model.CapabilityRunning, r.now(), nil, "")
		assessmentInput := AssessmentInput{Source: serviceSource, ApprovedURLSubjects: approved}
		if serviceSource != nil {
			assessmentInput.Assets = &asset
		}
		findings, findingErr := plan.Assessment.Assess(ctx, assessmentInput, reporter)
		normalizeCanceledArtifact(&findings.Meta, findingErr, r.now())
		record.Artifacts.Findings = &findings
		appendArtifactWarnings(&outcome, &record, findings.Meta)
		setCapabilityState(&record, model.CapabilityAssessment, capabilityStatus(findings.Meta.Status), r.now(), refPointer(findings.Meta.Ref()), "")
		if findingErr != nil && !errors.Is(findingErr, ErrMissingArtifact) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return finishOutcome(outcome, record, r.now()), ctxErr
			}
			if isContextError(findingErr) {
				return finishOutcome(outcome, record, r.now()), findingErr
			}
			runErrors = append(runErrors, fmt.Errorf("vulnerability assessment: %w", findingErr))
		}
	}

	if plan.Enrichment == nil && plan.Enricher != nil {
		plan.Enrichment = &enrichmentCapability{enricher: plan.Enricher, now: r.now}
	}
	if plan.Enrichment == nil || record.Artifacts.Findings == nil || !artifactUsable(record.Artifacts.Findings.Meta.Status) {
		setCapabilityState(&record, model.CapabilityEnrichment, model.CapabilitySkippedMissingInput, r.now(), nil, "usable finding artifact unavailable")
	} else {
		setCapabilityState(&record, model.CapabilityEnrichment, model.CapabilityRunning, r.now(), nil, "")
		enriched, enrichmentErr := plan.Enrichment.EnrichFindings(ctx, EnrichmentInput{Source: record.Artifacts.Findings}, reporter)
		normalizeCanceledArtifact(&enriched.Meta, enrichmentErr, r.now())
		record.Artifacts.Enrichment = &enriched
		appendArtifactWarnings(&outcome, &record, enriched.Meta)
		setCapabilityState(&record, model.CapabilityEnrichment, capabilityStatus(enriched.Meta.Status), r.now(), refPointer(enriched.Meta.Ref()), "")
		if enrichmentErr != nil && !errors.Is(enrichmentErr, ErrMissingArtifact) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return finishOutcome(outcome, record, r.now()), ctxErr
			}
			if isContextError(enrichmentErr) {
				return finishOutcome(outcome, record, r.now()), enrichmentErr
			}
			runErrors = append(runErrors, fmt.Errorf("finding enrichment: %w", enrichmentErr))
		}
	}

	record.FinishedAt = r.now()
	record.Finalize()
	outcome.Record = cloneRunPointer(record)
	outcome.Result = model.ProjectLegacy(record)
	finalizeOutcomeWarnings(&outcome)
	pub.event("complete", "info", "점검 완료")
	return outcome, errors.Join(runErrors...)
}

type capabilityProgressReporter struct{ publisher *progressPublisher }

func (r capabilityProgressReporter) Report(phase, level, message string) {
	if r.publisher != nil {
		r.publisher.event(phase, level, message)
	}
}

func newExecutionManifest(mode ScanMode) []model.CapabilityExecution {
	capabilities := []model.CapabilityID{model.CapabilityAssets, model.CapabilityServices, model.CapabilityInterfaces, model.CapabilityAssessment, model.CapabilityEnrichment}
	out := make([]model.CapabilityExecution, 0, len(capabilities))
	for _, capability := range capabilities {
		status := model.CapabilityRequested
		if (mode == ScanModePassive && capability != model.CapabilityAssets && capability != model.CapabilityInterfaces) || (mode == ScanModeAPI && capability != model.CapabilityInterfaces) {
			status = model.CapabilityNotRequested
		}
		out = append(out, model.CapabilityExecution{Capability: capability, Status: status})
	}
	return out
}

func (r *DefaultScanRunner) runDiscoveryOnly(ctx context.Context, req ScanRequest, pub *progressPublisher, record *model.RunRecord, outcome *ScanOutcome, discoverer InterfaceDiscoverer, origins model.WebOriginSet, asset *model.AssetArtifact, scope ScopeDecision) (ScanOutcome, error) {
	if req.Mode == ScanModePassive && asset == nil {
		setCapabilityState(record, model.CapabilityInterfaces, model.CapabilitySkippedMissingInput, r.now(), nil, "usable asset artifact unavailable")
		return finishOutcome(*outcome, *record, r.now()), nil
	}
	if discoverer == nil {
		setCapabilityState(record, model.CapabilityInterfaces, model.CapabilityFailed, r.now(), nil, "capability unavailable")
		return finishOutcome(*outcome, *record, r.now()), errors.New("interface discovery capability unavailable")
	}
	setCapabilityState(record, model.CapabilityInterfaces, model.CapabilityRunning, r.now(), nil, "")
	artifact, err := discoverer.DiscoverInterface(ctx, InterfaceDiscoveryInput{AssetSource: asset, Origins: origins, Scope: scope}, capabilityProgressReporter{publisher: pub})
	normalizeCanceledArtifact(&artifact.Meta, err, r.now())
	record.Artifacts.Interfaces = &artifact
	appendArtifactWarnings(outcome, record, artifact.Meta)
	setCapabilityState(record, model.CapabilityInterfaces, capabilityStatus(artifact.Meta.Status), r.now(), refPointer(artifact.Meta.Ref()), "")
	finished := finishOutcome(*outcome, *record, r.now())
	if err == nil {
		pub.event("complete", "info", "점검 완료")
		return finished, nil
	}
	return finished, fmt.Errorf("interface discovery: %w", err)
}

func webOriginsForDiscovery(target, explicit string, asset *model.AssetArtifact) model.WebOriginSet {
	if explicit != "" {
		return model.WebOriginSet{{URL: explicit, Source: "origin", Explicit: true}}
	}
	hosts := []string{target}
	if asset != nil && net.ParseIP(target) == nil {
		seen := map[string]bool{target: true}
		for _, sub := range asset.Assets.Subdomains {
			host := strings.ToLower(strings.TrimSuffix(sub.Name, "."))
			if hostMatchesTarget(host, target) && !seen[host] {
				seen[host] = true
				hosts = append(hosts, host)
			}
		}
		sort.Strings(hosts[1:])
	}
	origins := make(model.WebOriginSet, 0, min(len(hosts)*2, maxAPIOrigins))
	for _, host := range hosts {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		for _, scheme := range []string{"http", "https"} {
			if len(origins) == maxAPIOrigins {
				return origins
			}
			source := "subdomain"
			if len(origins) < 2 {
				source = "root"
			}
			origins = append(origins, model.WebOrigin{URL: scheme + "://" + host + "/", Source: source})
		}
	}
	return origins
}

func setCapabilityState(record *model.RunRecord, capability model.CapabilityID, status model.CapabilityStatus, at time.Time, artifact *model.ArtifactRef, warning string) {
	for i := range record.Manifest {
		if record.Manifest[i].Capability != capability {
			continue
		}
		record.Manifest[i].Status = status
		if status == model.CapabilityRunning {
			record.Manifest[i].StartedAt = at
		} else {
			record.Manifest[i].FinishedAt = at
		}
		record.Manifest[i].Artifact = artifact
		record.Manifest[i].Warning = warning
		return
	}
}

func capabilityStatus(status model.ArtifactStatus) model.CapabilityStatus {
	switch status {
	case model.ArtifactPartial:
		return model.CapabilityPartial
	case model.ArtifactFailed:
		return model.CapabilityFailed
	case model.ArtifactCanceled:
		return model.CapabilityCanceled
	default:
		return model.CapabilityComplete
	}
}

func refPointer(ref model.ArtifactRef) *model.ArtifactRef { return &ref }

func appendArtifactWarnings(outcome *ScanOutcome, record *model.RunRecord, meta model.ArtifactMeta) {
	for _, warning := range meta.Warnings {
		outcome.Warnings = append(outcome.Warnings, ScanWarning{Code: string(meta.Producer) + "_partial", Message: warning})
		record.Warnings = append(record.Warnings, warning)
	}
}

func cloneRunPointer(record model.RunRecord) *model.RunRecord { clone := record.Clone(); return &clone }

func finishOutcome(outcome ScanOutcome, record model.RunRecord, finished time.Time) ScanOutcome {
	canceled := false
	for _, execution := range record.Manifest {
		if execution.Status == model.CapabilityCanceled {
			canceled = true
			break
		}
	}
	for i := range record.Manifest {
		if record.Manifest[i].Status != model.CapabilityRequested {
			continue
		}
		record.Manifest[i].Status = model.CapabilitySkippedMissingInput
		if canceled {
			record.Manifest[i].Warning = "run context terminated before capability start"
		} else {
			record.Manifest[i].Warning = "required input unavailable"
		}
		record.Manifest[i].FinishedAt = finished
	}
	record.FinishedAt = finished
	record.Finalize()
	outcome.Record = cloneRunPointer(record)
	outcome.Result = model.ProjectLegacy(record)
	finalizeOutcomeWarnings(&outcome)
	return outcome
}

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func normalizeCanceledArtifact(meta *model.ArtifactMeta, err error, finished time.Time) {
	if !isContextError(err) {
		return
	}
	meta.Status = model.ArtifactCanceled
	if meta.FinishedAt.IsZero() {
		meta.FinishedAt = finished
	}
}

func finalizeOutcomeWarnings(outcome *ScanOutcome) {
	sort.Slice(outcome.Warnings, func(i, j int) bool {
		if outcome.Warnings[i].Code != outcome.Warnings[j].Code {
			return outcome.Warnings[i].Code < outcome.Warnings[j].Code
		}
		return outcome.Warnings[i].Message < outcome.Warnings[j].Message
	})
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

func validateOriginURL(ctx context.Context, req ScanRequest, resolver hostResolver) (string, error) {
	if req.OriginURL == "" {
		return "", nil
	}
	raw := req.OriginURL
	invalid := func(message string) (string, error) {
		return "", &ValidationError{Field: "origin_url", Message: message}
	}
	if len(raw) > 2048 || strings.TrimSpace(raw) != raw {
		return invalid("origin_url 길이 또는 공백이 유효하지 않습니다")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return invalid("origin_url은 경로가 없는 절대 http/https 루트 URL이어야 합니다")
	}
	host, err := normalizeTarget(strings.ToLower(u.Hostname()))
	if err != nil {
		return invalid("origin_url 호스트명이 유효하지 않습니다")
	}
	target, _ := normalizeTarget(req.Target)
	if !hostMatchesTarget(host, target) {
		return invalid("origin_url 호스트는 target 또는 그 서브도메인이어야 합니다")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return invalid("origin_url 포트가 유효하지 않습니다")
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return invalid("origin_url 포트가 유효하지 않습니다")
	}
	ips, err := resolver.LookupHost(ctx, host)
	if err != nil || len(ips) == 0 {
		return invalid("origin_url 호스트를 해석할 수 없습니다: " + host)
	}
	for _, rawIP := range ips {
		ip := net.ParseIP(rawIP)
		if ip == nil || rejectedDiscoveryIP(ip) || !req.AllowPublic && isPublicIP(ip) {
			return invalid("origin_url 주소에는 allow_public이 필요하거나 주소가 유효하지 않습니다")
		}
	}
	port := u.Port()
	u.Path = "/"
	u.Host = host
	if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	}
	return u.String(), nil
}

// IsToolUnavailable은 오류가 외부 도구 누락인지 판정한다.
func IsToolUnavailable(err error) bool {
	var target *ToolUnavailableError
	return errors.As(err, &target)
}
