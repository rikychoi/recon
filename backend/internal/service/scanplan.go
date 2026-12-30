package service

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

// ScanPlan은 한 요청에 필요한 실행 구성과 정리 함수를 소유한다.
type ScanPlan struct {
	Orchestrator *Orchestrator
	API          APIScanner
	Discovery    APIDiscoverer
	Enricher     Enricher
	Assets       AssetDiscoverer
	Services     ServiceDiscoverer
	Interfaces   InterfaceDiscoverer
	Assessment   VulnerabilityAssessor
	Enrichment   FindingEnricher
	Warnings     []ScanWarning

	closeOnce sync.Once
	closeFn   func()
}

// Close는 계획이 소유한 외부 자원을 정확히 한 번 정리한다.
func (p *ScanPlan) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		if p.closeFn != nil {
			p.closeFn()
		}
	})
}

// DefaultScanPlanBuilder는 고정 passive/api/active 정책으로 계획을 만든다.
type DefaultScanPlanBuilder struct {
	toolPath   func(string) string
	newSession func(string) planMSFSession
}

type planMSFSession interface {
	msfRunner
	Start(context.Context) error
	Close() error
	SetProgress(io.Writer)
}

// NewScanPlanBuilder는 기본 계획 빌더를 생성한다.
func NewScanPlanBuilder() *DefaultScanPlanBuilder {
	return &DefaultScanPlanBuilder{toolPath: ToolPath, newSession: func(binary string) planMSFSession { return NewMSFSession(binary) }}
}

// MissingActiveTools는 active 모드에 필요한 외부 도구 중 누락된 이름을 반환한다.
func MissingActiveTools() []string {
	var missing []string
	for _, tool := range []string{"nmap", "nuclei", "msfconsole"} {
		if ToolPath(tool) == "" {
			missing = append(missing, tool)
		}
	}
	return missing
}

// Build는 요청 모드에 맞는 스캐너만 조립한다.
func (b *DefaultScanPlanBuilder) Build(ctx context.Context, req ScanRequest, progress io.Writer) (*ScanPlan, error) {
	if req.Mode == ScanModeAPI {
		return &ScanPlan{Interfaces: NewAPICollector()}, nil
	}
	if req.Mode == ScanModeActive {
		var missing []string
		for _, tool := range []string{"nmap", "nuclei", "msfconsole"} {
			if b.toolPath(tool) == "" {
				missing = append(missing, tool)
			}
		}
		if len(missing) > 0 {
			return nil, &ToolUnavailableError{Tools: missing}
		}
	}

	subs := NewBruteSubdomainScanner(nil, 20)
	subs.EnableTLSSAN(req.AllowPublic)
	subs.SetProgress(progress)
	takeover := NewTakeoverScanner(nil, nil)
	takeover.SetProgress(progress)

	var port PortScanner
	var vuln VulnerabilityScanner
	plan := &ScanPlan{}
	if req.Mode == ScanModeActive {
		nmap := NewNmapScanner(b.toolPath("nmap"))
		nmap.SetProgress(progress)
		port = nmap

		nuclei := NewNucleiScanner(b.toolPath("nuclei"))
		nuclei.SetProgress(progress)
		msf := NewMSFSearchScanner(b.toolPath("msfconsole"))
		msf.SetProgress(progress)
		session := b.newSession(b.toolPath("msfconsole"))
		session.SetProgress(progress)
		if err := session.Start(ctx); err == nil {
			msf.SetSession(session)
			plan.closeFn = func() { _ = session.Close() }
		} else {
			_ = session.Close()
			plan.Warnings = append(plan.Warnings, ScanWarning{Code: "msf_session_fallback", Message: fmt.Sprintf("msfconsole 공유 세션 시작 실패, 일회 실행으로 대체: %v", err)})
		}
		vuln = NewMultiScanner(nuclei, msf)
		plan.API = &validatedAPIScanner{scanner: nuclei, resolver: netDefaultResolver{}, request: req}
		plan.Discovery = NewAPICollector()
		enricher := NewCVEEnricher(nil, false)
		enricher.SetProgress(progress)
		plan.Enricher = enricher
	}

	orch := NewOrchestratorWithPortScan(NewNetDNSResolver(), subs, port, vuln)
	orch.SetProgress(progress)
	orch.SetAllowPublic(req.AllowPublic)
	orch.SetIncludeInfo(false)
	orch.SetTakeover(takeover)
	plan.Orchestrator = orch
	plan.Assets = &assetCapability{dns: orch.dns, subs: orch.subs, now: time.Now}
	if req.Mode == ScanModeActive {
		plan.Services = &serviceCapability{port: orch.port, resolver: orch.resolver, allowPublic: req.AllowPublic, now: time.Now}
		plan.Assessment = &assessmentCapability{vulnerability: orch.vuln, api: plan.API, takeover: takeover, now: time.Now}
		plan.Enrichment = &enrichmentCapability{enricher: plan.Enricher, now: time.Now}
	}
	if req.Mode == ScanModeActive {
		plan.Interfaces = plan.Discovery.(*APICollector)
	} else {
		plan.Interfaces = NewAPICollector()
	}
	return plan, nil
}
