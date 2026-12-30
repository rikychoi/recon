package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

var ErrMissingArtifact = errors.New("missing_artifact")
var artifactSequence atomic.Uint64

// CapabilityReporter receives capability-local progress without coupling producers to orchestration.
type CapabilityReporter interface {
	Report(phase, level, message string)
}

type AssetDiscoveryInput struct {
	Root string
}

// ScopeDecision is normalized once by the runner and enforced again at network boundaries.
type ScopeDecision struct {
	Root        string
	AllowPublic bool
}

type ServiceDiscoveryInput struct {
	Source  *model.AssetArtifact
	Targets model.TargetSet
	Scope   ScopeDecision
}

type InterfaceDiscoveryInput struct {
	Source      *model.ServiceArtifact
	AssetSource *model.AssetArtifact
	Origins     model.WebOriginSet
	Scope       ScopeDecision
}

type AssessmentInput struct {
	Source              *model.ServiceArtifact
	Targets             model.TargetSet
	Inventory           []model.Port
	Assets              *model.AssetArtifact
	ApprovedURLSubjects []model.ApprovedURLSubject
}

type EnrichmentInput struct {
	Source   *model.FindingArtifact
	Findings []model.Vulnerability
}

type AssetDiscoverer interface {
	Discover(context.Context, AssetDiscoveryInput, CapabilityReporter) (model.AssetArtifact, error)
}

type ServiceDiscoverer interface {
	Discover(context.Context, ServiceDiscoveryInput, CapabilityReporter) (model.ServiceArtifact, error)
}

type InterfaceDiscoverer interface {
	DiscoverInterface(context.Context, InterfaceDiscoveryInput, CapabilityReporter) (model.InterfaceArtifact, error)
}

type VulnerabilityAssessor interface {
	Assess(context.Context, AssessmentInput, CapabilityReporter) (model.FindingArtifact, error)
}

type FindingEnricher interface {
	EnrichFindings(context.Context, EnrichmentInput, CapabilityReporter) (model.EnrichmentArtifact, error)
}

type assetCapability struct {
	dns  DNSResolver
	subs SubdomainScanner
	now  func() time.Time
}

func (c *assetCapability) Discover(ctx context.Context, input AssetDiscoveryInput, reporter CapabilityReporter) (model.AssetArtifact, error) {
	started := c.now()
	artifact := model.AssetArtifact{Meta: newArtifactMeta(model.CapabilityAssets, "asset_artifact", started), Root: input.Root, Assets: model.Asset{Domain: input.Root}}
	if input.Root == "" {
		finishArtifact(&artifact.Meta, c.now(), 0, ErrMissingArtifact)
		return artifact, ErrMissingArtifact
	}
	if c.dns != nil {
		reportCapability(reporter, "asset-discovery", "info", "DNS/메일 서버 조회 중")
		records, mails, err := c.dns.Resolve(ctx, input.Root)
		if err != nil {
			artifact.Meta.Warnings = append(artifact.Meta.Warnings, "DNS 조회 실패: "+err.Error())
		} else {
			artifact.Assets.DNSRecords = append([]model.DNSRecord(nil), records...)
			artifact.Assets.MailServers = append([]model.MailServer(nil), mails...)
		}
	}
	if c.subs != nil && ctx.Err() == nil {
		reportCapability(reporter, "asset-discovery", "info", "서브도메인 열거 중")
		subdomains, err := c.subs.Enumerate(ctx, input.Root)
		if err != nil {
			artifact.Meta.Warnings = append(artifact.Meta.Warnings, "서브도메인 열거 실패: "+err.Error())
		} else {
			artifact.Assets.Subdomains = cloneSubdomains(subdomains)
		}
	}
	artifact.Targets = targetsFromAsset(input.Root, artifact.Assets)
	finishArtifact(&artifact.Meta, c.now(), len(artifact.Meta.Warnings), ctx.Err())
	artifact.Finalize()
	return artifact, ctx.Err()
}

type serviceCapability struct {
	port        PortScanner
	resolver    hostResolver
	allowPublic bool
	now         func() time.Time
}

func (c *serviceCapability) Discover(ctx context.Context, input ServiceDiscoveryInput, reporter CapabilityReporter) (model.ServiceArtifact, error) {
	started := c.now()
	artifact := model.ServiceArtifact{Meta: newArtifactMeta(model.CapabilityServices, "service_artifact", started)}
	if input.Source != nil && !artifactUsable(input.Source.Meta.Status) {
		finishArtifact(&artifact.Meta, c.now(), 0, ErrMissingArtifact)
		return artifact, ErrMissingArtifact
	}
	if input.Source != nil {
		artifact.Targets = append(model.TargetSet(nil), input.Source.Targets...)
		artifact.Meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	} else {
		artifact.Targets = append(model.TargetSet(nil), input.Targets...)
	}
	if len(artifact.Targets) == 0 {
		finishArtifact(&artifact.Meta, c.now(), 0, ErrMissingArtifact)
		artifact.Finalize()
		return artifact, ErrMissingArtifact
	}
	allowPublic := c.allowPublic
	if input.Scope.Root != "" {
		allowPublic = input.Scope.AllowPublic
	}
	admitted, warnings := admitServiceTargets(ctx, artifact.Targets, c.resolver, allowPublic)
	artifact.Targets = admitted
	artifact.Meta.Warnings = append(artifact.Meta.Warnings, warnings...)
	if c.port != nil && len(admitted) > 0 && ctx.Err() == nil {
		reportCapability(reporter, "service-discovery", "info", "서비스 탐색 시작")
		values := make([]string, 0, len(admitted))
		for _, target := range admitted {
			values = append(values, target.Canonical)
		}
		ports, err := c.port.Scan(ctx, values)
		if err != nil {
			artifact.Meta.Warnings = append(artifact.Meta.Warnings, "서비스 탐색 실패: "+err.Error())
		} else {
			artifact.Inventory = append([]model.Port(nil), ports...)
		}
	}
	finishArtifact(&artifact.Meta, c.now(), len(artifact.Meta.Warnings), ctx.Err())
	artifact.Finalize()
	return artifact, ctx.Err()
}

type assessmentCapability struct {
	vulnerability VulnerabilityScanner
	api           APIScanner
	takeover      TakeoverDetector
	now           func() time.Time
}

func (c *assessmentCapability) Assess(ctx context.Context, input AssessmentInput, reporter CapabilityReporter) (model.FindingArtifact, error) {
	started := c.now()
	artifact := model.FindingArtifact{Meta: newArtifactMeta(model.CapabilityAssessment, "finding_artifact", started)}
	var targets model.TargetSet
	var ports []model.Port
	if input.Source != nil && artifactUsable(input.Source.Meta.Status) {
		targets = append(model.TargetSet(nil), input.Source.Targets...)
		ports = append([]model.Port(nil), input.Source.Inventory...)
		artifact.Meta.Inputs = append(artifact.Meta.Inputs, input.Source.Meta.Ref())
	} else {
		targets = append(model.TargetSet(nil), input.Targets...)
		ports = append([]model.Port(nil), input.Inventory...)
	}
	if input.Assets != nil && artifactUsable(input.Assets.Meta.Status) {
		artifact.Meta.Inputs = append(artifact.Meta.Inputs, input.Assets.Meta.Ref())
		artifact.Subjects = append(artifact.Subjects, model.AssessmentSubject{Kind: "asset", Target: input.Assets.Root})
		for _, subdomain := range input.Assets.Assets.Subdomains {
			artifact.Subjects = append(artifact.Subjects, model.AssessmentSubject{Kind: "asset", Target: subdomain.Name})
		}
	}
	if len(targets) == 0 && len(input.ApprovedURLSubjects) == 0 {
		finishArtifact(&artifact.Meta, c.now(), 0, ErrMissingArtifact)
		artifact.Finalize()
		return artifact, ErrMissingArtifact
	}
	for _, target := range targets {
		artifact.Subjects = append(artifact.Subjects, model.AssessmentSubject{Kind: "host", Target: target.Canonical})
	}
	for _, port := range ports {
		artifact.Subjects = append(artifact.Subjects, model.AssessmentSubject{Kind: "service", Target: port.Target, Protocol: port.Protocol, Port: port.Number})
	}
	for _, subject := range input.ApprovedURLSubjects {
		artifact.Subjects = append(artifact.Subjects, model.AssessmentSubject{Kind: "url", Target: subject.URL})
	}
	if c.takeover != nil && input.Assets != nil && artifactUsable(input.Assets.Meta.Status) && ctx.Err() == nil {
		artifact.Findings = append(artifact.Findings, c.takeover.Detect(ctx, input.Assets.Root, cloneSubdomains(input.Assets.Assets.Subdomains))...)
	}
	if c.vulnerability != nil && len(targets) > 0 && ctx.Err() == nil {
		reportCapability(reporter, "vulnerability-assessment", "info", "호스트/서비스 취약점 점검 시작")
		assessmentPorts := ports
		if len(assessmentPorts) == 0 {
			for _, target := range targets {
				assessmentPorts = append(assessmentPorts, model.Port{Target: target.Canonical})
			}
		}
		findings, err := c.vulnerability.Scan(ctx, assessmentPorts)
		if err != nil {
			artifact.Meta.Warnings = append(artifact.Meta.Warnings, "호스트/서비스 취약점 점검 실패: "+err.Error())
		} else {
			artifact.Findings = append(artifact.Findings, findings...)
		}
	}
	if c.api != nil && len(input.ApprovedURLSubjects) > 0 && ctx.Err() == nil {
		reportCapability(reporter, "vulnerability-assessment", "info", "승인된 API URL 점검 시작")
		urls := make([]string, 0, len(input.ApprovedURLSubjects))
		for _, subject := range input.ApprovedURLSubjects {
			urls = append(urls, subject.URL)
		}
		findings, err := c.api.ScanURLs(ctx, urls)
		if err != nil {
			artifact.Meta.Warnings = append(artifact.Meta.Warnings, "API URL 점검 실패: "+err.Error())
		} else {
			artifact.Findings = append(artifact.Findings, findings...)
		}
	}
	artifact.Findings = filterOutInfo(artifact.Findings)
	finishArtifact(&artifact.Meta, c.now(), len(artifact.Meta.Warnings), ctx.Err())
	artifact.Finalize()
	return artifact, ctx.Err()
}

type enrichmentCapability struct {
	enricher Enricher
	now      func() time.Time
}

func (c *enrichmentCapability) EnrichFindings(ctx context.Context, input EnrichmentInput, reporter CapabilityReporter) (model.EnrichmentArtifact, error) {
	started := c.now()
	artifact := model.EnrichmentArtifact{Meta: newArtifactMeta(model.CapabilityEnrichment, "enrichment_artifact", started)}
	findings := append([]model.Vulnerability(nil), input.Findings...)
	if input.Source != nil {
		artifact.Source = input.Source.Meta.Ref()
		artifact.Meta.Inputs = []model.ArtifactRef{artifact.Source}
		if !artifactUsable(input.Source.Meta.Status) {
			finishArtifact(&artifact.Meta, c.now(), 0, ErrMissingArtifact)
			artifact.Finalize()
			return artifact, ErrMissingArtifact
		}
		findings = cloneVulnerabilities(input.Source.Findings)
	}
	if input.Source == nil && input.Findings == nil {
		finishArtifact(&artifact.Meta, c.now(), 0, ErrMissingArtifact)
		artifact.Finalize()
		return artifact, ErrMissingArtifact
	}
	reportCapability(reporter, "finding-enrichment", "info", "EPSS/KEV 보강 시작")
	if c.enricher != nil && len(findings) > 0 {
		findings = c.enricher.Enrich(ctx, findings)
	}
	artifact.Findings = make([]model.PrioritizedFinding, 0, len(findings))
	for _, finding := range cloneVulnerabilities(findings) {
		artifact.Findings = append(artifact.Findings, model.PrioritizedFinding{Vulnerability: finding})
	}
	finishArtifact(&artifact.Meta, c.now(), 0, ctx.Err())
	artifact.Finalize()
	return artifact, ctx.Err()
}

func newArtifactMeta(producer model.CapabilityID, kind string, started time.Time) model.ArtifactMeta {
	return model.ArtifactMeta{ID: fmt.Sprintf("%s-%d-%d", producer, started.UnixNano(), artifactSequence.Add(1)), Kind: kind, SchemaVersion: "2.0", Producer: producer, StartedAt: started, Status: model.ArtifactComplete}
}

func finishArtifact(meta *model.ArtifactMeta, finished time.Time, warnings int, err error) {
	meta.FinishedAt = finished
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		meta.Status = model.ArtifactCanceled
	case err != nil:
		meta.Status = model.ArtifactFailed
	case warnings > 0:
		meta.Status = model.ArtifactPartial
	default:
		meta.Status = model.ArtifactComplete
	}
}

func artifactUsable(status model.ArtifactStatus) bool {
	return status == model.ArtifactComplete || status == model.ArtifactPartial
}

func reportCapability(reporter CapabilityReporter, phase, level, message string) {
	if reporter != nil {
		reporter.Report(phase, level, message)
	}
}

func cloneSubdomains(in []model.Subdomain) []model.Subdomain {
	out := append([]model.Subdomain(nil), in...)
	for i := range out {
		out[i].IPs = append([]string(nil), out[i].IPs...)
	}
	return out
}

func cloneVulnerabilities(in []model.Vulnerability) []model.Vulnerability {
	out := append([]model.Vulnerability(nil), in...)
	for i := range out {
		out[i].CVEs = append([]string(nil), out[i].CVEs...)
	}
	return out
}

func targetsFromAsset(root string, asset model.Asset) model.TargetSet {
	seen := make(map[string]bool)
	var out model.TargetSet
	add := func(canonical, hostname, ip, source string) {
		if canonical == "" || seen[canonical] {
			return
		}
		seen[canonical] = true
		out = append(out, model.Target{Canonical: canonical, Hostname: hostname, IP: ip, Source: source})
	}
	for _, record := range asset.DNSRecords {
		if strings.EqualFold(record.Type, "A") || strings.EqualFold(record.Type, "AAAA") {
			if ip := net.ParseIP(strings.TrimSpace(record.Value)); ip != nil {
				add(ip.String(), root, ip.String(), "dns")
			}
		}
	}
	for _, subdomain := range asset.Subdomains {
		for _, rawIP := range subdomain.IPs {
			if ip := net.ParseIP(rawIP); ip != nil {
				add(ip.String(), subdomain.Name, ip.String(), "subdomain")
			}
		}
	}
	if len(out) == 0 {
		add(root, root, "", "root")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Canonical < out[j].Canonical })
	return out
}

func admitServiceTargets(ctx context.Context, input model.TargetSet, resolver hostResolver, allowPublic bool) (model.TargetSet, []string) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	seen := make(map[string]bool)
	var out model.TargetSet
	var warnings []string
	for _, target := range input {
		if ctx.Err() != nil {
			break
		}
		ips := []string{target.Canonical}
		if net.ParseIP(target.Canonical) == nil {
			var err error
			ips, err = resolver.LookupHost(ctx, target.Canonical)
			if err != nil || len(ips) == 0 {
				warnings = append(warnings, target.Canonical+" 호스트를 IP로 확인하지 못했습니다")
				continue
			}
		}
		for _, rawIP := range ips {
			ip := net.ParseIP(rawIP)
			if ip == nil {
				continue
			}
			canonical := ip.String()
			if !allowPublic && isPublicIP(ip) {
				warnings = append(warnings, canonical+" 공인 IP를 제외했습니다")
				continue
			}
			if seen[canonical] {
				continue
			}
			seen[canonical] = true
			out = append(out, model.Target{Canonical: canonical, Hostname: target.Hostname, IP: canonical, Source: target.Source})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Canonical < out[j].Canonical })
	return out, warnings
}
