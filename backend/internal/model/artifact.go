package model

import (
	"sort"
	"time"
)

// CapabilityID identifies one independently executable producer.
type CapabilityID string

const (
	CapabilityAssets     CapabilityID = "asset_discovery"
	CapabilityServices   CapabilityID = "service_discovery"
	CapabilityInterfaces CapabilityID = "interface_discovery"
	CapabilityAssessment CapabilityID = "vulnerability_assessment"
	CapabilityEnrichment CapabilityID = "finding_enrichment"
)

// ArtifactStatus describes whether a producer published all requested output.
type ArtifactStatus string

const (
	ArtifactComplete ArtifactStatus = "complete"
	ArtifactPartial  ArtifactStatus = "partial"
	ArtifactFailed   ArtifactStatus = "failed"
	ArtifactCanceled ArtifactStatus = "canceled"
)

// CapabilityStatus is the state of a capability in an execution manifest.
type CapabilityStatus string

const (
	CapabilityRequested           CapabilityStatus = "requested"
	CapabilityRunning             CapabilityStatus = "running"
	CapabilityComplete            CapabilityStatus = "complete"
	CapabilityPartial             CapabilityStatus = "partial"
	CapabilityFailed              CapabilityStatus = "failed"
	CapabilityCanceled            CapabilityStatus = "canceled"
	CapabilitySkippedMissingInput CapabilityStatus = "skipped_missing_input"
	CapabilityNotRequested        CapabilityStatus = "not_requested"
)

// ArtifactRef is a stable reference to a published artifact.
type ArtifactRef struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	SchemaVersion string `json:"schema_version"`
}

// ArtifactMeta is shared by every independently exportable artifact.
type ArtifactMeta struct {
	ID            string         `json:"id"`
	Kind          string         `json:"kind"`
	SchemaVersion string         `json:"schema_version"`
	Producer      CapabilityID   `json:"producer"`
	StartedAt     time.Time      `json:"started_at"`
	FinishedAt    time.Time      `json:"finished_at"`
	Status        ArtifactStatus `json:"status"`
	Inputs        []ArtifactRef  `json:"inputs,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

func (m ArtifactMeta) Ref() ArtifactRef {
	return ArtifactRef{ID: m.ID, Kind: m.Kind, SchemaVersion: m.SchemaVersion}
}

func (m ArtifactMeta) clone() ArtifactMeta {
	m.Inputs = append([]ArtifactRef(nil), m.Inputs...)
	m.Warnings = append([]string(nil), m.Warnings...)
	return m
}

// Target is a normalized asset subject. Canonical is the value passed to later capabilities.
type Target struct {
	Canonical string `json:"canonical"`
	Hostname  string `json:"hostname,omitempty"`
	IP        string `json:"ip,omitempty"`
	Source    string `json:"source"`
}

type TargetSet []Target

// WebOrigin is an admitted HTTP origin; discovery never expands its authorization scope.
type WebOrigin struct {
	URL      string `json:"url"`
	Source   string `json:"source"`
	Explicit bool   `json:"explicit,omitempty"`
}

type WebOriginSet []WebOrigin

// ApprovedURLSubject is a separately admitted explicit assessment subject.
type ApprovedURLSubject struct {
	URL string `json:"url"`
}

// AssessmentSubject records every subject an assessment artifact covers.
type AssessmentSubject struct {
	Kind     string `json:"kind"`
	Target   string `json:"target"`
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// APIUnresolvedExpression preserves bounded static evidence that cannot be safely resolved.
type APIUnresolvedExpression struct {
	Resolution  string `json:"resolution"`
	Expression  string `json:"expression"`
	DocumentURL string `json:"document_url"`
	Locator     string `json:"locator"`
	Method      string `json:"method,omitempty"`
}

type AssetArtifact struct {
	Meta    ArtifactMeta `json:"meta"`
	Root    string       `json:"root"`
	Assets  Asset        `json:"assets"`
	Targets TargetSet    `json:"targets"`
}

type ServiceArtifact struct {
	Meta      ArtifactMeta `json:"meta"`
	Targets   TargetSet    `json:"targets"`
	Inventory []Port       `json:"inventory"`
}

type InterfaceArtifact struct {
	Meta       ArtifactMeta              `json:"meta"`
	Origins    WebOriginSet              `json:"origins"`
	Documents  []APIDocument             `json:"documents"`
	Endpoints  []APIEndpoint             `json:"endpoints"`
	Unresolved []APIUnresolvedExpression `json:"unresolved"`
}

type FindingArtifact struct {
	Meta     ArtifactMeta        `json:"meta"`
	Subjects []AssessmentSubject `json:"subjects"`
	Findings []Vulnerability     `json:"findings"`
}

// PrioritizedFinding keeps v2 rank metadata separate from the legacy finding contract.
type PrioritizedFinding struct {
	Vulnerability
	Rank int `json:"rank"`
}

type EnrichmentArtifact struct {
	Meta     ArtifactMeta         `json:"meta"`
	Source   ArtifactRef          `json:"source"`
	Findings []PrioritizedFinding `json:"findings"`
}

type ArtifactBundle struct {
	Assets     *AssetArtifact      `json:"assets,omitempty"`
	Services   *ServiceArtifact    `json:"services,omitempty"`
	Interfaces *InterfaceArtifact  `json:"interfaces,omitempty"`
	Findings   *FindingArtifact    `json:"findings,omitempty"`
	Enrichment *EnrichmentArtifact `json:"enrichment,omitempty"`
}

type CapabilityExecution struct {
	Capability CapabilityID     `json:"capability"`
	Status     CapabilityStatus `json:"status"`
	StartedAt  time.Time        `json:"started_at,omitempty"`
	FinishedAt time.Time        `json:"finished_at,omitempty"`
	Artifact   *ArtifactRef     `json:"artifact,omitempty"`
	Warning    string           `json:"warning,omitempty"`
}

type RunRequestSummary struct {
	Target              string   `json:"target"`
	Profile             string   `json:"profile"`
	OriginURL           string   `json:"origin_url,omitempty"`
	ApprovedURLSubjects []string `json:"approved_url_subjects,omitempty"`
	AllowPublic         bool     `json:"allow_public"`
}

// RunRecord is the canonical v2 storage and export contract.
type RunRecord struct {
	SchemaVersion string                `json:"schema_version"`
	ID            string                `json:"id"`
	Request       RunRequestSummary     `json:"request"`
	StartedAt     time.Time             `json:"started_at"`
	FinishedAt    time.Time             `json:"finished_at"`
	Manifest      []CapabilityExecution `json:"manifest"`
	Artifacts     ArtifactBundle        `json:"artifacts"`
	Warnings      []string              `json:"warnings,omitempty"`
}

func (a AssetArtifact) Clone() AssetArtifact {
	a.Meta = a.Meta.clone()
	a.Assets = cloneAsset(a.Assets)
	a.Targets = append(TargetSet(nil), a.Targets...)
	return a
}

func (a ServiceArtifact) Clone() ServiceArtifact {
	a.Meta = a.Meta.clone()
	a.Targets = append(TargetSet(nil), a.Targets...)
	a.Inventory = append([]Port(nil), a.Inventory...)
	return a
}

func (a InterfaceArtifact) Clone() InterfaceArtifact {
	a.Meta = a.Meta.clone()
	a.Origins = append(WebOriginSet(nil), a.Origins...)
	a.Documents = append([]APIDocument(nil), a.Documents...)
	a.Endpoints = cloneEndpoints(a.Endpoints)
	a.Unresolved = append([]APIUnresolvedExpression(nil), a.Unresolved...)
	return a
}

func (a FindingArtifact) Clone() FindingArtifact {
	a.Meta = a.Meta.clone()
	a.Subjects = append([]AssessmentSubject(nil), a.Subjects...)
	a.Findings = cloneFindings(a.Findings)
	return a
}

func (a EnrichmentArtifact) Clone() EnrichmentArtifact {
	a.Meta = a.Meta.clone()
	a.Findings = clonePrioritizedFindings(a.Findings)
	return a
}

func (b ArtifactBundle) Clone() ArtifactBundle {
	if b.Assets != nil {
		value := b.Assets.Clone()
		b.Assets = &value
	}
	if b.Services != nil {
		value := b.Services.Clone()
		b.Services = &value
	}
	if b.Interfaces != nil {
		value := b.Interfaces.Clone()
		b.Interfaces = &value
	}
	if b.Findings != nil {
		value := b.Findings.Clone()
		b.Findings = &value
	}
	if b.Enrichment != nil {
		value := b.Enrichment.Clone()
		b.Enrichment = &value
	}
	return b
}

func (r RunRecord) Clone() RunRecord {
	r.Request.ApprovedURLSubjects = append([]string(nil), r.Request.ApprovedURLSubjects...)
	r.Manifest = append([]CapabilityExecution(nil), r.Manifest...)
	for i := range r.Manifest {
		if r.Manifest[i].Artifact != nil {
			ref := *r.Manifest[i].Artifact
			r.Manifest[i].Artifact = &ref
		}
	}
	r.Artifacts = r.Artifacts.Clone()
	r.Warnings = append([]string(nil), r.Warnings...)
	return r
}

func (a *AssetArtifact) Finalize() {
	finalizeMeta(&a.Meta)
	sort.Slice(a.Assets.Subdomains, func(i, j int) bool { return a.Assets.Subdomains[i].Name < a.Assets.Subdomains[j].Name })
	for i := range a.Assets.Subdomains {
		sort.Strings(a.Assets.Subdomains[i].IPs)
	}
	sort.Slice(a.Assets.DNSRecords, func(i, j int) bool {
		l, r := a.Assets.DNSRecords[i], a.Assets.DNSRecords[j]
		if l.Name != r.Name {
			return l.Name < r.Name
		}
		if l.Type != r.Type {
			return l.Type < r.Type
		}
		return l.Value < r.Value
	})
	sort.Slice(a.Assets.MailServers, func(i, j int) bool {
		l, r := a.Assets.MailServers[i], a.Assets.MailServers[j]
		if l.Host != r.Host {
			return l.Host < r.Host
		}
		return l.Preference < r.Preference
	})
	sortTargets(a.Targets)
}

func (a *ServiceArtifact) Finalize() {
	finalizeMeta(&a.Meta)
	sortTargets(a.Targets)
	sortPortsModel(a.Inventory)
}

func (a *InterfaceArtifact) Finalize() {
	finalizeMeta(&a.Meta)
	sort.Slice(a.Origins, func(i, j int) bool { return a.Origins[i].URL < a.Origins[j].URL })
	sort.Slice(a.Documents, func(i, j int) bool { return a.Documents[i].URL < a.Documents[j].URL })
	sort.Slice(a.Endpoints, func(i, j int) bool {
		if a.Endpoints[i].URL != a.Endpoints[j].URL {
			return a.Endpoints[i].URL < a.Endpoints[j].URL
		}
		return a.Endpoints[i].Method < a.Endpoints[j].Method
	})
	for i := range a.Endpoints {
		sort.Strings(a.Endpoints[i].Sources)
		sort.Slice(a.Endpoints[i].Evidence, func(left, right int) bool {
			l, r := a.Endpoints[i].Evidence[left], a.Endpoints[i].Evidence[right]
			if l.DocumentURL != r.DocumentURL {
				return l.DocumentURL < r.DocumentURL
			}
			if l.Locator != r.Locator {
				return l.Locator < r.Locator
			}
			if l.Kind != r.Kind {
				return l.Kind < r.Kind
			}
			return l.ObservedValue < r.ObservedValue
		})
	}
	sort.Slice(a.Unresolved, func(i, j int) bool {
		l, r := a.Unresolved[i], a.Unresolved[j]
		if l.DocumentURL != r.DocumentURL {
			return l.DocumentURL < r.DocumentURL
		}
		if l.Locator != r.Locator {
			return l.Locator < r.Locator
		}
		if l.Method != r.Method {
			return l.Method < r.Method
		}
		return l.Expression < r.Expression
	})
}

func (a *FindingArtifact) Finalize() {
	finalizeMeta(&a.Meta)
	sort.Slice(a.Subjects, func(i, j int) bool {
		l, r := a.Subjects[i], a.Subjects[j]
		if l.Target != r.Target {
			return l.Target < r.Target
		}
		if l.Protocol != r.Protocol {
			return l.Protocol < r.Protocol
		}
		if l.Port != r.Port {
			return l.Port < r.Port
		}
		return l.Kind < r.Kind
	})
	sortFindingsStable(a.Findings)
}

func (a *EnrichmentArtifact) Finalize() {
	finalizeMeta(&a.Meta)
	sortPrioritizedFindings(a.Findings)
	for i := range a.Findings {
		a.Findings[i].Rank = i + 1
	}
}

func (r *RunRecord) Finalize() {
	if r.Artifacts.Assets != nil {
		r.Artifacts.Assets.Finalize()
	}
	if r.Artifacts.Services != nil {
		r.Artifacts.Services.Finalize()
	}
	if r.Artifacts.Interfaces != nil {
		r.Artifacts.Interfaces.Finalize()
	}
	if r.Artifacts.Findings != nil {
		r.Artifacts.Findings.Finalize()
	}
	if r.Artifacts.Enrichment != nil {
		r.Artifacts.Enrichment.Finalize()
	}
	sort.Strings(r.Warnings)
}

func finalizeMeta(meta *ArtifactMeta) {
	sort.Slice(meta.Inputs, func(i, j int) bool {
		if meta.Inputs[i].Kind != meta.Inputs[j].Kind {
			return meta.Inputs[i].Kind < meta.Inputs[j].Kind
		}
		return meta.Inputs[i].ID < meta.Inputs[j].ID
	})
	sort.Strings(meta.Warnings)
}

func ProjectLegacy(r RunRecord) ScanResult {
	result := ScanResult{Target: r.Request.Target, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt}
	if r.Artifacts.Assets != nil {
		result.Asset = cloneAsset(r.Artifacts.Assets.Assets)
	}
	if r.Artifacts.Services != nil {
		result.Asset.Ports = append([]Port(nil), r.Artifacts.Services.Inventory...)
	}
	if r.Artifacts.Interfaces != nil {
		result.API = APIInventory{Performed: true, Documents: append([]APIDocument(nil), r.Artifacts.Interfaces.Documents...), Endpoints: cloneEndpoints(r.Artifacts.Interfaces.Endpoints)}
	}
	if r.Artifacts.Enrichment != nil {
		findings := make([]Vulnerability, 0, len(r.Artifacts.Enrichment.Findings))
		for _, prioritized := range r.Artifacts.Enrichment.Findings {
			findings = append(findings, prioritized.Vulnerability)
		}
		result.Vulnerabilities = cloneFindings(findings)
	} else if r.Artifacts.Findings != nil {
		result.Vulnerabilities = cloneFindings(r.Artifacts.Findings.Findings)
	}
	return result
}

func cloneAsset(a Asset) Asset {
	a.Subdomains = append([]Subdomain(nil), a.Subdomains...)
	for i := range a.Subdomains {
		a.Subdomains[i].IPs = append([]string(nil), a.Subdomains[i].IPs...)
	}
	a.MailServers = append([]MailServer(nil), a.MailServers...)
	a.DNSRecords = append([]DNSRecord(nil), a.DNSRecords...)
	a.Ports = append([]Port(nil), a.Ports...)
	return a
}

func cloneEndpoints(in []APIEndpoint) []APIEndpoint {
	out := append([]APIEndpoint(nil), in...)
	for i := range out {
		out[i].Sources = append([]string(nil), out[i].Sources...)
		out[i].Evidence = append([]APIEvidence(nil), out[i].Evidence...)
	}
	return out
}

func cloneFindings(in []Vulnerability) []Vulnerability {
	out := append([]Vulnerability(nil), in...)
	for i := range out {
		out[i].CVEs = append([]string(nil), out[i].CVEs...)
	}
	return out
}

func clonePrioritizedFindings(in []PrioritizedFinding) []PrioritizedFinding {
	out := append([]PrioritizedFinding(nil), in...)
	for i := range out {
		out[i].CVEs = append([]string(nil), out[i].CVEs...)
	}
	return out
}

func sortTargets(targets TargetSet) {
	sort.Slice(targets, func(i, j int) bool {
		l, r := targets[i], targets[j]
		if l.Canonical != r.Canonical {
			return l.Canonical < r.Canonical
		}
		if l.IP != r.IP {
			return l.IP < r.IP
		}
		if l.Hostname != r.Hostname {
			return l.Hostname < r.Hostname
		}
		return l.Source < r.Source
	})
}
func sortPortsModel(ports []Port) {
	sort.Slice(ports, func(i, j int) bool {
		l, r := ports[i], ports[j]
		if l.Target != r.Target {
			return l.Target < r.Target
		}
		if l.Protocol != r.Protocol {
			return l.Protocol < r.Protocol
		}
		if l.Number != r.Number {
			return l.Number < r.Number
		}
		if l.Product != r.Product {
			return l.Product < r.Product
		}
		return l.Version < r.Version
	})
}
func sortFindingsStable(v []Vulnerability) {
	sort.Slice(v, func(i, j int) bool {
		l, r := v[i], v[j]
		if l.Target != r.Target {
			return l.Target < r.Target
		}
		if l.ID != r.ID {
			return l.ID < r.ID
		}
		return l.Source < r.Source
	})
}
func sortPrioritizedFindings(v []PrioritizedFinding) {
	sort.SliceStable(v, func(i, j int) bool {
		l, r := v[i].Vulnerability, v[j].Vulnerability
		if l.KEV != r.KEV {
			return l.KEV
		}
		if l.CVSS != r.CVSS {
			return l.CVSS > r.CVSS
		}
		if l.EPSS != r.EPSS {
			return l.EPSS > r.EPSS
		}
		if l.Target != r.Target {
			return l.Target < r.Target
		}
		if l.ID != r.ID {
			return l.ID < r.ID
		}
		return l.Source < r.Source
	})
}
