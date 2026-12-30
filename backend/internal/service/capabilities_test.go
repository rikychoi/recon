package service

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

type capabilityPlanBuilder struct{ plan *ScanPlan }

func (b capabilityPlanBuilder) Build(context.Context, ScanRequest, io.Writer) (*ScanPlan, error) {
	return b.plan, nil
}

type orderAssetCapability struct{ order *[]string }

func (c orderAssetCapability) Discover(_ context.Context, input AssetDiscoveryInput, _ CapabilityReporter) (model.AssetArtifact, error) {
	*c.order = append(*c.order, "assets")
	return model.AssetArtifact{Meta: completedMeta(model.CapabilityAssets, "asset_artifact", "a"), Root: input.Root, Assets: model.Asset{Domain: input.Root}, Targets: model.TargetSet{{Canonical: "127.0.0.1", IP: "127.0.0.1", Source: "root"}}}, nil
}

type orderServiceCapability struct {
	order    *[]string
	complete *bool
}

func (c orderServiceCapability) Discover(_ context.Context, input ServiceDiscoveryInput, _ CapabilityReporter) (model.ServiceArtifact, error) {
	*c.order = append(*c.order, "services")
	if input.Source == nil || input.Source.Meta.Status != model.ArtifactComplete {
		return model.ServiceArtifact{}, errors.New("asset barrier missing")
	}
	*c.complete = true
	meta := completedMeta(model.CapabilityServices, "service_artifact", "s")
	meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.ServiceArtifact{Meta: meta, Targets: append(model.TargetSet(nil), input.Source.Targets...), Inventory: []model.Port{{Target: "127.0.0.1", Number: 8080, Protocol: "tcp", Service: "http"}}}, nil
}

type orderInterfaceCapability struct {
	order           *[]string
	serviceComplete *bool
}

func (c orderInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	*c.order = append(*c.order, "interfaces")
	if !*c.serviceComplete || input.Source == nil {
		return model.InterfaceArtifact{}, errors.New("service barrier missing")
	}
	meta := completedMeta(model.CapabilityInterfaces, "interface_artifact", "i")
	meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.InterfaceArtifact{Meta: meta, Origins: append(model.WebOriginSet(nil), input.Origins...), Endpoints: []model.APIEndpoint{{URL: "http://127.0.0.1:8080/from-interface", Method: "GET", Verification: "candidate"}}}, nil
}

type orderAssessmentCapability struct {
	order *[]string
	urls  *[]string
}

func (c orderAssessmentCapability) Assess(_ context.Context, input AssessmentInput, _ CapabilityReporter) (model.FindingArtifact, error) {
	*c.order = append(*c.order, "assessment")
	if input.Source == nil || input.Source.Meta.Status != model.ArtifactComplete {
		return model.FindingArtifact{}, errors.New("service input missing")
	}
	for _, subject := range input.ApprovedURLSubjects {
		*c.urls = append(*c.urls, subject.URL)
	}
	meta := completedMeta(model.CapabilityAssessment, "finding_artifact", "f")
	meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.FindingArtifact{Meta: meta, Subjects: []model.AssessmentSubject{{Kind: "service", Target: input.Source.Inventory[0].Target, Port: 8080}}}, nil
}

type orderEnrichmentCapability struct{ order *[]string }

func (c orderEnrichmentCapability) EnrichFindings(_ context.Context, input EnrichmentInput, _ CapabilityReporter) (model.EnrichmentArtifact, error) {
	*c.order = append(*c.order, "enrichment")
	if input.Source == nil {
		return model.EnrichmentArtifact{}, ErrMissingArtifact
	}
	prioritized := make([]model.PrioritizedFinding, 0, len(input.Source.Findings))
	for _, finding := range cloneVulnerabilities(input.Source.Findings) {
		prioritized = append(prioritized, model.PrioritizedFinding{Vulnerability: finding})
	}
	meta := completedMeta(model.CapabilityEnrichment, "enrichment_artifact", "e")
	meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.EnrichmentArtifact{Meta: meta, Source: input.Source.Meta.Ref(), Findings: prioritized}, nil
}

type failingInterfaceCapability struct{ order *[]string }

func (c failingInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	*c.order = append(*c.order, "interfaces")
	meta := completedMeta(model.CapabilityInterfaces, "interface_artifact", "i-failed")
	meta.Status = model.ArtifactFailed
	meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.InterfaceArtifact{Meta: meta, Origins: append(model.WebOriginSet(nil), input.Origins...)}, errors.New("interface fatal")
}

type failingAssessmentCapability struct{ order *[]string }

func (c failingAssessmentCapability) Assess(_ context.Context, input AssessmentInput, _ CapabilityReporter) (model.FindingArtifact, error) {
	*c.order = append(*c.order, "assessment")
	meta := completedMeta(model.CapabilityAssessment, "finding_artifact", "f-failed")
	meta.Status = model.ArtifactFailed
	meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.FindingArtifact{Meta: meta, Subjects: []model.AssessmentSubject{{Kind: "service", Target: "127.0.0.1", Port: 8080}}}, errors.New("assessment fatal")
}

type partialInterfaceCapability struct{ order *[]string }

func (c partialInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	*c.order = append(*c.order, "interfaces")
	meta := completedMeta(model.CapabilityInterfaces, "interface_artifact", "i-partial")
	meta.Status, meta.Warnings, meta.Inputs = model.ArtifactPartial, []string{"one document failed"}, []model.ArtifactRef{input.Source.Meta.Ref()}
	return model.InterfaceArtifact{Meta: meta, Origins: append(model.WebOriginSet(nil), input.Origins...)}, nil
}

type failingServiceCapability struct{ order *[]string }

func (c failingServiceCapability) Discover(_ context.Context, input ServiceDiscoveryInput, _ CapabilityReporter) (model.ServiceArtifact, error) {
	*c.order = append(*c.order, "services")
	meta := completedMeta(model.CapabilityServices, "service_artifact", "s-failed")
	meta.Status = model.ArtifactFailed
	if input.Source != nil {
		meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
	}
	return model.ServiceArtifact{Meta: meta}, errors.New("service fatal")
}

type seedOnlyInterfaceCapability struct{ order *[]string }

func (c seedOnlyInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	*c.order = append(*c.order, "interfaces")
	if input.Source != nil || len(input.Origins) == 0 {
		return model.InterfaceArtifact{}, errors.New("unexpected service input")
	}
	return model.InterfaceArtifact{Meta: completedMeta(model.CapabilityInterfaces, "interface_artifact", "i-seed"), Origins: append(model.WebOriginSet(nil), input.Origins...)}, nil
}

type passiveInterfaceCapability struct{ order *[]string }

func (c passiveInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	*c.order = append(*c.order, "interfaces")
	if input.Source != nil || input.AssetSource == nil || len(input.Origins) != 2 {
		return model.InterfaceArtifact{}, errors.New("asset input missing")
	}
	meta := completedMeta(model.CapabilityInterfaces, "interface_artifact", "i-passive")
	meta.Inputs = []model.ArtifactRef{input.AssetSource.Meta.Ref()}
	return model.InterfaceArtifact{Meta: meta, Origins: append(model.WebOriginSet(nil), input.Origins...)}, nil
}

type canceledInterfaceCapability struct{}

func (canceledInterfaceCapability) DiscoverInterface(_ context.Context, input InterfaceDiscoveryInput, _ CapabilityReporter) (model.InterfaceArtifact, error) {
	meta := completedMeta(model.CapabilityInterfaces, "interface_artifact", "i-canceled")
	meta.Status = model.ArtifactCanceled
	return model.InterfaceArtifact{Meta: meta, Origins: input.Origins, Endpoints: []model.APIEndpoint{{Method: "GET", URL: "http://127.0.0.1/v1"}}}, context.Canceled
}

type seedOnlyAssessmentCapability struct{ order, urls *[]string }

func (c seedOnlyAssessmentCapability) Assess(_ context.Context, input AssessmentInput, _ CapabilityReporter) (model.FindingArtifact, error) {
	*c.order = append(*c.order, "assessment")
	if input.Source != nil || input.Assets != nil || len(input.Targets) != 0 || len(input.Inventory) != 0 {
		return model.FindingArtifact{}, errors.New("unexpected service subjects")
	}
	for _, subject := range input.ApprovedURLSubjects {
		*c.urls = append(*c.urls, subject.URL)
	}
	return model.FindingArtifact{Meta: completedMeta(model.CapabilityAssessment, "finding_artifact", "f-seed"), Subjects: []model.AssessmentSubject{{Kind: "url", Target: input.ApprovedURLSubjects[0].URL}}}, nil
}

func completedMeta(producer model.CapabilityID, kind, id string) model.ArtifactMeta {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return model.ArtifactMeta{ID: id, Kind: kind, SchemaVersion: "2.0", Producer: producer, StartedAt: now, FinishedAt: now, Status: model.ArtifactComplete}
}

func TestTypedRunnerProfilesOrderBarrierAndIndependentAssessmentInput(t *testing.T) {
	var order, urls []string
	serviceComplete := false
	plan := &ScanPlan{
		Assets: orderAssetCapability{order: &order}, Services: orderServiceCapability{order: &order, complete: &serviceComplete},
		Interfaces: orderInterfaceCapability{order: &order, serviceComplete: &serviceComplete}, Assessment: orderAssessmentCapability{order: &order, urls: &urls}, Enrichment: orderEnrichmentCapability{order: &order},
	}
	runner := NewScanRunner(capabilityPlanBuilder{plan: plan})
	runner.resolver = staticHostResolver{"127.0.0.1": {"127.0.0.1"}}
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, APIURLs: []string{"http://127.0.0.1:8080/explicit"}, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"assets", "services", "interfaces", "assessment", "enrichment"}) {
		t.Fatalf("order = %#v", order)
	}
	if !reflect.DeepEqual(urls, []string{"http://127.0.0.1:8080/explicit"}) {
		t.Fatalf("approved URL subjects = %#v", urls)
	}
	if outcome.Record == nil || len(outcome.Record.Manifest) != 5 {
		t.Fatalf("record = %#v", outcome.Record)
	}
	for _, execution := range outcome.Record.Manifest {
		if execution.Status != model.CapabilityComplete {
			t.Fatalf("manifest = %#v", outcome.Record.Manifest)
		}
	}

	order = nil
	passivePlan := &ScanPlan{Assets: orderAssetCapability{order: &order}, Interfaces: passiveInterfaceCapability{order: &order}}
	passive := NewScanRunner(capabilityPlanBuilder{plan: passivePlan})
	passiveOutcome, err := passive.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModePassive, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"assets", "interfaces"}) {
		t.Fatalf("passive order = %#v", order)
	}
	for _, execution := range passiveOutcome.Record.Manifest[1:] {
		want := model.CapabilityNotRequested
		if execution.Capability == model.CapabilityInterfaces {
			want = model.CapabilityComplete
		}
		if execution.Status != want {
			t.Fatalf("passive manifest = %#v", passiveOutcome.Record.Manifest)
		}
	}
}

func TestAPIModeRunsOnlyInterfaceCapability(t *testing.T) {
	plan := &ScanPlan{Interfaces: emptyInterfaceCapability{}}
	runner := NewScanRunner(capabilityPlanBuilder{plan: plan})
	runner.resolver = staticHostResolver{"127.0.0.1": {"127.0.0.1"}}
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeAPI, OriginURL: "http://127.0.0.1:8081", Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Record.Artifacts.Assets != nil || outcome.Record.Artifacts.Services != nil || outcome.Record.Artifacts.Findings != nil || outcome.Record.Artifacts.Enrichment != nil || outcome.Record.Artifacts.Interfaces == nil {
		t.Fatalf("artifacts = %#v", outcome.Record.Artifacts)
	}
	for _, execution := range outcome.Record.Manifest {
		want := model.CapabilityNotRequested
		if execution.Capability == model.CapabilityInterfaces {
			want = model.CapabilityComplete
		}
		if execution.Status != want {
			t.Fatalf("manifest = %#v", outcome.Record.Manifest)
		}
	}
	if !outcome.Result.API.Performed || outcome.Result.Asset.Domain != "" || len(outcome.Record.Artifacts.Interfaces.Meta.Inputs) != 0 || outcome.Record.Request.OriginURL != "http://127.0.0.1:8081/" || len(outcome.Record.Artifacts.Interfaces.Origins) != 1 {
		t.Fatalf("API-only projection = %#v", outcome)
	}
}

func TestAPIModeCancellationPreservesPartialInterfaceArtifact(t *testing.T) {
	runner := NewScanRunner(capabilityPlanBuilder{plan: &ScanPlan{Interfaces: canceledInterfaceCapability{}}})
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeAPI, Timeout: time.Second}, nil)
	if !errors.Is(err, context.Canceled) || outcome.Record == nil || outcome.Record.Artifacts.Interfaces == nil {
		t.Fatalf("outcome/error = %#v / %v", outcome, err)
	}
	if outcome.Record.Manifest[2].Status != model.CapabilityCanceled || len(outcome.Record.Artifacts.Interfaces.Endpoints) != 1 || !outcome.Result.API.Performed {
		t.Fatalf("partial result = %#v", outcome)
	}
}

func TestInvalidExplicitURLNeverReachesCapabilities(t *testing.T) {
	var order []string
	runner := NewScanRunner(capabilityPlanBuilder{plan: &ScanPlan{Assets: orderAssetCapability{order: &order}}})
	runner.resolver = staticHostResolver{"evil.test": {"127.0.0.1"}}
	_, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, APIURLs: []string{"http://evil.test/v1"}, Timeout: time.Second}, nil)
	if err == nil || len(order) != 0 {
		t.Fatalf("error/order = %v/%#v", err, order)
	}
}

type staticPortScanner struct{ ports []model.Port }

func (s staticPortScanner) Scan(context.Context, []string) ([]model.Port, error) {
	return append([]model.Port(nil), s.ports...), nil
}

func TestStandaloneCapabilitiesMissingInputNonMutationAndCancellation(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	services := &serviceCapability{port: staticPortScanner{ports: []model.Port{{Target: "127.0.0.1", Number: 443, Protocol: "tcp"}, {Target: "127.0.0.1", Number: 80, Protocol: "tcp"}}}, resolver: staticHostResolver{"seed.test": {"127.0.0.1"}}, now: now}
	seeds := model.TargetSet{{Canonical: "seed.test", Hostname: "seed.test", Source: "explicit"}}
	original := append(model.TargetSet(nil), seeds...)
	artifact, err := services.Discover(context.Background(), ServiceDiscoveryInput{Targets: seeds, Scope: ScopeDecision{Root: "seed.test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(seeds, original) {
		t.Fatalf("input mutated: %#v", seeds)
	}
	if artifact.Meta.Status != model.ArtifactComplete || artifact.Inventory[0].Number != 80 || len(artifact.Targets) != 1 {
		t.Fatalf("service artifact = %#v", artifact)
	}

	missing, err := services.Discover(context.Background(), ServiceDiscoveryInput{}, nil)
	if !errors.Is(err, ErrMissingArtifact) || missing.Meta.Status != model.ArtifactFailed {
		t.Fatalf("missing = %#v, %v", missing, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled, err := services.Discover(ctx, ServiceDiscoveryInput{Targets: seeds, Scope: ScopeDecision{Root: "seed.test"}}, nil)
	if !errors.Is(err, context.Canceled) || canceled.Meta.Status != model.ArtifactCanceled {
		t.Fatalf("canceled = %#v, %v", canceled, err)
	}
}

type mutatingEnricher struct{ calls int }

func (e *mutatingEnricher) Enrich(_ context.Context, findings []model.Vulnerability) []model.Vulnerability {
	e.calls++
	if len(findings) > 0 {
		findings[0].ID = "enriched"
	}
	return findings
}

func TestStandaloneEnrichmentSourceStatusMatrix(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	tests := []struct {
		name   string
		status model.ArtifactStatus
		source bool
		wantOK bool
	}{
		{name: "nil"},
		{name: "failed", source: true, status: model.ArtifactFailed},
		{name: "canceled", source: true, status: model.ArtifactCanceled},
		{name: "requested invalid", source: true, status: model.ArtifactStatus("requested")},
		{name: "running invalid", source: true, status: model.ArtifactStatus("running")},
		{name: "complete", source: true, status: model.ArtifactComplete, wantOK: true},
		{name: "partial", source: true, status: model.ArtifactPartial, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enricher := &mutatingEnricher{}
			capability := &enrichmentCapability{enricher: enricher, now: now}
			var source *model.FindingArtifact
			if tt.source {
				source = &model.FindingArtifact{Meta: model.ArtifactMeta{ID: "f", Kind: "finding_artifact", SchemaVersion: "2.0", Producer: model.CapabilityAssessment, Status: tt.status}, Findings: []model.Vulnerability{{ID: "original", CVEs: []string{"CVE-2026-0001"}}}}
			}
			artifact, err := capability.EnrichFindings(context.Background(), EnrichmentInput{Source: source}, nil)
			if tt.wantOK {
				if err != nil || artifact.Meta.Status != model.ArtifactComplete || enricher.calls != 1 || len(artifact.Meta.Inputs) != 1 || artifact.Source.ID != "f" {
					t.Fatalf("artifact/error/calls = %#v / %v / %d", artifact, err, enricher.calls)
				}
				if source.Findings[0].ID != "original" || source.Findings[0].CVEs[0] != "CVE-2026-0001" {
					t.Fatalf("source mutated = %#v", source)
				}
			} else {
				if !errors.Is(err, ErrMissingArtifact) || artifact.Meta.Status != model.ArtifactFailed || artifact.Meta.FinishedAt.IsZero() || enricher.calls != 0 || len(artifact.Findings) != 0 {
					t.Fatalf("artifact/error/calls = %#v / %v / %d", artifact, err, enricher.calls)
				}
				if tt.source && (len(artifact.Meta.Inputs) != 1 || artifact.Source.ID != "f") {
					t.Fatalf("invalid source ref = %#v / %#v", artifact.Source, artifact.Meta.Inputs)
				}
				if source != nil && (source.Findings[0].ID != "original" || source.Findings[0].CVEs[0] != "CVE-2026-0001") {
					t.Fatalf("invalid source mutated = %#v", source)
				}
			}
		})
	}
}

func TestAssessmentSendsOnlyApprovedExplicitURLsToAPIScanner(t *testing.T) {
	recorder := &recordingURLScanner{}
	now := func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	capability := &assessmentCapability{api: recorder, now: now}
	serviceArtifact := model.ServiceArtifact{Meta: completedMeta(model.CapabilityServices, "service_artifact", "s"), Targets: model.TargetSet{{Canonical: "127.0.0.1"}}}
	artifact, err := capability.Assess(context.Background(), AssessmentInput{Source: &serviceArtifact, ApprovedURLSubjects: []model.ApprovedURLSubject{{URL: "http://127.0.0.1/explicit"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(recorder.urls, []string{"http://127.0.0.1/explicit"}) {
		t.Fatalf("API scanner URLs = %#v", recorder.urls)
	}
	if artifact.Meta.Status != model.ArtifactComplete || len(artifact.Subjects) != 2 || artifact.Subjects[1].Kind != "url" {
		t.Fatalf("finding artifact = %#v", artifact)
	}
}

func TestRunnerContinuesIndependentCapabilitiesAfterFatalError(t *testing.T) {
	t.Run("interface fatal still assesses explicit URL", func(t *testing.T) {
		var order, urls []string
		serviceComplete := false
		plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: orderServiceCapability{&order, &serviceComplete}, Interfaces: failingInterfaceCapability{&order}, Assessment: orderAssessmentCapability{&order, &urls}, Enrichment: orderEnrichmentCapability{&order}}
		runner := NewScanRunner(capabilityPlanBuilder{plan})
		runner.resolver = staticHostResolver{"127.0.0.1": {"127.0.0.1"}}
		outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, APIURLs: []string{"http://127.0.0.1:8080/explicit"}, Timeout: time.Second}, nil)
		if err == nil || !strings.Contains(err.Error(), "interface fatal") {
			t.Fatalf("error = %v", err)
		}
		if !reflect.DeepEqual(order, []string{"assets", "services", "interfaces", "assessment", "enrichment"}) {
			t.Fatalf("order = %#v", order)
		}
		if !reflect.DeepEqual(urls, []string{"http://127.0.0.1:8080/explicit"}) {
			t.Fatalf("explicit URLs = %#v", urls)
		}
		if outcome.Record.Artifacts.Interfaces == nil || outcome.Record.Artifacts.Interfaces.Meta.Status != model.ArtifactFailed || outcome.Record.Artifacts.Findings == nil || outcome.Record.Artifacts.Enrichment == nil {
			t.Fatalf("artifacts = %#v", outcome.Record.Artifacts)
		}
	})

	t.Run("assessment fatal retains interface and skips enrichment", func(t *testing.T) {
		var order []string
		serviceComplete := false
		plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: orderServiceCapability{&order, &serviceComplete}, Interfaces: orderInterfaceCapability{&order, &serviceComplete}, Assessment: failingAssessmentCapability{&order}, Enrichment: orderEnrichmentCapability{&order}}
		runner := NewScanRunner(capabilityPlanBuilder{plan})
		outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, Timeout: time.Second}, nil)
		if err == nil || !strings.Contains(err.Error(), "assessment fatal") {
			t.Fatalf("error = %v", err)
		}
		if !reflect.DeepEqual(order, []string{"assets", "services", "interfaces", "assessment"}) {
			t.Fatalf("order = %#v", order)
		}
		if outcome.Record.Artifacts.Interfaces == nil || outcome.Record.Artifacts.Findings.Meta.Status != model.ArtifactFailed || outcome.Record.Artifacts.Enrichment != nil {
			t.Fatalf("artifacts = %#v", outcome.Record.Artifacts)
		}
		execution := outcome.Record.Manifest[4]
		if execution.Status != model.CapabilitySkippedMissingInput || !execution.StartedAt.IsZero() || execution.Warning == "" {
			t.Fatalf("enrichment manifest = %#v", execution)
		}
	})
}

func TestRunnerPartialInterfaceContinuesAssessmentAndEnrichment(t *testing.T) {
	var order, urls []string
	serviceComplete := false
	plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: orderServiceCapability{&order, &serviceComplete}, Interfaces: partialInterfaceCapability{&order}, Assessment: orderAssessmentCapability{&order, &urls}, Enrichment: orderEnrichmentCapability{&order}}
	runner := NewScanRunner(capabilityPlanBuilder{plan})
	outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"assets", "services", "interfaces", "assessment", "enrichment"}) {
		t.Fatalf("order = %#v", order)
	}
	if outcome.Record.Manifest[2].Status != model.CapabilityPartial || outcome.Record.Manifest[3].Status != model.CapabilityComplete || outcome.Record.Manifest[4].Status != model.CapabilityComplete {
		t.Fatalf("manifest = %#v", outcome.Record.Manifest)
	}
}

func TestRunnerServiceFatalDirectSeedContinuationMatrix(t *testing.T) {
	t.Run("combined explicit seeds run independent branches", func(t *testing.T) {
		var order, urls []string
		plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: failingServiceCapability{&order}, Interfaces: seedOnlyInterfaceCapability{&order}, Assessment: seedOnlyAssessmentCapability{&order, &urls}, Enrichment: orderEnrichmentCapability{&order}}
		runner := NewScanRunner(capabilityPlanBuilder{plan})
		runner.resolver = staticHostResolver{"127.0.0.1": {"127.0.0.1"}}
		outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, APIURLs: []string{"http://127.0.0.1:8080/explicit"}, Timeout: time.Second}, nil)
		if err == nil || !strings.Contains(err.Error(), "service fatal") {
			t.Fatalf("error = %v", err)
		}
		if !reflect.DeepEqual(order, []string{"assets", "services", "interfaces", "assessment", "enrichment"}) {
			t.Fatalf("order = %#v", order)
		}
		if !reflect.DeepEqual(urls, []string{"http://127.0.0.1:8080/explicit"}) {
			t.Fatalf("assessment URLs = %#v", urls)
		}
		if outcome.Record.Artifacts.Services.Meta.Status != model.ArtifactFailed || outcome.Record.Artifacts.Interfaces == nil || outcome.Record.Artifacts.Findings == nil || outcome.Record.Artifacts.Enrichment == nil {
			t.Fatalf("artifacts = %#v", outcome.Record.Artifacts)
		}
	})

	t.Run("explicit origin runs interface when assessment unavailable", func(t *testing.T) {
		var order []string
		plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: failingServiceCapability{&order}, Interfaces: seedOnlyInterfaceCapability{&order}}
		runner := NewScanRunner(capabilityPlanBuilder{plan})
		runner.resolver = staticHostResolver{"127.0.0.1": {"127.0.0.1"}}
		outcome, _ := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, APIURLs: []string{"http://127.0.0.1:8080/explicit"}, Timeout: time.Second}, nil)
		if !reflect.DeepEqual(order, []string{"assets", "services", "interfaces"}) || outcome.Record.Artifacts.Interfaces == nil {
			t.Fatalf("order/artifact = %#v/%#v", order, outcome.Record.Artifacts.Interfaces)
		}
	})

	t.Run("approved URL runs assessment without service subject", func(t *testing.T) {
		var order, urls []string
		plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: failingServiceCapability{&order}, Assessment: seedOnlyAssessmentCapability{&order, &urls}, Enrichment: orderEnrichmentCapability{&order}}
		runner := NewScanRunner(capabilityPlanBuilder{plan})
		runner.resolver = staticHostResolver{"127.0.0.1": {"127.0.0.1"}}
		_, _ = runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, APIURLs: []string{"http://127.0.0.1:8080/explicit"}, Timeout: time.Second}, nil)
		if !reflect.DeepEqual(order, []string{"assets", "services", "assessment", "enrichment"}) || !reflect.DeepEqual(urls, []string{"http://127.0.0.1:8080/explicit"}) {
			t.Fatalf("order/urls = %#v/%#v", order, urls)
		}
	})

	t.Run("without direct seeds dependent branches skip", func(t *testing.T) {
		var order, urls []string
		plan := &ScanPlan{Assets: orderAssetCapability{&order}, Services: failingServiceCapability{&order}, Interfaces: seedOnlyInterfaceCapability{&order}, Assessment: seedOnlyAssessmentCapability{&order, &urls}, Enrichment: orderEnrichmentCapability{&order}}
		runner := NewScanRunner(capabilityPlanBuilder{plan})
		outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, Timeout: time.Second}, nil)
		if err == nil || !strings.Contains(err.Error(), "service fatal") {
			t.Fatalf("error = %v", err)
		}
		if !reflect.DeepEqual(order, []string{"assets", "services"}) {
			t.Fatalf("order = %#v", order)
		}
		for _, index := range []int{2, 3, 4} {
			execution := outcome.Record.Manifest[index]
			if execution.Status != model.CapabilitySkippedMissingInput || !execution.StartedAt.IsZero() {
				t.Fatalf("manifest[%d] = %#v", index, execution)
			}
		}
	})
}

type cancelAssetCapability struct{ inner AssetDiscoverer }

func (c cancelAssetCapability) Discover(ctx context.Context, input AssetDiscoveryInput, reporter CapabilityReporter) (model.AssetArtifact, error) {
	artifact, _ := c.inner.Discover(ctx, input, reporter)
	return artifact, context.Canceled
}

type cancelServiceCapability struct{ inner ServiceDiscoverer }

func (c cancelServiceCapability) Discover(ctx context.Context, input ServiceDiscoveryInput, reporter CapabilityReporter) (model.ServiceArtifact, error) {
	artifact, _ := c.inner.Discover(ctx, input, reporter)
	return artifact, context.Canceled
}

type cancelInterfaceCapability struct{ inner InterfaceDiscoverer }

func (c cancelInterfaceCapability) DiscoverInterface(ctx context.Context, input InterfaceDiscoveryInput, reporter CapabilityReporter) (model.InterfaceArtifact, error) {
	artifact, _ := c.inner.DiscoverInterface(ctx, input, reporter)
	return artifact, context.Canceled
}

type cancelAssessmentCapability struct{ inner VulnerabilityAssessor }

func (c cancelAssessmentCapability) Assess(ctx context.Context, input AssessmentInput, reporter CapabilityReporter) (model.FindingArtifact, error) {
	artifact, _ := c.inner.Assess(ctx, input, reporter)
	return artifact, context.Canceled
}

type cancelEnrichmentCapability struct{ inner FindingEnricher }

func (c cancelEnrichmentCapability) EnrichFindings(ctx context.Context, input EnrichmentInput, reporter CapabilityReporter) (model.EnrichmentArtifact, error) {
	artifact, _ := c.inner.EnrichFindings(ctx, input, reporter)
	return artifact, context.Canceled
}

func TestRunnerCancellationManifestMatrix(t *testing.T) {
	capabilities := []model.CapabilityID{model.CapabilityAssets, model.CapabilityServices, model.CapabilityInterfaces, model.CapabilityAssessment, model.CapabilityEnrichment}
	for cancelIndex, canceledCapability := range capabilities {
		t.Run(string(canceledCapability), func(t *testing.T) {
			var order, urls []string
			serviceComplete := false
			assets := AssetDiscoverer(orderAssetCapability{&order})
			services := ServiceDiscoverer(orderServiceCapability{&order, &serviceComplete})
			interfaces := InterfaceDiscoverer(orderInterfaceCapability{&order, &serviceComplete})
			assessment := VulnerabilityAssessor(orderAssessmentCapability{&order, &urls})
			enrichment := FindingEnricher(orderEnrichmentCapability{&order})
			switch cancelIndex {
			case 0:
				assets = cancelAssetCapability{assets}
			case 1:
				services = cancelServiceCapability{services}
			case 2:
				interfaces = cancelInterfaceCapability{interfaces}
			case 3:
				assessment = cancelAssessmentCapability{assessment}
			case 4:
				enrichment = cancelEnrichmentCapability{enrichment}
			}
			runner := NewScanRunner(capabilityPlanBuilder{&ScanPlan{Assets: assets, Services: services, Interfaces: interfaces, Assessment: assessment, Enrichment: enrichment}})
			outcome, err := runner.Run(context.Background(), ScanRequest{Target: "127.0.0.1", Mode: ScanModeActive, Timeout: time.Second}, nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v", err)
			}
			if outcome.Record == nil {
				t.Fatal("missing run record")
			}
			for i, execution := range outcome.Record.Manifest {
				if execution.Status == model.CapabilityRequested || execution.Status == model.CapabilityRunning {
					t.Fatalf("terminal manifest = %#v", outcome.Record.Manifest)
				}
				switch {
				case i < cancelIndex:
					if execution.Status != model.CapabilityComplete {
						t.Fatalf("before cancel[%d] = %#v", i, execution)
					}
				case i == cancelIndex:
					if execution.Status != model.CapabilityCanceled || execution.StartedAt.IsZero() || execution.Artifact == nil {
						t.Fatalf("canceled[%d] = %#v", i, execution)
					}
				default:
					if execution.Status != model.CapabilitySkippedMissingInput || !execution.StartedAt.IsZero() || execution.Warning == "" {
						t.Fatalf("unstarted[%d] = %#v", i, execution)
					}
				}
			}
			meta := artifactMetaForCapability(outcome.Record.Artifacts, canceledCapability)
			if meta == nil || meta.Status != model.ArtifactCanceled {
				t.Fatalf("canceled artifact meta = %#v", meta)
			}
			if cancelIndex > 0 && len(meta.Inputs) == 0 {
				t.Fatalf("canceled artifact missing input refs: %#v", meta)
			}
		})
	}
}

func artifactMetaForCapability(bundle model.ArtifactBundle, capability model.CapabilityID) *model.ArtifactMeta {
	switch capability {
	case model.CapabilityAssets:
		if bundle.Assets != nil {
			return &bundle.Assets.Meta
		}
	case model.CapabilityServices:
		if bundle.Services != nil {
			return &bundle.Services.Meta
		}
	case model.CapabilityInterfaces:
		if bundle.Interfaces != nil {
			return &bundle.Interfaces.Meta
		}
	case model.CapabilityAssessment:
		if bundle.Findings != nil {
			return &bundle.Findings.Meta
		}
	case model.CapabilityEnrichment:
		if bundle.Enrichment != nil {
			return &bundle.Enrichment.Meta
		}
	}
	return nil
}
