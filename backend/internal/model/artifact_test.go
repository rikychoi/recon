package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRunRecordCloneFinalizeAndLegacyProjection(t *testing.T) {
	started := time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC)
	record := RunRecord{
		SchemaVersion: "2.0", ID: "run-1", Request: RunRequestSummary{Target: "example.test", Profile: "active", ApprovedURLSubjects: []string{"https://example.test/v1"}},
		StartedAt: started, FinishedAt: started.Add(time.Second),
		Artifacts: ArtifactBundle{
			Assets:     &AssetArtifact{Meta: ArtifactMeta{ID: "a", Kind: "asset_artifact", SchemaVersion: "2.0", Producer: CapabilityAssets, Status: ArtifactComplete}, Assets: Asset{Domain: "example.test", Subdomains: []Subdomain{{Name: "z.example.test", IPs: []string{"127.0.0.2", "127.0.0.1"}}, {Name: "a.example.test"}}, DNSRecords: []DNSRecord{{Type: "TXT", Name: "z", Value: "2"}, {Type: "A", Name: "a", Value: "127.0.0.1"}}}, Targets: TargetSet{{Canonical: "127.0.0.2"}, {Canonical: "127.0.0.1"}}},
			Services:   &ServiceArtifact{Meta: ArtifactMeta{ID: "s", Kind: "service_artifact", SchemaVersion: "2.0", Producer: CapabilityServices, Status: ArtifactComplete}, Inventory: []Port{{Target: "z", Number: 443}, {Target: "a", Number: 80}}},
			Interfaces: &InterfaceArtifact{Meta: ArtifactMeta{ID: "i", Kind: "interface_artifact", SchemaVersion: "2.0", Producer: CapabilityInterfaces, Status: ArtifactComplete}, Endpoints: []APIEndpoint{{URL: "https://example.test/z", Method: "POST", Sources: []string{"javascript"}}, {URL: "https://example.test/a", Method: "GET"}}, Unresolved: []APIUnresolvedExpression{{DocumentURL: "z", Locator: "b", Expression: "z"}, {DocumentURL: "a", Locator: "a", Expression: "a"}}},
			Findings:   &FindingArtifact{Meta: ArtifactMeta{ID: "f", Kind: "finding_artifact", SchemaVersion: "2.0", Producer: CapabilityAssessment, Status: ArtifactComplete}, Findings: []Vulnerability{{ID: "z", Target: "b", Source: "nuclei"}, {ID: "a", Target: "a", Source: "nuclei"}}},
			Enrichment: &EnrichmentArtifact{Meta: ArtifactMeta{ID: "e", Kind: "enrichment_artifact", SchemaVersion: "2.0", Producer: CapabilityEnrichment, Status: ArtifactComplete}, Findings: []PrioritizedFinding{{Vulnerability: Vulnerability{ID: "low", Target: "a", CVSS: 1}}, {Vulnerability: Vulnerability{ID: "kev", Target: "z", KEV: true, CVEs: []string{"CVE-2026-0001"}}}}},
		},
	}
	record.Finalize()
	if got := record.Artifacts.Assets.Targets[0].Canonical; got != "127.0.0.1" {
		t.Fatalf("first target = %q", got)
	}
	if got := record.Artifacts.Interfaces.Endpoints[0].URL; got != "https://example.test/a" {
		t.Fatalf("first endpoint = %q", got)
	}
	if got := record.Artifacts.Enrichment.Findings[0].ID; got != "kev" {
		t.Fatalf("first enriched finding = %q", got)
	}
	if record.Artifacts.Enrichment.Findings[0].Rank != 1 || record.Artifacts.Enrichment.Findings[1].Rank != 2 {
		t.Fatalf("ranks = %#v", record.Artifacts.Enrichment.Findings)
	}

	clone := record.Clone()
	clone.Request.ApprovedURLSubjects[0] = "changed"
	clone.Artifacts.Assets.Assets.Subdomains[0].Name = "changed"
	clone.Artifacts.Interfaces.Endpoints[0].Sources = append(clone.Artifacts.Interfaces.Endpoints[0].Sources, "changed")
	clone.Artifacts.Enrichment.Findings[0].CVEs[0] = "changed"
	if record.Request.ApprovedURLSubjects[0] == "changed" || record.Artifacts.Assets.Assets.Subdomains[0].Name == "changed" || len(record.Artifacts.Interfaces.Endpoints[0].Sources) != 0 || record.Artifacts.Enrichment.Findings[0].CVEs[0] == "changed" {
		t.Fatal("clone mutation escaped")
	}

	legacy := ProjectLegacy(record)
	if legacy.Target != "example.test" || len(legacy.Asset.Ports) != 2 || !legacy.API.Performed || len(legacy.Vulnerabilities) != 2 {
		t.Fatalf("legacy projection = %#v", legacy)
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var decoded RunRecord
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(record, decoded) {
		t.Fatalf("roundtrip mismatch\nwant=%#v\ngot=%#v", record, decoded)
	}
}

func TestEnrichmentRankTieBreakAndLegacyOmission(t *testing.T) {
	artifact := EnrichmentArtifact{Findings: []PrioritizedFinding{
		{Vulnerability: Vulnerability{ID: "b", Target: "same", Source: "nuclei", CVSS: 7, EPSS: .5}},
		{Vulnerability: Vulnerability{ID: "a", Target: "same", Source: "nuclei", CVSS: 7, EPSS: .5}},
	}}
	artifact.Finalize()
	if artifact.Findings[0].ID != "a" || artifact.Findings[0].Rank != 1 || artifact.Findings[1].Rank != 2 {
		t.Fatalf("ranked findings = %#v", artifact.Findings)
	}
	record := RunRecord{Artifacts: ArtifactBundle{Enrichment: &artifact}}
	encoded, err := json.Marshal(record)
	if err != nil || !strings.Contains(string(encoded), `"rank":1`) {
		t.Fatalf("v2 JSON = %s, %v", encoded, err)
	}
	legacyJSON, err := json.Marshal(ProjectLegacy(record))
	if err != nil || strings.Contains(string(legacyJSON), `"rank"`) {
		t.Fatalf("legacy JSON = %s, %v", legacyJSON, err)
	}
}

func TestPassiveProjectionLeavesUnrequestedSectionsZero(t *testing.T) {
	record := RunRecord{Request: RunRequestSummary{Target: "example.test", Profile: "passive"}, Artifacts: ArtifactBundle{Assets: &AssetArtifact{Assets: Asset{Domain: "example.test"}}}}
	legacy := ProjectLegacy(record)
	if legacy.API.Performed || legacy.Asset.Ports != nil || legacy.Vulnerabilities != nil {
		t.Fatalf("passive legacy projection = %#v", legacy)
	}
}

func TestTakeoverFindingProjectionParity(t *testing.T) {
	takeover := Vulnerability{ID: "dangling-cname", Name: "Dangling CNAME", Target: "old.example.test", Severity: "high", Source: "takeover", CVEs: []string{"CVE-2026-9999"}}
	record := RunRecord{Request: RunRequestSummary{Target: "example.test", Profile: "active"}, Artifacts: ArtifactBundle{Findings: &FindingArtifact{Meta: ArtifactMeta{Status: ArtifactPartial}, Subjects: []AssessmentSubject{{Kind: "asset", Target: "old.example.test"}}, Findings: []Vulnerability{takeover}}}}
	legacy := ProjectLegacy(record)
	if len(legacy.Vulnerabilities) != 1 || !reflect.DeepEqual(legacy.Vulnerabilities[0], takeover) {
		t.Fatalf("takeover projection = %#v", legacy.Vulnerabilities)
	}
	legacy.Vulnerabilities[0].CVEs[0] = "changed"
	if record.Artifacts.Findings.Findings[0].CVEs[0] != "CVE-2026-9999" {
		t.Fatal("takeover projection aliased artifact")
	}
}
