package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

type immediateRunner struct{}

func (immediateRunner) Validate(context.Context, ScanRequest) error { return nil }
func (immediateRunner) Run(_ context.Context, req ScanRequest, sink ProgressSink) (ScanOutcome, error) {
	sink.Publish(ProgressEvent{Phase: "discovery", Message: "ok"})
	record := model.RunRecord{SchemaVersion: "2.0", ID: "run", Request: model.RunRequestSummary{Target: req.Target, Profile: "active", ApprovedURLSubjects: append([]string(nil), req.APIURLs...)}, Artifacts: model.ArtifactBundle{
		Assets:     &model.AssetArtifact{Meta: model.ArtifactMeta{ID: "a", Kind: "asset_artifact", SchemaVersion: "2.0", Producer: model.CapabilityAssets, Status: model.ArtifactComplete}, Assets: model.Asset{DNSRecords: []model.DNSRecord{{Type: "A", Name: "a", Value: "127.0.0.1"}}, MailServers: []model.MailServer{{Host: "mail"}}, Subdomains: []model.Subdomain{{Name: "a", IPs: []string{"127.0.0.1"}}}}},
		Services:   &model.ServiceArtifact{Meta: model.ArtifactMeta{ID: "s", Kind: "service_artifact", SchemaVersion: "2.0", Producer: model.CapabilityServices, Status: model.ArtifactComplete}, Inventory: []model.Port{{Target: "127.0.0.1", Number: 80}}},
		Interfaces: &model.InterfaceArtifact{Meta: model.ArtifactMeta{ID: "i", Kind: "interface_artifact", SchemaVersion: "2.0", Producer: model.CapabilityInterfaces, Status: model.ArtifactComplete}, Endpoints: []model.APIEndpoint{{URL: "http://127.0.0.1/v1", Sources: []string{"javascript"}, Evidence: []model.APIEvidence{{Kind: "fetch"}}}}, Documents: []model.APIDocument{{URL: "http://127.0.0.1/openapi.json"}}},
		Enrichment: &model.EnrichmentArtifact{Meta: model.ArtifactMeta{ID: "e", Kind: "enrichment_artifact", SchemaVersion: "2.0", Producer: model.CapabilityEnrichment, Status: model.ArtifactComplete}, Findings: []model.PrioritizedFinding{{Vulnerability: model.Vulnerability{ID: "v", CVEs: []string{"CVE-2026-0001"}}}}},
	}}
	return ScanOutcome{
		Result: model.ScanResult{
			Target: req.Target,
			API:    model.APIInventory{Performed: true, Endpoints: []model.APIEndpoint{{URL: "http://127.0.0.1/v1", Sources: []string{"javascript"}, Evidence: []model.APIEvidence{{Kind: "fetch"}}}}, Documents: []model.APIDocument{{URL: "http://127.0.0.1/openapi.json"}}},
			Asset: model.Asset{
				DNSRecords:  []model.DNSRecord{{Type: "A", Name: "a", Value: "127.0.0.1"}},
				MailServers: []model.MailServer{{Host: "mail"}},
				Ports:       []model.Port{{Target: "127.0.0.1", Number: 80}},
				Subdomains:  []model.Subdomain{{Name: "a", IPs: []string{"127.0.0.1"}}},
			},
			Vulnerabilities: []model.Vulnerability{{ID: "v", CVEs: []string{"CVE-2026-0001"}}},
		},
		Record:   &record,
		Warnings: []ScanWarning{{Code: "warning", Message: "경고"}},
	}, nil
}

type runnerFunc struct {
	validate func(context.Context, ScanRequest) error
	run      func(context.Context, ScanRequest, ProgressSink) (ScanOutcome, error)
}

func (r runnerFunc) Validate(ctx context.Context, req ScanRequest) error {
	if r.validate != nil {
		return r.validate(ctx, req)
	}
	return nil
}

func (r runnerFunc) Run(ctx context.Context, req ScanRequest, sink ProgressSink) (ScanOutcome, error) {
	return r.run(ctx, req, sink)
}

type gateRunner struct {
	started  chan string
	sinks    chan ProgressSink
	release  chan struct{}
	finished chan struct{}
	once     sync.Once
}

func newGateRunner() *gateRunner {
	return &gateRunner{
		started:  make(chan string, 16),
		sinks:    make(chan ProgressSink, 16),
		release:  make(chan struct{}),
		finished: make(chan struct{}),
	}
}

func (*gateRunner) Validate(context.Context, ScanRequest) error { return nil }
func (r *gateRunner) Run(ctx context.Context, req ScanRequest, sink ProgressSink) (ScanOutcome, error) {
	r.started <- req.Target
	r.sinks <- sink
	defer r.once.Do(func() { close(r.finished) })
	select {
	case <-r.release:
		return ScanOutcome{Result: model.ScanResult{Target: req.Target}}, nil
	case <-ctx.Done():
		return ScanOutcome{}, ctx.Err()
	}
}

func waitForJobState(t *testing.T, manager *JobManager, id string, states ...JobState) Job {
	t.Helper()
	wanted := make(map[JobState]bool, len(states))
	for _, state := range states {
		wanted[state] = true
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		job, err := manager.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if wanted[job.State] {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("작업 %s 상태 대기 시간 초과: %s", id, job.State)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestJobManagerLifecycleAndDeepCopy(t *testing.T) {
	m := NewJobManager(immediateRunner{}, WithJobLimits(1, 2, 10, 8, 2, 2), WithJobRetention(time.Hour, time.Hour))
	defer m.Close()
	req := ScanRequest{Target: "127.0.0.1", APIURLs: []string{"http://127.0.0.1"}}
	job, err := m.Submit(req)
	if err != nil {
		t.Fatal(err)
	}
	req.APIURLs[0] = "changed"
	deadline := time.Now().Add(time.Second)
	for {
		job, err = m.Get(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.Terminal() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("작업이 종료되지 않았다")
		}
		time.Sleep(time.Millisecond)
	}
	if job.State != JobSucceeded {
		t.Fatalf("state = %s", job.State)
	}
	if job.Request.APIURLs[0] != "http://127.0.0.1" {
		t.Fatal("요청 복사본이 외부 변경에 오염되었다")
	}
	job.Result.Asset.Subdomains[0].IPs[0] = "changed"
	job.Result.Vulnerabilities[0].CVEs[0] = "changed"
	job.Result.API.Endpoints[0].Sources[0] = "changed"
	job.Result.API.Endpoints[0].Evidence[0].Kind = "changed"
	job.Result.API.Documents[0].URL = "changed"
	job.Request.APIURLs[0] = "changed-again"
	job.Warnings[0].Message = "changed"
	job.Run.Request.ApprovedURLSubjects[0] = "changed"
	job.Run.Artifacts.Interfaces.Endpoints[0].Sources[0] = "changed"
	again, _ := m.Get(job.ID)
	if again.Result.Asset.Subdomains[0].IPs[0] != "127.0.0.1" {
		t.Fatal("결과 복사본이 외부 변경에 오염되었다")
	}
	if again.Result.Vulnerabilities[0].CVEs[0] != "CVE-2026-0001" || again.Request.APIURLs[0] != "http://127.0.0.1" || again.Warnings[0].Message != "경고" {
		t.Fatal("중첩 요청/결과/경고 복사본이 외부 변경에 오염되었다")
	}
	if again.Result.API.Endpoints[0].Sources[0] != "javascript" || again.Result.API.Endpoints[0].Evidence[0].Kind != "fetch" || again.Result.API.Documents[0].URL != "http://127.0.0.1/openapi.json" {
		t.Fatal("API 인벤토리 복사본이 외부 변경에 오염되었다")
	}
	if again.Run.Request.ApprovedURLSubjects[0] != "http://127.0.0.1" || again.Run.Artifacts.Interfaces.Endpoints[0].Sources[0] != "javascript" {
		t.Fatal("v2 실행 기록 복사본이 외부 변경에 오염되었다")
	}
	if _, err := m.Cancel(job.ID); err != ErrJobConflict {
		t.Fatalf("완료 작업 취소 오류 = %v", err)
	}
}

func TestJobManagerCancelQueuedRunningAndTerminalConflict(t *testing.T) {
	runner := newGateRunner()
	m := NewJobManager(runner, WithJobLimits(1, 4, 10, 16, 4, 4), WithJobRetention(time.Hour, time.Hour))
	defer m.Close()
	running, err := m.Submit(ScanRequest{Target: "running"})
	if err != nil {
		t.Fatal(err)
	}
	<-runner.started
	queued, err := m.Submit(ScanRequest{Target: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		job, cancelErr := m.Cancel(queued.ID)
		if cancelErr != nil || job.State != JobCanceled {
			t.Fatalf("queued cancel[%d] = %+v, %v", i, job, cancelErr)
		}
	}
	for i := 0; i < 2; i++ {
		job, cancelErr := m.Cancel(running.ID)
		if cancelErr != nil || !job.CancelRequested {
			t.Fatalf("running cancel[%d] = %+v, %v", i, job, cancelErr)
		}
	}
	waitForJobState(t, m, running.ID, JobCanceled)
	if _, err := m.Cancel(running.ID); err != nil {
		t.Fatalf("terminal canceled 멱등 취소 실패: %v", err)
	}

	succeeded, err := m.Submit(ScanRequest{Target: "succeeded"})
	if err != nil {
		t.Fatal(err)
	}
	close(runner.release)
	waitForJobState(t, m, succeeded.ID, JobSucceeded)
	if _, err := m.Cancel(succeeded.ID); !errors.Is(err, ErrJobConflict) {
		t.Fatalf("성공 작업 취소 오류 = %v, want conflict", err)
	}
}

func TestJobManagerTimeoutMapsToSafeFailure(t *testing.T) {
	runner := runnerFunc{run: func(context.Context, ScanRequest, ProgressSink) (ScanOutcome, error) {
		record := model.RunRecord{SchemaVersion: "2.0", ID: "partial", Artifacts: model.ArtifactBundle{Assets: &model.AssetArtifact{Meta: model.ArtifactMeta{ID: "a", Kind: "asset_artifact", SchemaVersion: "2.0", Producer: model.CapabilityAssets, Status: model.ArtifactCanceled}, Root: "timeout"}}}
		return ScanOutcome{Record: &record}, context.DeadlineExceeded
	}}
	m := NewJobManager(runner, WithJobRetention(time.Hour, time.Hour))
	defer m.Close()
	job, err := m.Submit(ScanRequest{Target: "timeout"})
	if err != nil {
		t.Fatal(err)
	}
	job = waitForJobState(t, m, job.ID, JobFailed)
	if job.Error == nil || job.Error.Code != "scan_timeout" || job.Error.Message != "스캔 제한 시간을 초과했습니다" {
		t.Fatalf("timeout 오류 = %+v", job.Error)
	}
	if job.Result != nil || job.Run == nil || job.Run.Artifacts.Assets == nil || job.Run.Artifacts.Assets.Meta.Status != model.ArtifactCanceled {
		t.Fatalf("partial v2/v1 semantics = %#v / %#v", job.Run, job.Result)
	}
}

func TestJobManagerAggregatedFailureRetainsRunRecord(t *testing.T) {
	runner := runnerFunc{run: func(context.Context, ScanRequest, ProgressSink) (ScanOutcome, error) {
		record := model.RunRecord{SchemaVersion: "2.0", ID: "aggregated", Artifacts: model.ArtifactBundle{Assets: &model.AssetArtifact{Meta: model.ArtifactMeta{ID: "a", Kind: "asset_artifact", SchemaVersion: "2.0", Producer: model.CapabilityAssets, Status: model.ArtifactComplete}, Root: "127.0.0.1"}, Interfaces: &model.InterfaceArtifact{Meta: model.ArtifactMeta{ID: "i", Kind: "interface_artifact", SchemaVersion: "2.0", Producer: model.CapabilityInterfaces, Status: model.ArtifactFailed}}}}
		record.Finalize()
		return ScanOutcome{Record: &record}, errors.Join(errors.New("service failed"), errors.New("interface failed"))
	}}
	m := NewJobManager(runner, WithJobRetention(time.Hour, time.Hour))
	defer m.Close()
	job, err := m.Submit(ScanRequest{Target: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	job = waitForJobState(t, m, job.ID, JobFailed)
	if job.Result != nil || job.Run == nil || job.Run.Artifacts.Assets == nil || job.Run.Artifacts.Interfaces == nil {
		t.Fatalf("failed job artifacts/result = %#v/%#v", job.Run, job.Result)
	}
}

func TestJobManagerCloseCancelsWaitsAndRejectsSubmit(t *testing.T) {
	runner := newGateRunner()
	m := NewJobManager(runner, WithJobRetention(time.Hour, time.Hour))
	job, err := m.Submit(ScanRequest{Target: "running"})
	if err != nil {
		t.Fatal(err)
	}
	<-runner.started
	queued, err := m.Submit(ScanRequest{Target: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runner.finished:
	default:
		t.Fatal("Close가 실행 중 runner 종료를 기다리지 않았다")
	}
	job, err = m.Get(job.ID)
	if err != nil || job.State != JobCanceled {
		t.Fatalf("Close 후 작업 = %+v, %v", job, err)
	}
	queued, err = m.Get(queued.ID)
	if err != nil || queued.State != JobCanceled {
		t.Fatalf("Close 후 대기 작업 = %+v, %v", queued, err)
	}
	if _, err := m.Submit(ScanRequest{Target: "late"}); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("Close 후 Submit 오류 = %v", err)
	}
}

func TestJobManagerQueueCapacity(t *testing.T) {
	runner := newGateRunner()
	m := NewJobManager(runner, WithJobLimits(1, 1, 10, 8, 2, 2), WithJobRetention(time.Hour, time.Hour))
	defer m.Close()
	if _, err := m.Submit(ScanRequest{Target: "running"}); err != nil {
		t.Fatal(err)
	}
	<-runner.started
	if _, err := m.Submit(ScanRequest{Target: "queued"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Submit(ScanRequest{Target: "overflow"}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("가득 찬 큐 오류 = %v", err)
	}
}

func TestJobManagerRetentionAllTerminalStates(t *testing.T) {
	t.Run("succeeded", func(t *testing.T) {
		m := NewJobManager(immediateRunner{}, WithJobLimits(1, 2, 1, 8, 2, 2), WithJobRetention(time.Hour, time.Hour))
		defer m.Close()
		first, _ := m.Submit(ScanRequest{Target: "first"})
		waitForJobState(t, m, first.ID, JobSucceeded)
		second, _ := m.Submit(ScanRequest{Target: "second"})
		waitForJobState(t, m, second.ID, JobSucceeded)
		if _, err := m.Get(first.ID); !errors.Is(err, ErrJobNotFound) {
			t.Fatalf("오래된 성공 작업이 보존됨: %v", err)
		}
	})
	t.Run("failed", func(t *testing.T) {
		runner := runnerFunc{run: func(context.Context, ScanRequest, ProgressSink) (ScanOutcome, error) {
			return ScanOutcome{}, errors.New("failed")
		}}
		m := NewJobManager(runner, WithJobLimits(1, 2, 1, 8, 2, 2), WithJobRetention(time.Hour, time.Hour))
		defer m.Close()
		first, _ := m.Submit(ScanRequest{Target: "first"})
		waitForJobState(t, m, first.ID, JobFailed)
		second, _ := m.Submit(ScanRequest{Target: "second"})
		waitForJobState(t, m, second.ID, JobFailed)
		if _, err := m.Get(first.ID); !errors.Is(err, ErrJobNotFound) {
			t.Fatalf("오래된 실패 작업이 보존됨: %v", err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		runner := newGateRunner()
		m := NewJobManager(runner, WithJobLimits(1, 3, 1, 8, 2, 2), WithJobRetention(time.Hour, time.Hour))
		defer m.Close()
		_, _ = m.Submit(ScanRequest{Target: "running"})
		<-runner.started
		first, _ := m.Submit(ScanRequest{Target: "first"})
		second, _ := m.Submit(ScanRequest{Target: "second"})
		_, _ = m.Cancel(first.ID)
		time.Sleep(time.Millisecond)
		_, _ = m.Cancel(second.ID)
		if _, err := m.Get(first.ID); !errors.Is(err, ErrJobNotFound) {
			t.Fatalf("오래된 취소 작업이 보존됨: %v", err)
		}
	})
}

func TestJobManagerTTLRemovesOnlyTerminalJobs(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	m := NewJobManager(immediateRunner{}, WithJobRetention(time.Hour, time.Hour), WithJobClock(func() time.Time { return now }))
	job, _ := m.Submit(ScanRequest{Target: "done"})
	waitForJobState(t, m, job.ID, JobSucceeded)
	now = now.Add(2 * time.Hour)
	if _, err := m.Get(job.ID); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("TTL 지난 종료 작업 Get 오류 = %v", err)
	}
	_ = m.Close()

	runner := newGateRunner()
	m = NewJobManager(runner, WithJobRetention(time.Hour, time.Hour), WithJobClock(func() time.Time { return now }))
	defer m.Close()
	job, _ = m.Submit(ScanRequest{Target: "running"})
	<-runner.started
	now = now.Add(2 * time.Hour)
	if got, err := m.Get(job.ID); err != nil || got.State != JobRunning {
		t.Fatalf("TTL이 실행 중 작업을 제거함: %+v, %v", got, err)
	}
}

func TestJobManagerSubscriberLimitReplayResetAndTerminalDelivery(t *testing.T) {
	runner := newGateRunner()
	m := NewJobManager(runner, WithJobLimits(1, 2, 10, 3, 2, 1), WithJobRetention(time.Hour, time.Hour))
	defer m.Close()
	job, _ := m.Submit(ScanRequest{Target: "stream"})
	<-runner.started
	sink := <-runner.sinks
	first, err := m.Subscribe(job.ID, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Subscribe(job.ID, 0, false); !errors.Is(err, ErrSubscriberLimit) {
		t.Fatalf("구독자 상한 오류 = %v", err)
	}
	first.Close()
	for i := 0; i < 6; i++ {
		sink.Publish(ProgressEvent{Phase: "phase", Message: "event"})
	}
	current, _ := m.Get(job.ID)
	replay, err := m.Subscribe(job.ID, current.Sequence-2, true)
	if err != nil {
		t.Fatal(err)
	}
	if replay.Reset || len(replay.Replay) != 2 {
		t.Fatalf("ring replay = reset:%v events:%+v", replay.Reset, replay.Replay)
	}
	replay.Close()
	reset, _ := m.Subscribe(job.ID, 0, true)
	if !reset.Reset {
		t.Fatal("ring 이전 Last-Event-ID가 reset되지 않음")
	}
	reset.Close()
	reset, _ = m.Subscribe(job.ID, current.Sequence+1, true)
	if !reset.Reset {
		t.Fatal("미래 Last-Event-ID가 reset되지 않음")
	}
	reset.Close()

	slow, err := m.Subscribe(job.ID, current.Sequence, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		sink.Publish(ProgressEvent{Phase: "slow", Message: "buffer saturation"})
	}
	close(runner.release)
	waitForJobState(t, m, job.ID, JobSucceeded)
	var terminal, gap bool
	for event := range slow.Events {
		if event.Type == "gap" && event.Gap > 0 {
			gap = true
		}
		if event.Type == "state" && event.State == JobSucceeded {
			terminal = true
		}
	}
	if !gap || !terminal {
		t.Fatalf("느린 구독자 종료 전달 누락: gap=%v terminal=%v", gap, terminal)
	}
	terminalSub, err := m.Subscribe(job.ID, current.Sequence, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := <-terminalSub.Events; ok {
		t.Fatal("이미 종료된 작업의 실시간 채널이 닫히지 않음")
	}
}
