package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

// JobState는 비동기 스캔 작업 상태이다.
type JobState string

const (
	JobQueued    JobState = "queued"
	JobRunning   JobState = "running"
	JobSucceeded JobState = "succeeded"
	JobFailed    JobState = "failed"
	JobCanceled  JobState = "canceled"
)

var (
	ErrQueueFull       = errors.New("작업 대기열이 가득 찼습니다")
	ErrManagerClosed   = errors.New("작업 관리자가 종료되었습니다")
	ErrJobNotFound     = errors.New("작업을 찾을 수 없습니다")
	ErrJobConflict     = errors.New("현재 작업 상태와 충돌합니다")
	ErrSubscriberLimit = errors.New("작업 구독자 상한을 초과했습니다")
)

// JobError는 외부에 노출 가능한 안전한 작업 오류이다.
type JobError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Job은 작업 상태의 불변 복사본이다.
type Job struct {
	ID              string
	Request         ScanRequest
	State           JobState
	CreatedAt       time.Time
	StartedAt       time.Time
	FinishedAt      time.Time
	CancelRequested bool
	Phase           string
	Sequence        uint64
	Warnings        []ScanWarning
	Result          *model.ScanResult
	Run             *model.RunRecord
	Error           *JobError
}

// Terminal은 종료 상태인지 반환한다.
func (j Job) Terminal() bool {
	return j.State == JobSucceeded || j.State == JobFailed || j.State == JobCanceled
}

// JobEvent는 작업별 ring과 SSE에 저장되는 이벤트이다.
type JobEvent struct {
	Sequence  uint64       `json:"sequence"`
	Time      time.Time    `json:"time"`
	Type      string       `json:"type"`
	Phase     string       `json:"phase,omitempty"`
	Level     string       `json:"level,omitempty"`
	Message   string       `json:"message,omitempty"`
	State     JobState     `json:"state,omitempty"`
	Warning   *ScanWarning `json:"warning,omitempty"`
	Gap       uint64       `json:"gap,omitempty"`
	StatusURL string       `json:"status_url,omitempty"`
}

// JobSubscription은 replay 이후 실시간 이벤트를 제공한다.
type JobSubscription struct {
	Replay  []JobEvent
	Events  <-chan JobEvent
	Reset   bool
	Current uint64
	cancel  func()
}

// Close는 구독을 해제한다.
func (s *JobSubscription) Close() {
	if s != nil && s.cancel != nil {
		s.cancel()
	}
}

type jobEntry struct {
	job         Job
	ctx         context.Context
	cancel      context.CancelFunc
	events      []JobEvent
	subscribers map[uint64]*jobSubscriber
	nextSubID   uint64
}

type jobSubscriber struct {
	ch      chan JobEvent
	dropped uint64
}

// JobManagerOption은 테스트 가능한 작업 관리자 설정이다.
type JobManagerOption func(*JobManager)

// WithJobLimits는 작업 관리자 크기 제한을 지정한다.
func WithJobLimits(workers, pending, retention, ring, subscriberBuffer, maxSubscribers int) JobManagerOption {
	return func(m *JobManager) {
		if workers > 0 {
			m.workers = workers
		}
		if pending > 0 {
			m.pending = pending
		}
		if retention > 0 {
			m.retention = retention
		}
		if ring > 0 {
			m.ringSize = ring
		}
		if subscriberBuffer > 0 {
			m.subscriberBuffer = subscriberBuffer
		}
		if maxSubscribers > 0 {
			m.maxSubscribers = maxSubscribers
		}
	}
}

// WithJobRetention은 종료 작업 TTL과 정리 간격을 지정한다.
func WithJobRetention(ttl, cleanup time.Duration) JobManagerOption {
	return func(m *JobManager) {
		if ttl > 0 {
			m.ttl = ttl
		}
		if cleanup > 0 {
			m.cleanupInterval = cleanup
		}
	}
}

// WithJobClock은 테스트용 시계를 지정한다.
func WithJobClock(now func() time.Time) JobManagerOption {
	return func(m *JobManager) {
		if now != nil {
			m.now = now
		}
	}
}

// WithJobRandom은 작업 ID 난수 소스를 지정한다.
func WithJobRandom(source io.Reader) JobManagerOption {
	return func(m *JobManager) {
		if source != nil {
			m.random = source
		}
	}
}

// JobManager는 제한된 메모리 큐와 작업 이력을 소유한다.
type JobManager struct {
	runner ScanRunner

	mu               sync.Mutex
	jobs             map[string]*jobEntry
	queue            chan string
	root             context.Context
	cancelRoot       context.CancelFunc
	wg               sync.WaitGroup
	closed           bool
	workers          int
	pending          int
	retention        int
	ttl              time.Duration
	cleanupInterval  time.Duration
	ringSize         int
	subscriberBuffer int
	maxSubscribers   int
	now              func() time.Time
	random           io.Reader
}

// NewJobManager는 워커를 시작하고 메모리 작업 관리자를 생성한다.
func NewJobManager(runner ScanRunner, options ...JobManagerOption) *JobManager {
	root, cancel := context.WithCancel(context.Background())
	m := &JobManager{
		runner: runner, jobs: make(map[string]*jobEntry), root: root, cancelRoot: cancel,
		workers: 1, pending: 20, retention: 100, ttl: 24 * time.Hour, cleanupInterval: time.Minute,
		ringSize: 256, subscriberBuffer: 32, maxSubscribers: 16, now: time.Now, random: rand.Reader,
	}
	for _, option := range options {
		option(m)
	}
	m.queue = make(chan string, m.pending)
	for i := 0; i < m.workers; i++ {
		m.wg.Add(1)
		go m.worker()
	}
	m.wg.Add(1)
	go m.cleanupLoop()
	return m
}

// Validate는 관리자가 사용하는 동일한 runner로 제출 전 요청을 검증한다.
func (m *JobManager) Validate(ctx context.Context, req ScanRequest) error {
	return m.runner.Validate(ctx, cloneRequest(req))
}

// Submit은 작업을 저장하고 대기열에 비차단 등록한다.
func (m *JobManager) Submit(req ScanRequest) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked()
	if m.closed {
		return Job{}, ErrManagerClosed
	}
	var id string
	for i := 0; i < 3; i++ {
		buf := make([]byte, 16)
		if _, err := io.ReadFull(m.random, buf); err != nil {
			return Job{}, err
		}
		id = hex.EncodeToString(buf)
		if _, exists := m.jobs[id]; !exists {
			break
		}
		id = ""
	}
	if id == "" {
		return Job{}, errors.New("고유 작업 ID를 생성하지 못했습니다")
	}
	entry := &jobEntry{job: Job{ID: id, Request: cloneRequest(req), State: JobQueued, CreatedAt: m.now()}, subscribers: make(map[uint64]*jobSubscriber)}
	select {
	case m.queue <- id:
		m.jobs[id] = entry
		m.publishLocked(entry, JobEvent{Type: "state", State: JobQueued, Message: "작업이 대기열에 등록되었습니다"})
		return cloneJob(entry.job), nil
	default:
		return Job{}, ErrQueueFull
	}
}

// Get은 작업 상태 복사본을 반환한다.
func (m *JobManager) Get(id string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked()
	entry := m.jobs[id]
	if entry == nil {
		return Job{}, ErrJobNotFound
	}
	return cloneJob(entry.job), nil
}

// List는 생성 시각과 ID 내림차순으로 작업을 반환한다.
func (m *JobManager) List(limit int) []Job {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked()
	jobs := make([]Job, 0, len(m.jobs))
	for _, entry := range m.jobs {
		jobs = append(jobs, cloneJob(entry.job))
	}
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].CreatedAt.Equal(jobs[j].CreatedAt) {
			return jobs[i].ID > jobs[j].ID
		}
		return jobs[i].CreatedAt.After(jobs[j].CreatedAt)
	})
	if len(jobs) > limit {
		jobs = jobs[:limit]
	}
	return jobs
}

// Cancel은 queued/running/canceled 작업을 멱등적으로 취소한다.
func (m *JobManager) Cancel(id string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked()
	entry := m.jobs[id]
	if entry == nil {
		return Job{}, ErrJobNotFound
	}
	switch entry.job.State {
	case JobQueued:
		entry.job.CancelRequested = true
		entry.job.State = JobCanceled
		entry.job.FinishedAt = m.now()
		m.publishLocked(entry, JobEvent{Type: "state", State: JobCanceled, Message: "대기 작업이 취소되었습니다"})
		m.enforceRetentionLocked()
	case JobRunning:
		entry.job.CancelRequested = true
		if entry.cancel != nil {
			entry.cancel()
		}
		m.publishLocked(entry, JobEvent{Type: "state", State: JobRunning, Message: "취소를 요청했습니다"})
	case JobCanceled:
		// 멱등 성공.
	default:
		return Job{}, ErrJobConflict
	}
	return cloneJob(entry.job), nil
}

// Subscribe는 after 이후의 ring replay와 실시간 이벤트를 반환한다.
func (m *JobManager) Subscribe(id string, after uint64, supplied bool) (*JobSubscription, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLocked()
	entry := m.jobs[id]
	if entry == nil {
		return nil, ErrJobNotFound
	}
	if len(entry.subscribers) >= m.maxSubscribers {
		return nil, ErrSubscriberLimit
	}
	current := entry.job.Sequence
	reset := false
	var replay []JobEvent
	if supplied {
		oldest := current + 1
		if len(entry.events) > 0 {
			oldest = entry.events[0].Sequence
		}
		if after > current || (after+1 < oldest) {
			reset = true
		} else {
			for _, event := range entry.events {
				if event.Sequence > after {
					replay = append(replay, cloneJobEvent(event))
				}
			}
		}
	}
	if entry.job.Terminal() {
		if !supplied || reset {
			for i := len(entry.events) - 1; i >= 0; i-- {
				event := entry.events[i]
				if event.Type == "state" && (event.State == JobSucceeded || event.State == JobFailed || event.State == JobCanceled) {
					replay = append(replay, cloneJobEvent(event))
					break
				}
			}
		}
		ch := make(chan JobEvent)
		close(ch)
		return &JobSubscription{Replay: replay, Events: ch, Reset: reset, Current: current}, nil
	}
	entry.nextSubID++
	subID := entry.nextSubID
	sub := &jobSubscriber{ch: make(chan JobEvent, m.subscriberBuffer)}
	entry.subscribers[subID] = sub
	return &JobSubscription{Replay: replay, Events: sub.ch, Reset: reset, Current: current, cancel: func() { m.unsubscribe(id, subID) }}, nil
}

func (m *JobManager) unsubscribe(id string, subID uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry := m.jobs[id]; entry != nil {
		if sub := entry.subscribers[subID]; sub != nil {
			delete(entry.subscribers, subID)
			close(sub.ch)
		}
	}
}

func (m *JobManager) worker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.root.Done():
			return
		case id := <-m.queue:
			m.runJob(id)
		}
	}
}

func (m *JobManager) runJob(id string) {
	m.mu.Lock()
	entry := m.jobs[id]
	if entry == nil || entry.job.State != JobQueued {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(m.root)
	entry.ctx, entry.cancel = ctx, cancel
	entry.job.State, entry.job.StartedAt = JobRunning, m.now()
	m.publishLocked(entry, JobEvent{Type: "state", State: JobRunning, Message: "작업 실행을 시작했습니다"})
	req := cloneRequest(entry.job.Request)
	m.mu.Unlock()

	outcome, err := m.runner.Run(ctx, req, jobProgressSink{manager: m, id: id})
	cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry = m.jobs[id]
	if entry == nil || entry.job.Terminal() {
		return
	}
	entry.job.FinishedAt = m.now()
	entry.cancel, entry.ctx = nil, nil
	if outcome.Record != nil {
		record := outcome.Record.Clone()
		entry.job.Run = &record
		entry.job.Warnings = append([]ScanWarning(nil), outcome.Warnings...)
	}
	if entry.job.CancelRequested || (errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)) {
		entry.job.State = JobCanceled
		m.publishLocked(entry, JobEvent{Type: "state", State: JobCanceled, Message: "작업이 취소되었습니다"})
		m.enforceRetentionLocked()
		return
	}
	if err != nil {
		entry.job.State = JobFailed
		code := "scan_failed"
		message := "스캔 실행에 실패했습니다"
		if errors.Is(err, context.DeadlineExceeded) {
			code = "scan_timeout"
			message = "스캔 제한 시간을 초과했습니다"
		}
		entry.job.Error = &JobError{Code: code, Message: message}
		m.publishLocked(entry, JobEvent{Type: "state", State: JobFailed, Message: "작업이 실패했습니다"})
		m.enforceRetentionLocked()
		return
	}
	entry.job.State = JobSucceeded
	result := cloneResult(outcome.Result)
	if entry.job.Run != nil {
		result = model.ProjectLegacy(*entry.job.Run)
	}
	entry.job.Result = &result
	entry.job.Warnings = append([]ScanWarning(nil), outcome.Warnings...)
	for i := range outcome.Warnings {
		warning := outcome.Warnings[i]
		m.publishLocked(entry, JobEvent{Type: "warning", Warning: &warning, Message: warning.Message})
	}
	m.publishLocked(entry, JobEvent{Type: "state", State: JobSucceeded, Message: "작업이 완료되었습니다"})
	m.enforceRetentionLocked()
}

type jobProgressSink struct {
	manager *JobManager
	id      string
}

func (s jobProgressSink) Publish(progress ProgressEvent) {
	s.manager.mu.Lock()
	defer s.manager.mu.Unlock()
	entry := s.manager.jobs[s.id]
	if entry == nil || entry.job.Terminal() {
		return
	}
	entry.job.Phase = progress.Phase
	s.manager.publishLocked(entry, JobEvent{Type: "progress", Phase: progress.Phase, Level: progress.Level, Message: progress.Message})
}

func (m *JobManager) publishLocked(entry *jobEntry, event JobEvent) {
	entry.job.Sequence++
	event.Sequence = entry.job.Sequence
	event.Time = m.now()
	entry.events = append(entry.events, cloneJobEvent(event))
	if len(entry.events) > m.ringSize {
		entry.events = entry.events[len(entry.events)-m.ringSize:]
	}
	terminal := event.Type == "state" && (event.State == JobSucceeded || event.State == JobFailed || event.State == JobCanceled)
	for id, sub := range entry.subscribers {
		if terminal {
			dropped := sub.dropped
			for {
				select {
				case <-sub.ch:
					dropped++
				default:
					goto drained
				}
			}
		drained:
			if cap(sub.ch) > 1 && dropped > 0 {
				sub.ch <- JobEvent{Time: event.Time, Type: "gap", Gap: dropped, Message: "일부 이벤트를 놓쳤습니다"}
			}
			sub.ch <- cloneJobEvent(event)
			delete(entry.subscribers, id)
			close(sub.ch)
			continue
		}
		if sub.dropped > 0 {
			gap := JobEvent{Time: event.Time, Type: "gap", Gap: sub.dropped, Message: "일부 이벤트를 놓쳤습니다"}
			select {
			case sub.ch <- gap:
				sub.dropped = 0
			default:
				sub.dropped++
				continue
			}
		}
		select {
		case sub.ch <- cloneJobEvent(event):
		default:
			sub.dropped++
		}
	}
}

func (m *JobManager) cleanupLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(m.cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.root.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			m.cleanupLocked()
			m.mu.Unlock()
		}
	}
}

func (m *JobManager) cleanupLocked() {
	cutoff := m.now().Add(-m.ttl)
	for id, entry := range m.jobs {
		if entry.job.Terminal() && entry.job.FinishedAt.Before(cutoff) {
			m.removeLocked(id, entry)
		}
	}
	m.enforceRetentionLocked()
}

func (m *JobManager) enforceRetentionLocked() {
	type terminal struct {
		id    string
		entry *jobEntry
	}
	var entries []terminal
	for id, entry := range m.jobs {
		if entry.job.Terminal() {
			entries = append(entries, terminal{id, entry})
		}
	}
	if len(entries) <= m.retention {
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].entry.job.FinishedAt.Before(entries[j].entry.job.FinishedAt) })
	for _, item := range entries[:len(entries)-m.retention] {
		m.removeLocked(item.id, item.entry)
	}
}

func (m *JobManager) removeLocked(id string, entry *jobEntry) {
	for subID, sub := range entry.subscribers {
		delete(entry.subscribers, subID)
		close(sub.ch)
	}
	delete(m.jobs, id)
}

// Close는 제출을 막고 모든 작업을 취소한 뒤 워커와 구독자를 정리한다.
func (m *JobManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	for _, entry := range m.jobs {
		if entry.job.State == JobQueued {
			entry.job.State, entry.job.CancelRequested, entry.job.FinishedAt = JobCanceled, true, m.now()
			m.publishLocked(entry, JobEvent{Type: "state", State: JobCanceled, Message: "관리자 종료로 취소되었습니다"})
			m.enforceRetentionLocked()
		} else if entry.job.State == JobRunning {
			entry.job.CancelRequested = true
			if entry.cancel != nil {
				entry.cancel()
			}
		}
	}
	m.cancelRoot()
	m.mu.Unlock()
	m.wg.Wait()
	m.mu.Lock()
	for _, entry := range m.jobs {
		for id, sub := range entry.subscribers {
			delete(entry.subscribers, id)
			close(sub.ch)
		}
	}
	m.mu.Unlock()
	return nil
}

func cloneRequest(req ScanRequest) ScanRequest {
	req.APIURLs = append([]string(nil), req.APIURLs...)
	return req
}

func cloneJob(job Job) Job {
	job.Request = cloneRequest(job.Request)
	job.Warnings = append([]ScanWarning(nil), job.Warnings...)
	if job.Result != nil {
		result := cloneResult(*job.Result)
		job.Result = &result
	}
	if job.Run != nil {
		record := job.Run.Clone()
		job.Run = &record
	}
	if job.Error != nil {
		copyError := *job.Error
		job.Error = &copyError
	}
	return job
}

func cloneResult(result model.ScanResult) model.ScanResult {
	result.Asset.DNSRecords = append([]model.DNSRecord(nil), result.Asset.DNSRecords...)
	result.Asset.MailServers = append([]model.MailServer(nil), result.Asset.MailServers...)
	result.Asset.Ports = append([]model.Port(nil), result.Asset.Ports...)
	result.Asset.Subdomains = append([]model.Subdomain(nil), result.Asset.Subdomains...)
	for i := range result.Asset.Subdomains {
		result.Asset.Subdomains[i].IPs = append([]string(nil), result.Asset.Subdomains[i].IPs...)
	}
	result.Vulnerabilities = append([]model.Vulnerability(nil), result.Vulnerabilities...)
	for i := range result.Vulnerabilities {
		result.Vulnerabilities[i].CVEs = append([]string(nil), result.Vulnerabilities[i].CVEs...)
	}
	result.API.Documents = append([]model.APIDocument(nil), result.API.Documents...)
	result.API.Endpoints = append([]model.APIEndpoint(nil), result.API.Endpoints...)
	for i := range result.API.Endpoints {
		result.API.Endpoints[i].Sources = append([]string(nil), result.API.Endpoints[i].Sources...)
		result.API.Endpoints[i].Evidence = append([]model.APIEvidence(nil), result.API.Endpoints[i].Evidence...)
	}
	return result
}

func cloneJobEvent(event JobEvent) JobEvent {
	if event.Warning != nil {
		warning := *event.Warning
		event.Warning = &warning
	}
	return event
}
