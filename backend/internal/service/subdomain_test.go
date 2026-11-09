package service

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// fakeHostResolver는 호스트별 IP/CNAME을 지정하고, 그 외에는 와일드카드 응답(설정 시)을 반환한다.
type fakeHostResolver struct {
	hosts         map[string][]string // 명시적으로 존재하는 호스트
	cnames        map[string]string   // 호스트별 명시적 CNAME
	wildcardIP    string              // 미지정 호스트에 반환할 하이재킹 IP
	wildcardCNAME string              // 미지정 호스트에 반환할 와일드카드 CNAME
}

func (f *fakeHostResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if ips, ok := f.hosts[host]; ok {
		return ips, nil
	}
	if f.wildcardIP != "" {
		return []string{f.wildcardIP}, nil // 존재하지 않아도 하이재킹 IP 반환
	}
	return nil, &fakeHostErr{host}
}

func (f *fakeHostResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	if cname, ok := f.cnames[host]; ok {
		return cname + ".", nil
	}
	if f.wildcardCNAME != "" {
		return f.wildcardCNAME + ".", nil
	}
	return host + ".", nil
}

type fakeSANCollector struct {
	names       []string
	err         error
	allowPublic []bool
}

func (f *fakeSANCollector) Collect(_ context.Context, _ string, allowPublic bool) ([]string, error) {
	f.allowPublic = append(f.allowPublic, allowPublic)
	return f.names, f.err
}

type fakeHostErr struct{ h string }

func (e *fakeHostErr) Error() string { return "no such host: " + e.h }

// TestEnumerate_NoWildcard는 정상 DNS에서 A/AAAA로 확인되는 서브도메인만 반환하는지 검증한다.
func TestEnumerate_NoWildcard(t *testing.T) {
	res := &fakeHostResolver{hosts: map[string][]string{
		"www.example.com": {"1.2.3.4"},
		"api.example.com": {"1.2.3.5"},
	}}
	s := NewBruteSubdomainScanner([]string{"www", "api", "nope"}, 5)
	s.resolver = res

	out, _ := s.Enumerate(context.Background(), "example.com")
	if len(out) != 2 || out[0].Name != "api.example.com" || out[1].Name != "www.example.com" {
		t.Fatalf("이름순 실존 2개 기대, got %d: %+v", len(out), out)
	}
}

// TestEnumerate_DanglingCNAME은 IP가 없어도 명시적 CNAME이 있으면 결과에 남기는지 검증한다.
func TestEnumerate_DanglingCNAME(t *testing.T) {
	res := &fakeHostResolver{cnames: map[string]string{
		"gone.example.com": "missing.herokuapp.com",
	}}
	s := NewBruteSubdomainScanner([]string{"gone", "nope"}, 2)
	s.resolver = res

	out, _ := s.Enumerate(context.Background(), "example.com")
	if len(out) != 1 || out[0].Name != "gone.example.com" || out[0].IPs == nil || len(out[0].IPs) != 0 {
		t.Fatalf("CNAME-only 결과 1개 기대, got %+v", out)
	}
}

// TestEnumerate_WildcardHijack는 모든 이름이 특정 IP로 해석될 때 가짜 후보를 제외하는지 검증한다.
func TestEnumerate_WildcardHijack(t *testing.T) {
	res := &fakeHostResolver{
		hosts:      map[string][]string{"real.example.com": {"10.0.0.9"}},
		wildcardIP: "218.38.137.27",
	}
	s := NewBruteSubdomainScanner([]string{"real", "www", "admin", "vpn", "ftp"}, 5)
	s.resolver = res

	out, _ := s.Enumerate(context.Background(), "example.com")
	if len(out) != 1 || out[0].Name != "real.example.com" {
		t.Fatalf("하이재킹 제외 후 real 1개만 기대, got %d: %+v", len(out), out)
	}
}

// TestEnumerate_WildcardCNAME은 존재하지 않는 모든 이름에 붙는 CNAME을 실제 결과에서 제외하는지 검증한다.
func TestEnumerate_WildcardCNAME(t *testing.T) {
	res := &fakeHostResolver{wildcardCNAME: "sink.example.net"}
	s := NewBruteSubdomainScanner([]string{"www", "admin"}, 2)
	s.resolver = res

	out, _ := s.Enumerate(context.Background(), "example.com")
	if len(out) != 0 {
		t.Fatalf("와일드카드 CNAME 결과는 0개여야 함: %+v", out)
	}
}

// TestEnumerate_KeepsIndependentIPEvidence는 CNAME이 와일드카드여도 실제 IP가 있으면 유지하는지 검증한다.
func TestEnumerate_KeepsIndependentIPEvidence(t *testing.T) {
	res := &fakeHostResolver{
		hosts:         map[string][]string{"real.example.com": {"10.0.0.9"}},
		wildcardCNAME: "sink.example.net",
	}
	s := NewBruteSubdomainScanner([]string{"real"}, 1)
	s.resolver = res

	out, _ := s.Enumerate(context.Background(), "example.com")
	if len(out) != 1 || !reflect.DeepEqual(out[0].IPs, []string{"10.0.0.9"}) {
		t.Fatalf("독립된 실제 IP 증거는 유지되어야 함: %+v", out)
	}
}

// TestEnumerate_SANRevalidatedAndSorted는 SAN 후보를 DNS로 재검증하고 결과/IP를 정렬·중복 제거하는지 검증한다.
func TestEnumerate_SANRevalidatedAndSorted(t *testing.T) {
	res := &fakeHostResolver{hosts: map[string][]string{
		"www.example.com": {"10.0.0.2"},
		"api.example.com": {"10.0.0.3", "10.0.0.1", "10.0.0.3"},
	}}
	san := &fakeSANCollector{names: []string{
		"API.EXAMPLE.COM.", "api.example.com", "stale.example.com", "outside.test",
		"*.example.com", "example.com",
	}}
	s := NewBruteSubdomainScanner([]string{"www"}, 3)
	s.resolver = res
	s.san = san
	s.allowPublic = true

	out, err := s.Enumerate(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Enumerate 오류: %v", err)
	}
	want := []modelSubdomainView{
		{Name: "api.example.com", IPs: []string{"10.0.0.1", "10.0.0.3"}},
		{Name: "www.example.com", IPs: []string{"10.0.0.2"}},
	}
	got := make([]modelSubdomainView, len(out))
	for i, sub := range out {
		got[i] = modelSubdomainView{Name: sub.Name, IPs: sub.IPs}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SAN 재검증/정렬 결과 = %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(san.allowPublic, []bool{true}) {
		t.Fatalf("allowPublic 전달 오류: %v", san.allowPublic)
	}
}

type modelSubdomainView struct {
	Name string
	IPs  []string
}

// TestEnumerate_SANFailureIsBestEffort는 SAN 수집 실패가 워드리스트 DNS 결과를 막지 않는지 검증한다.
func TestEnumerate_SANFailureIsBestEffort(t *testing.T) {
	res := &fakeHostResolver{hosts: map[string][]string{"www.example.com": {"10.0.0.2"}}}
	s := NewBruteSubdomainScanner([]string{"www"}, 1)
	s.resolver = res
	s.san = &fakeSANCollector{err: errors.New("TLS 실패")}

	out, err := s.Enumerate(context.Background(), "example.com")
	if err != nil || len(out) != 1 || out[0].Name != "www.example.com" {
		t.Fatalf("SAN 실패 후 워드리스트 결과 유지 실패: err=%v out=%+v", err, out)
	}
}

// TestFilterSANCandidates는 SAN 범위·형식·wildcard 필터와 중복 제거를 검증한다.
func TestFilterSANCandidates(t *testing.T) {
	got := filterSANCandidates("Example.COM.", []string{
		"API.EXAMPLE.COM.", "deep.api.example.com", "api.example.com",
		"*.example.com", "example.com", "notexample.com", "bad_name.example.com",
		"192.0.2.1", "",
	})
	want := []string{"api.example.com", "deep.api.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SAN 후보 = %v, want %v", got, want)
	}
}

// TestRandomLabel은 무작위 라벨이 매번 달라지고 recon 접두어를 갖는지 확인한다.
func TestRandomLabel(t *testing.T) {
	a, b := randomLabel(), randomLabel()
	if a == b {
		t.Error("무작위 라벨이 매번 달라야 함")
	}
	if !strings.HasPrefix(a, "recon-") {
		t.Errorf("라벨 접두어 오류: %s", a)
	}
}
