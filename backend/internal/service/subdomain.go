package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/rikychoi/recon/internal/model"
)

// DefaultSubdomainWordlist는 브루트포스에 사용할 기본 서브도메인 후보 목록이다.
var DefaultSubdomainWordlist = []string{
	"www", "mail", "smtp", "pop", "imap", "webmail", "ns1", "ns2", "dns",
	"api", "dev", "staging", "test", "admin", "portal", "vpn", "remote",
	"git", "gitlab", "jenkins", "ci", "ftp", "cdn", "static", "assets",
	"img", "blog", "shop", "store", "app", "mobile", "m", "secure",
	"login", "auth", "sso", "dashboard", "grafana", "prometheus", "kibana",
	"db", "database", "backup", "internal", "beta", "demo", "docs", "status",
}

// wildcardProbes는 와일드카드/DNS 하이재킹 판정을 위해 조회할 무작위 서브도메인 개수이다.
const wildcardProbes = 3

// sanCollector는 루트 도메인의 현재 TLS 인증서에서 SAN 후보를 수집한다.
type sanCollector interface {
	Collect(ctx context.Context, domain string, allowPublic bool) ([]string, error)
}

// wildcardProfile은 존재하지 않는 이름에서도 나타나는 IP와 CNAME 대상을 모은다.
type wildcardProfile struct {
	ips    map[string]bool
	cnames map[string]bool
}

// BruteSubdomainScanner는 워드리스트·CNAME·TLS 인증서 SAN을 이용해 서브도메인을 열거한다.
// 조회 전에 와일드카드/하이재킹(존재하지 않는 이름이 특정 IP/CNAME으로 응답되는 것)을 탐지하여,
// 와일드카드 증거만 있는 가짜 후보를 결과에서 제외한다.
type BruteSubdomainScanner struct {
	resolver    cnameLookuper // IP 및 raw CNAME 조회에 사용할 리졸버(주입 가능)
	san         sanCollector  // TLS 인증서 SAN 수집기(nil이면 SAN 수집 안 함)
	wordlist    []string      // 서브도메인 후보 목록
	concurrency int           // 동시 조회 고루틴 수
	allowPublic bool          // 공인 IP에 대한 TLS SAN 수집 허용 여부
	progress    io.Writer     // 진행 상황 출력 대상(nil이면 미출력)
}

// NewBruteSubdomainScanner는 워드리스트 기반 서브도메인 스캐너를 생성한다.
// wordlist가 비어 있으면 DefaultSubdomainWordlist를, concurrency가 0 이하이면 20을 사용한다.
func NewBruteSubdomainScanner(wordlist []string, concurrency int) *BruteSubdomainScanner {
	if len(wordlist) == 0 {
		wordlist = DefaultSubdomainWordlist
	}
	if concurrency <= 0 {
		concurrency = 20
	}
	return &BruteSubdomainScanner{
		resolver:    newRawResolver(),
		wordlist:    wordlist,
		concurrency: concurrency,
	}
}

// EnableTLSSAN은 루트 도메인의 현재 TLS 인증서 SAN 수집을 활성화한다.
// 공인 IP TLS 연결은 allowPublic이 true일 때만 허용한다.
func (s *BruteSubdomainScanner) EnableTLSSAN(allowPublic bool) {
	s.san = NewTLSSANCollector()
	s.allowPublic = allowPublic
}

// SetProgress는 진행 상황을 출력할 Writer를 지정한다(nil이면 미출력).
func (s *BruteSubdomainScanner) SetProgress(w io.Writer) { s.progress = w }

// Enumerate는 워드리스트와 현재 TLS 인증서 SAN의 각 후보를 DNS 조회로 검증한다.
// IP 또는 명시적 CNAME이 있고 와일드카드 증거만으로 설명되지 않는 이름을 결과에 포함한다.
func (s *BruteSubdomainScanner) Enumerate(ctx context.Context, domain string) ([]model.Subdomain, error) {
	domain = normalizeDNSName(domain)

	// 0) 와일드카드/하이재킹 탐지: 존재할 리 없는 무작위 이름의 IP와 CNAME을 기록한다.
	wildcard := s.detectWildcard(ctx, domain)
	if len(wildcard.ips) > 0 || len(wildcard.cnames) > 0 {
		progressf(s.progress, "    - 와일드카드 DNS(하이재킹) 감지: IP %d개, CNAME %d개 — 해당 증거만 있는 후보는 제외합니다.\n",
			len(wildcard.ips), len(wildcard.cnames))
	}

	candidateSet := make(map[string]bool, len(s.wordlist))
	for _, word := range s.wordlist {
		word = normalizeDNSName(word)
		if word != "" {
			candidateSet[word+"."+domain] = true
		}
	}

	// 1) 외부 서비스 없이 루트 도메인의 현재 TLS 인증서에서 SAN 후보를 추가한다.
	if s.san != nil {
		names, err := s.san.Collect(ctx, domain, s.allowPublic)
		if err != nil {
			progressf(s.progress, "    - TLS 인증서 SAN 조회 일부/전체 실패: %v\n", err)
		}
		sanCandidates := filterSANCandidates(domain, names)
		for _, name := range sanCandidates {
			candidateSet[name] = true
		}
		progressf(s.progress, "    - TLS 인증서 SAN 후보 %d개 수집\n", len(sanCandidates))
	}

	candidates := make([]string, 0, len(candidateSet))
	for fqdn := range candidateSet {
		candidates = append(candidates, fqdn)
	}
	sort.Strings(candidates)

	jobs := make(chan string)
	results := make(chan model.Subdomain)
	var wg sync.WaitGroup

	// 워커 고루틴: 후보 FQDN의 IP와 raw CNAME을 함께 조회한다.
	for i := 0; i < s.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for fqdn := range jobs {
				sub, ok := s.validateCandidate(ctx, fqdn, wildcard)
				if !ok {
					continue
				}
				select {
				case <-ctx.Done():
					return
				case results <- sub:
				}
			}
		}()
	}

	// 생산자 고루틴: 후보를 워커에 분배한다. 컨텍스트 취소 시 즉시 중단한다.
	go func() {
		defer close(jobs)
		for _, fqdn := range candidates {
			select {
			case <-ctx.Done():
				return
			case jobs <- fqdn:
			}
		}
	}()

	// 모든 워커 종료 후 결과 채널을 닫는다.
	go func() {
		wg.Wait()
		close(results)
	}()

	var found []model.Subdomain
	for r := range results {
		found = append(found, r)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Name < found[j].Name })
	return found, nil
}

// validateCandidate는 IP와 raw CNAME을 독립된 존재 증거로 검증한다.
// CNAME만 남은 이름은 takeover 검사에는 전달하되 능동 스캔되지 않도록 빈 IP 목록으로 반환한다.
func (s *BruteSubdomainScanner) validateCandidate(ctx context.Context, fqdn string, wildcard wildcardProfile) (model.Subdomain, bool) {
	ips, _ := s.resolver.LookupHost(ctx, fqdn)
	ips = filterWildcardIPs(uniqueSortedStrings(ips), wildcard.ips)

	cname := ""
	if raw, err := s.resolver.LookupCNAME(ctx, fqdn); err == nil {
		cname = explicitCNAME(fqdn, raw)
	}
	cnameExists := cname != "" && !wildcard.cnames[cname]

	if len(ips) == 0 && !cnameExists {
		return model.Subdomain{}, false
	}
	return model.Subdomain{Name: fqdn, IPs: ips}, true
}

// detectWildcard는 무작위 서브도메인을 여러 번 조회해 IP와 CNAME 대상을 집합으로 모은다.
// 정상 DNS라면 존재하지 않는 이름은 NXDOMAIN이라 두 집합 모두 비어 있다.
func (s *BruteSubdomainScanner) detectWildcard(ctx context.Context, domain string) wildcardProfile {
	profile := wildcardProfile{ips: make(map[string]bool), cnames: make(map[string]bool)}
	for i := 0; i < wildcardProbes; i++ {
		fqdn := randomLabel() + "." + domain
		if ips, err := s.resolver.LookupHost(ctx, fqdn); err == nil {
			for _, ip := range uniqueSortedStrings(ips) {
				profile.ips[ip] = true
			}
		}
		if cname, err := s.resolver.LookupCNAME(ctx, fqdn); err == nil {
			if cname = explicitCNAME(fqdn, cname); cname != "" {
				profile.cnames[cname] = true
			}
		}
	}
	return profile
}

// filterWildcardIPs는 와일드카드/하이재킹 응답으로 확인된 IP를 제거한다.
func filterWildcardIPs(ips []string, wildcard map[string]bool) []string {
	filtered := ips[:0]
	for _, ip := range ips {
		if !wildcard[ip] {
			filtered = append(filtered, ip)
		}
	}
	return filtered
}

// explicitCNAME은 host 자신이 아닌 명시적 CNAME 대상만 정규화해 반환한다.
func explicitCNAME(host, cname string) string {
	host = normalizeDNSName(host)
	cname = normalizeDNSName(cname)
	if cname == "" || cname == host {
		return ""
	}
	return cname
}

// normalizeDNSName은 비교와 중복 제거를 위해 DNS 이름을 소문자·후행점 없는 형태로 만든다.
func normalizeDNSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// uniqueSortedStrings는 빈 값을 제거하고 중복 없는 이름순 목록을 만든다.
func uniqueSortedStrings(values []string) []string {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			set[value] = true
		}
	}
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// randomLabel은 존재할 가능성이 없는 무작위 DNS 라벨을 생성한다(와일드카드 탐지용).
func randomLabel() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "recon-wildcard-probe-0"
	}
	return "recon-" + hex.EncodeToString(b)
}
