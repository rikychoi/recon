package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rikychoi/recon/internal/model"
)

// Recon은 자산 식별부터 취약점 점검까지의 전체 흐름을 조율하는 인터페이스이다.
type Recon interface {
	// Run은 대상 도메인에 대해 점검을 수행하고 결과를 반환한다.
	Run(ctx context.Context, domain string) (model.ScanResult, error)
}

// defaultAssetConcurrency는 자산별 파이프라인(포트스캔→취약점점검)을 동시에 실행하는 기본 상한이다.
const defaultAssetConcurrency = 8

// Orchestrator는 각 스캐너를 조합하여 점검을 수행하는 Recon 구현이다.
// 각 스캐너는 nil일 수 있으며, nil인 단계는 건너뛴다.
type Orchestrator struct {
	dns              DNSResolver          // DNS/메일 서버 조회
	subs             SubdomainScanner     // 서브도메인 열거
	port             PortScanner          // 포트 스캔
	vuln             VulnerabilityScanner // 취약점 점검
	takeover         TakeoverDetector     // 서브도메인 탈취 탐지(nil이면 건너뜀)
	enricher         Enricher             // CVE 보강(NVD/EPSS/KEV, nil이면 건너뜀)
	progress         io.Writer            // 진행 상황 출력 대상(nil이면 미출력)
	progressMu       sync.Mutex           // 병렬 구간에서 진행 로그 출력을 직렬화한다.
	assetConcurrency int                  // 자산별 파이프라인 동시 실행 상한
	allowPublic      bool                 // 공인(외부) IP 대상 스캔 허용 여부(기본 false=차단)
	includeInfo      bool                 // 정보성(info/CVSS 0) 결과를 보고서에 포함할지(기본 false=제외)
	resolver         hostResolver         // 능동 스캔 직전 호스트명을 IP로 확정하는 resolver
}

// SetIncludeInfo는 정보성(info) 결과를 취약점 목록에 포함할지 지정한다(기본 false=제외).
func (o *Orchestrator) SetIncludeInfo(v bool) { o.includeInfo = v }

// SetTakeover는 서브도메인 탈취 탐지기를 지정한다(nil이면 해당 단계를 건너뛴다).
func (o *Orchestrator) SetTakeover(t TakeoverDetector) { o.takeover = t }

// SetEnricher는 취약점 CVE 보강기를 지정한다(nil이면 해당 단계를 건너뛴다).
func (o *Orchestrator) SetEnricher(e Enricher) { o.enricher = e }

// SetAllowPublic은 공인(외부) IP 대상에 대한 포트스캔·취약점점검 허용 여부를 지정한다.
// 기본은 false로, 사설/로컬 IP가 아닌 대상은 경고 후 스캔에서 제외한다.
// 이는 오타·DNS 하이재킹 등으로 의도치 않은 외부 서버를 공격하는 사고를 예방한다.
func (o *Orchestrator) SetAllowPublic(allow bool) {
	o.allowPublic = allow
}

// SetProgress는 진행 상황을 출력할 Writer를 지정한다(보통 os.Stderr).
// nil을 넘기면 진행 로그를 출력하지 않는다.
func (o *Orchestrator) SetProgress(w io.Writer) {
	o.progress = w
}

// SetAssetConcurrency는 자산별 파이프라인을 동시에 실행할 최대 개수를 지정한다(0 이하이면 무시).
func (o *Orchestrator) SetAssetConcurrency(n int) {
	if n > 0 {
		o.assetConcurrency = n
	}
}

// NewOrchestrator는 주어진 스캐너들로 Orchestrator를 생성한다.
func NewOrchestrator(dns DNSResolver, subs SubdomainScanner, vuln VulnerabilityScanner) *Orchestrator {
	return NewOrchestratorWithPortScan(dns, subs, nil, vuln)
}

// NewOrchestratorWithPortScan은 포트 스캔 단계가 포함된 Orchestrator를 생성한다.
func NewOrchestratorWithPortScan(dns DNSResolver, subs SubdomainScanner, port PortScanner, vuln VulnerabilityScanner) *Orchestrator {
	return &Orchestrator{
		dns:              dns,
		subs:             subs,
		port:             port,
		vuln:             vuln,
		assetConcurrency: defaultAssetConcurrency,
		resolver:         net.DefaultResolver,
	}
}

// logf는 병렬 구간에서 여러 고루틴이 진행 로그를 섞어 쓰지 않도록 출력을 직렬화한다.
func (o *Orchestrator) logf(format string, a ...any) {
	o.progressMu.Lock()
	defer o.progressMu.Unlock()
	progressf(o.progress, format, a...)
}

// scanAsset은 포트 스캔·취약점 점검을 진행할 하나의 자산(IP)을 나타낸다.
// key는 중복 제거 기준이자 포트 스캔·취약점 점검 대상(식별된 IP, 없으면 호스트명)이며,
// hostnames는 이 IP를 가리키는 도메인 목록으로 결과 추적·로그 표시에만 쓰인다(스캔 대상 아님).
type scanAsset struct {
	key       string   // 스캔 대상: 식별된 IP(없으면 호스트명)
	hostnames []string // 이 IP를 가리키는 도메인 목록(참고용)
}

// Run은 자산 식별(DNS→서브도메인) 후, 식별된 자산을 IP 기준으로 중복 제거하고
// 자산별 (포트스캔→취약점점검) 파이프라인을 고루틴으로 병렬 실행하여 하나의 보고서로 취합한다.
func (o *Orchestrator) Run(ctx context.Context, domain string) (model.ScanResult, error) {
	result := model.ScanResult{Target: domain, StartedAt: time.Now()}
	result.Asset.Domain = domain

	progressf(o.progress, "[*] %s 점검 시작\n", domain)

	// 1) DNS/메일 서버 조회 (자산 식별)
	if o.dns != nil {
		progressf(o.progress, "[*] DNS/메일 서버 조회 중...\n")
		if records, mails, err := o.dns.Resolve(ctx, domain); err == nil {
			result.Asset.DNSRecords = records
			result.Asset.MailServers = mails
			progressf(o.progress, "[+] DNS 레코드 %d개, 메일 서버 %d개\n", len(records), len(mails))
		} else {
			progressf(o.progress, "[!] DNS 조회 실패: %v\n", err)
		}
	}

	// 2) 서브도메인 열거 (자산 식별)
	if o.subs != nil {
		progressf(o.progress, "[*] 서브도메인 열거 중...\n")
		if subs, err := o.subs.Enumerate(ctx, domain); err == nil {
			result.Asset.Subdomains = subs
			progressf(o.progress, "[+] 서브도메인 %d개 발견\n", len(subs))
		} else {
			progressf(o.progress, "[!] 서브도메인 열거 실패: %v\n", err)
		}
	}

	// 2-1) 서브도메인 탈취(댕글링 CNAME) 탐지 — HTTP 없이 DNS만으로 판정한다.
	//      탐지 결과는 취약점으로 표현하여 이후 단계의 취약점과 함께 보강·취합한다.
	var baseVulns []model.Vulnerability
	if o.takeover != nil {
		progressf(o.progress, "[*] 서브도메인 탈취(댕글링 CNAME) 탐지 중...\n")
		baseVulns = o.takeover.Detect(ctx, domain, result.Asset.Subdomains)
		progressf(o.progress, "[+] 탈취 후보 %d건\n", len(baseVulns))
	}

	// 3) 식별된 자산을 IP 기준으로 중복 제거한다.
	//    같은 IP를 가리키는 호스트명은 하나의 자산으로 묶어 포트 스캔이 한 번만 수행되게 한다.
	rootIPs := extractHostIPs(result.Asset.DNSRecords)
	assets := buildAssets(domain, rootIPs, result.Asset.Subdomains)

	if o.port == nil && o.vuln == nil {
		// 포트 스캔·취약점 점검이 모두 비활성이면 자산 식별(+탈취 탐지) 결과만 반환한다.
		result.Vulnerabilities = o.finishVulns(ctx, baseVulns)
		result.FinishedAt = time.Now()
		progressf(o.progress, "[*] 점검 완료 (소요 %s)\n", result.Duration().Round(time.Millisecond))
		return result, nil
	}

	// 3-1) 능동 스캐너에는 검증된 IP만 전달한다. 호스트명은 현재 실행 컨텍스트에서 다시 해석하고,
	//      공인(외부) IP는 안전을 위해 기본 차단하여 외부 도구의 재해석 우회를 막는다.
	assets = o.guardPublicAssets(ctx, assets)

	progressf(o.progress, "[*] 자산 %d개에 대해 포트스캔→취약점점검 병렬 실행 (동시 %d개)...\n",
		len(assets), o.assetConcurrency)

	// 4) 자산별 (포트스캔 → 취약점점검) 파이프라인을 고루틴으로 병렬 실행하고 결과를 취합한다.
	var (
		mu       sync.Mutex   // allPorts/allVulns 취합 보호
		allPorts []model.Port // 모든 자산의 포트 스캔 결과
		allVulns = baseVulns  // 탈취 탐지 결과를 시작점으로 취약점을 취합한다.
		wg       sync.WaitGroup
	)
	sem := make(chan struct{}, o.assetConcurrency) // 동시 실행 자산 수 제한

	for _, a := range assets {
		wg.Add(1)
		go func(a *scanAsset) {
			defer wg.Done()

			// 세마포어로 동시 실행 자산 수를 제한한다. 취소 시 즉시 빠져나간다.
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if ctx.Err() != nil {
				return
			}

			ports, vulns := o.scanOne(ctx, a)

			mu.Lock()
			allPorts = append(allPorts, ports...)
			allVulns = append(allVulns, vulns...)
			mu.Unlock()
		}(a)
	}
	wg.Wait()

	// 병렬 수집이라 순서가 비결정적이므로 정렬하여 보고서 출력을 안정화한다.
	sortPorts(allPorts)
	result.Asset.Ports = allPorts
	result.Vulnerabilities = o.finishVulns(ctx, allVulns)

	progressf(o.progress, "[+] 취합 결과: 열린 포트 %d개, 취약점 %d건\n", len(allPorts), len(allVulns))

	result.FinishedAt = time.Now()
	progressf(o.progress, "[*] 점검 완료 (소요 %s)\n", result.Duration().Round(time.Millisecond))
	return result, nil
}

// finishVulns는 취합된 취약점을 정렬한 뒤 CVE 보강(NVD/EPSS/KEV)을 적용하여 최종 목록을 만든다.
// 보강기가 없으면 정렬만 수행한다. 보강으로 CVSS가 바뀔 수 있으므로 다시 정렬한다.
func (o *Orchestrator) finishVulns(ctx context.Context, vulns []model.Vulnerability) []model.Vulnerability {
	sortVulns(vulns)
	if o.enricher != nil && len(vulns) > 0 {
		progressf(o.progress, "[*] CVE 보강(NVD/EPSS/KEV) 적용 중...\n")
		vulns = o.enricher.Enrich(ctx, vulns)
		sortVulns(vulns)
	}
	// 정보성(info) 결과 제외: nuclei의 서비스 탐지 같은 CVSS 0/info 항목은 취약점이 아니므로 뺀다.
	// -include-info로 유지할 수 있으며, 보강 이후에 걸러 확인된 취약점(high/medium)은 남는다.
	if !o.includeInfo {
		vulns = filterOutInfo(vulns)
	}
	return vulns
}

// filterOutInfo는 심각도가 info인(=취약점이 아닌 탐지·정보성) 항목을 제거한다.
// CVSS 값이 아니라 심각도로 판정하므로, 보강 전 CVSS가 0인 확인된 취약점(high/medium)은 유지된다.
func filterOutInfo(vulns []model.Vulnerability) []model.Vulnerability {
	kept := vulns[:0]
	for _, v := range vulns {
		if strings.EqualFold(v.Severity, "info") {
			continue
		}
		kept = append(kept, v)
	}
	return kept
}

// scanOne은 하나의 자산(IP)에 대해 포트 스캔과 취약점 점검을 순차 실행한다.
// 포트 스캔·취약점 점검 모두 자산의 대표 대상(IP)에 대해 1회만 수행한다.
// 같은 IP를 가리키는 여러 도메인이어도 스캔은 IP 단위로 중복 없이 이뤄진다.
func (o *Orchestrator) scanOne(ctx context.Context, a *scanAsset) ([]model.Port, []model.Vulnerability) {
	// 이 IP를 가리키는 도메인들을 함께 남겨 결과 추적을 돕는다.
	if len(a.hostnames) > 0 {
		o.logf("    - [자산] %s (%s)\n", a.key, strings.Join(a.hostnames, ", "))
	} else {
		o.logf("    - [자산] %s\n", a.key)
	}

	var ports []model.Port
	if o.port != nil {
		o.logf("    - [포트] %s 스캔...\n", a.key)
		if p, err := o.port.Scan(ctx, []string{a.key}); err == nil {
			ports = p
		} else {
			o.logf("    - [포트] %s 실패: %v\n", a.key, err)
		}
	}

	var vulns []model.Vulnerability
	if o.vuln != nil {
		// 포트스캔에서 찾은 열린 포트(서비스 포함)를 그대로 넘긴다.
		// 이를 통해 metasploit은 적합한 서비스 포트에만 모듈을 실행하고, nuclei는 해당 포트를 점검한다.
		vtargets := ports
		if len(vtargets) == 0 {
			// 열린 포트가 없으면 호스트만(Number 0) 넘겨 스캐너가 기본 포트로 점검하게 한다.
			vtargets = []model.Port{{Target: a.key}}
		}
		o.logf("    - [취약점] %s (열린 포트 %d개) 점검...\n", a.key, len(ports))
		if v, err := o.vuln.Scan(ctx, vtargets); err == nil {
			vulns = v
		} else {
			o.logf("    - [취약점] %s 실패: %v\n", a.key, err)
		}
	}
	return ports, vulns
}

// guardPublicAssets는 호스트명 자산을 현재 IP로 확정한 뒤 공인(외부) IP 대상을 걸러낸다.
// 외부 도구에는 호스트명을 넘기지 않으며, 해석 실패 자산도 능동 스캔에서 제외한다.
func (o *Orchestrator) guardPublicAssets(ctx context.Context, assets []*scanAsset) []*scanAsset {
	resolved := make([]*scanAsset, 0, len(assets))
	byIP := make(map[string]*scanAsset, len(assets))
	var publicIPs int // 공인 IP 자산 개수
	publicSet := make(map[string]bool)
	hostSet := make(map[string]bool) // 관련 호스트명 집합(중복 제거)
	var hosts []string               // 등장 순서 유지용
	resolver := o.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	for _, a := range assets {
		if ctx.Err() != nil {
			o.logf("[!] 실행 컨텍스트가 취소되어 남은 능동 스캔 자산을 제외했습니다.\n")
			break
		}
		keys := []string{a.key}
		if net.ParseIP(a.key) == nil {
			var err error
			keys, err = resolver.LookupHost(ctx, a.key)
			if err != nil || len(keys) == 0 {
				o.logf("[!] %s 호스트를 IP로 확인하지 못해 능동 스캔에서 제외했습니다.\n", a.key)
				continue
			}
			if ctx.Err() != nil {
				o.logf("[!] %s 호스트 확인 중 실행 컨텍스트가 취소되어 능동 스캔에서 제외했습니다.\n", a.key)
				break
			}
			sort.SliceStable(keys, func(i, j int) bool {
				left, right := net.ParseIP(keys[i]), net.ParseIP(keys[j])
				if left == nil {
					return false
				}
				if right == nil {
					return true
				}
				return left.String() < right.String()
			})
		}

		for _, key := range keys {
			ip := net.ParseIP(key)
			if ip == nil {
				o.logf("[!] %s 호스트의 잘못된 IP 응답 %q을 능동 스캔에서 제외했습니다.\n", a.key, key)
				continue
			}
			canonical := ip.String()
			if isPublicIP(ip) {
				if !publicSet[canonical] {
					publicSet[canonical] = true
					publicIPs++
				}
				for _, h := range a.hostnames {
					if !hostSet[h] {
						hostSet[h] = true
						hosts = append(hosts, h)
					}
				}
				if !o.allowPublic {
					continue
				}
			}
			existing := byIP[canonical]
			if existing == nil {
				existing = &scanAsset{key: canonical}
				byIP[canonical] = existing
				resolved = append(resolved, existing)
			}
			for _, hostname := range a.hostnames {
				if !containsString(existing.hostnames, hostname) {
					existing.hostnames = append(existing.hostnames, hostname)
				}
			}
		}
	}

	// 공인 IP 경고는 IP마다 찍지 않고 한 줄로 요약한다(대상이 많을 때 로그 폭주 방지).
	if publicIPs > 0 {
		hostList := summarizeHosts(hosts)
		if o.allowPublic {
			progressf(o.progress, "[!] 공인(외부) IP %d개 (%s) — -allow-public 지정으로 진행합니다.\n",
				publicIPs, hostList)
		} else {
			progressf(o.progress, "[!] 공인(외부) IP %d개 (%s) 는 스캔에서 제외했습니다. "+
				"의도한 대상이면 -allow-public 을 지정하세요. (DNS 하이재킹/오타 여부를 먼저 확인)\n",
				publicIPs, hostList)
		}
	}
	return resolved
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

// summarizeHosts는 호스트명 목록을 요약 문자열로 만든다(너무 많으면 앞 몇 개만 + "외 N개").
func summarizeHosts(hosts []string) string {
	const max = 6
	if len(hosts) <= max {
		return strings.Join(hosts, ", ")
	}
	return strings.Join(hosts[:max], ", ") + fmt.Sprintf(" 외 %d개", len(hosts)-max)
}

// isPublicIP는 인터넷 상의 공인 IP인지 판정한다.
// 루프백·사설(RFC1918/RFC4193)·링크로컬·미지정 주소는 공인이 아니다.
func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

// extractHostIPs는 DNS 레코드에서 A/AAAA 레코드의 IP 값만 추출한다(루트 도메인의 IP).
func extractHostIPs(records []model.DNSRecord) []string {
	var ips []string
	for _, r := range records {
		if r.Type == "A" || r.Type == "AAAA" {
			ips = append(ips, r.Value)
		}
	}
	return ips
}

// buildAssets는 루트 도메인과 서브도메인을 IP 기준으로 묶어 중복 없는 자산 목록을 만든다.
// 같은 IP를 가리키는 여러 호스트명은 하나의 자산으로 합쳐 포트 스캔 중복을 방지한다.
// CNAME만 확인되고 IP가 없는 서브도메인은 보고서·takeover 전용이므로 능동 스캔 자산에서 제외한다.
// 반환 순서는 최초 등장 순으로 안정적이다.
func buildAssets(domain string, rootIPs []string, subs []model.Subdomain) []*scanAsset {
	order := make([]string, 0)
	byKey := make(map[string]*scanAsset)

	// add는 (key, hostname)을 자산 맵에 등록한다. 같은 key면 호스트명만 추가(중복 제외)한다.
	add := func(key, hostname string) {
		a, ok := byKey[key]
		if !ok {
			a = &scanAsset{key: key}
			byKey[key] = a
			order = append(order, key)
		}
		for _, h := range a.hostnames {
			if h == hostname {
				return
			}
		}
		a.hostnames = append(a.hostnames, hostname)
	}

	// 루트 도메인: 해석된 IP가 있으면 IP별로, 없으면 도메인명 자체로 등록한다.
	if len(rootIPs) == 0 {
		add(domain, domain)
	} else {
		for _, ip := range rootIPs {
			add(ip, domain)
		}
	}

	// 서브도메인: 확인된 IP별로만 등록한다. IP 없는 CNAME-only 결과는 능동 스캔하지 않는다.
	for _, s := range subs {
		if len(s.IPs) == 0 {
			continue
		}
		for _, ip := range s.IPs {
			add(ip, s.Name)
		}
	}

	assets := make([]*scanAsset, 0, len(order))
	for _, k := range order {
		assets = append(assets, byKey[k])
	}
	return assets
}

// sortPorts는 포트 결과를 대상·포트 번호 순으로 정렬한다.
func sortPorts(ports []model.Port) {
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Target != ports[j].Target {
			return ports[i].Target < ports[j].Target
		}
		return ports[i].Number < ports[j].Number
	})
}

// sortVulns는 취약점 결과를 대상·식별자·탐지도구 순으로 정렬한다.
func sortVulns(vulns []model.Vulnerability) {
	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].Target != vulns[j].Target {
			return vulns[i].Target < vulns[j].Target
		}
		if vulns[i].ID != vulns[j].ID {
			return vulns[i].ID < vulns[j].ID
		}
		return vulns[i].Source < vulns[j].Source
	})
}
