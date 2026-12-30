package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rikychoi/recon/internal/model"
	"golang.org/x/net/html"
)

const (
	maxAPIOrigins      = 64
	maxAPIRequests     = 256
	maxAPIHTMLPages    = 64
	maxAPIScripts      = 64
	maxAPIDocuments    = 16
	maxAPIEndpoints    = 500
	maxAPIRawURLs      = 1024
	maxAPIURLLength    = 2048
	maxAPIAggregate    = 32 << 20
	maxAPIEvidence     = 8
	maxAPIEvidenceText = 256
)

var (
	jsFetchPattern        = regexp.MustCompile(`(?is)\bfetch\s*\(\s*["']([^"']+)["']\s*(?:,\s*(\{[^)]*\}))?\s*\)`)
	jsMethodPattern       = regexp.MustCompile(`(?is)\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']`)
	jsAxiosPattern        = regexp.MustCompile(`(?is)\baxios(?:\.(get|post|put|patch|delete|head|options))?\s*\(\s*["']([^"']+)["']`)
	jsAxiosConfigPattern  = regexp.MustCompile(`(?is)\baxios(?:\.request)?\s*\(\s*(\{[^)]{1,1000}\})\s*\)`)
	jsURLPropertyPattern  = regexp.MustCompile(`(?is)\burl\s*:\s*(?:["']([^"']+)["']|([^,}\s]+))`)
	jsXHRPattern          = regexp.MustCompile(`(?is)\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*["']([^"']+)["']`)
	jsCallPattern         = regexp.MustCompile(`(?is)\b(fetch|axios(?:\.(?:get|post|put|patch|delete|head|options|request))?)\s*\(\s*([^,\)\n]{1,256})`)
	jsDynamicFetchPattern = regexp.MustCompile(`(?is)\bfetch\s*\(\s*([^,"'\)\n][^,\)\n]{0,255})\s*(?:,\s*(\{[^)]{0,1000}\}))?\s*\)`)
	jsXHRCallPattern      = regexp.MustCompile(`(?is)\.open\s*\(\s*([^,\)\n]{1,64})\s*,\s*([^,\)\n]{1,256})`)
	jsURLPattern          = regexp.MustCompile(`(?is)["']((?:https?://|/|\\/|\./|\.\./|[a-z0-9._~-]+/)[^"'\s]+)["']`)
	specURLPattern        = regexp.MustCompile(`(?is)(?:url|spec-?url|config-?url)\s*[:=]\s*["']([^"']*(?:openapi|swagger|api-docs|\.json|\.ya?ml)[^"']*)["']`)
	swaggerBlockPattern   = regexp.MustCompile(`(?is)(?:SwaggerUIBundle|SwaggerUI)\s*\(`)
	swaggerURLPattern     = regexp.MustCompile(`(?is)\b(?:url|spec-?url|config-?url)\s*[:=]\s*["']([^"']+)["']`)
	redocURLPattern       = regexp.MustCompile(`(?is)\bRedoc\.init\s*\(\s*["']([^"']+)["']`)
	globalIPv6Prefix      = netip.MustParsePrefix("2000::/3")
	rejectedIPv4Prefixes  = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	rejectedIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("2001::/32"),
		netip.MustParsePrefix("2001:2::/48"),
		netip.MustParsePrefix("2001:10::/28"),
		netip.MustParsePrefix("2001:20::/28"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

// APIDiscoverer는 자산에서 노출된 HTML, JavaScript, OpenAPI 근거를 수집한다.
type APIDiscoverer interface {
	Discover(context.Context, ScanRequest, model.Asset, []string) (model.APIInventory, []ScanWarning)
}

type apiResolver interface {
	LookupHost(context.Context, string) ([]string, error)
}

type apiDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// APICollector는 요청 수와 본문 크기가 제한된 API 근거 수집기이다.
type APICollector struct {
	resolver apiResolver
	dialer   apiDialer
	tls      *tls.Config
}

// NewAPICollector는 기본 DNS resolver와 네트워크 dialer를 사용하는 수집기를 만든다.
func NewAPICollector() *APICollector {
	return &APICollector{resolver: net.DefaultResolver, dialer: &net.Dialer{Timeout: 3 * time.Second}}
}

type apiOrigin struct {
	url      *url.URL
	root     bool
	explicit bool
}

type apiSnapshot struct {
	class string
	ips   []net.IP
}

type apiCandidate struct {
	url          string
	method       string
	source       string
	verification string
	confidence   string
	evidence     model.APIEvidence
}

type apiQueueItem struct {
	url   string
	depth int
}

type apiDocumentCandidate struct {
	url    string
	source string
}

type apiCollectState struct {
	collector        *APICollector
	req              ScanRequest
	origins          []apiOrigin
	allowed          map[string]bool
	snapshots        map[string]apiSnapshot
	requests         int
	htmlPages        int
	scripts          int
	docs             int
	fallback         int
	bytes            int64
	rawURLs          int
	warnings         map[string]ScanWarning
	candidates       []apiCandidate
	documents        []model.APIDocument
	unresolved       []model.APIUnresolvedExpression
	pendingDocuments []apiDocumentCandidate
}

// Discover는 active 요청에서만 네트워크 탐색을 수행한다.
func (c *APICollector) Discover(parent context.Context, req ScanRequest, asset model.Asset, explicit []string) (model.APIInventory, []ScanWarning) {
	if req.Mode != ScanModeActive {
		return model.APIInventory{Performed: false}, nil
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	state := &apiCollectState{collector: c, req: req, allowed: make(map[string]bool), snapshots: make(map[string]apiSnapshot), warnings: make(map[string]ScanWarning)}
	state.origins = buildAPIOrigins(req.Target, asset, explicit)
	if len(state.origins) == maxAPIOrigins {
		state.warn("api_origin_cap", "API 탐색 origin 상한에 도달했습니다")
	}
	for _, origin := range state.origins {
		state.allowed[originKey(origin.url)] = true
	}
	for _, origin := range state.origins {
		if ctx.Err() != nil {
			break
		}
		if err := state.admitHost(ctx, origin.url.Hostname()); err != nil {
			state.warn("origin_rejected", err.Error())
			continue
		}
		state.crawlOrigin(ctx, origin)
	}
	state.discoverFallbackDocuments(ctx)
	endpoints := mergeAPIEndpoints(state.candidates)
	if len(endpoints) == maxAPIEndpoints && len(state.candidates) > maxAPIEndpoints {
		state.warn("api_endpoint_cap", "API 엔드포인트 상한에 도달했습니다")
	}
	warnings := make([]ScanWarning, 0, len(state.warnings))
	for _, warning := range state.warnings {
		warnings = append(warnings, warning)
	}
	sort.Slice(warnings, func(i, j int) bool { return warnings[i].Code < warnings[j].Code })
	sort.Slice(state.documents, func(i, j int) bool { return state.documents[i].URL < state.documents[j].URL })
	return model.APIInventory{Performed: true, Endpoints: endpoints, Documents: state.documents}, warnings
}

// DiscoverInterface produces a self-contained interface artifact from admitted origins.
// It fetches admitted roots, scripts, specs, and bounded same-origin redirects.
// Fetched resources may overlap candidates; candidates are not probed for verification or sent to assessment.
func (c *APICollector) DiscoverInterface(parent context.Context, input InterfaceDiscoveryInput, reporter CapabilityReporter) (model.InterfaceArtifact, error) {
	started := time.Now()
	artifact := model.InterfaceArtifact{Meta: newArtifactMeta(model.CapabilityInterfaces, "interface_artifact", started), Origins: append(model.WebOriginSet(nil), input.Origins...)}
	if input.Source != nil && artifactUsable(input.Source.Meta.Status) {
		artifact.Meta.Inputs = []model.ArtifactRef{input.Source.Meta.Ref()}
		if len(artifact.Origins) == 0 {
			artifact.Origins = webOriginsFromService(input.Source, nil)
		}
	}
	if input.AssetSource != nil && artifactUsable(input.AssetSource.Meta.Status) {
		artifact.Meta.Inputs = append(artifact.Meta.Inputs, input.AssetSource.Meta.Ref())
	}
	if len(artifact.Origins) == 0 {
		finishArtifact(&artifact.Meta, time.Now(), 0, ErrMissingArtifact)
		artifact.Finalize()
		return artifact, ErrMissingArtifact
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	state := &apiCollectState{collector: c, req: ScanRequest{Target: input.Scope.Root, Mode: ScanModeActive, AllowPublic: input.Scope.AllowPublic}, allowed: make(map[string]bool), snapshots: make(map[string]apiSnapshot), warnings: make(map[string]ScanWarning)}
	for _, admitted := range artifact.Origins {
		u, err := url.Parse(admitted.URL)
		if err != nil || u.Scheme == "" || u.Host == "" || len(state.origins) >= maxAPIOrigins {
			continue
		}
		u.Path, u.RawPath, u.RawQuery, u.Fragment = "/", "", "", ""
		state.origins = append(state.origins, apiOrigin{url: u, root: admitted.Source == "service" || admitted.Source == "root" || admitted.Source == "origin", explicit: admitted.Explicit})
		state.allowed[originKey(u)] = true
	}
	for _, origin := range state.origins {
		if ctx.Err() != nil {
			break
		}
		if err := state.admitHost(ctx, origin.url.Hostname()); err != nil {
			state.warn("origin_rejected", err.Error())
			continue
		}
		reportCapability(reporter, "interface-discovery", "info", "HTML/JavaScript/OpenAPI 근거 수집 중")
		state.crawlOrigin(ctx, origin)
	}
	state.discoverFallbackDocuments(ctx)
	artifact.Documents = append([]model.APIDocument(nil), state.documents...)
	artifact.Endpoints = mergeAPIEndpoints(state.candidates)
	artifact.Unresolved = append([]model.APIUnresolvedExpression(nil), state.unresolved...)
	for _, warning := range state.warnings {
		artifact.Meta.Warnings = append(artifact.Meta.Warnings, warning.Message)
	}
	finishArtifact(&artifact.Meta, time.Now(), len(artifact.Meta.Warnings), ctx.Err())
	artifact.Finalize()
	return artifact, ctx.Err()
}

func buildAPIOrigins(target string, asset model.Asset, explicit []string) []apiOrigin {
	var out []apiOrigin
	seen := make(map[string]bool)
	add := func(raw string, root, explicit bool) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || len(out) >= maxAPIOrigins {
			return
		}
		u.Path, u.RawPath, u.RawQuery, u.Fragment = "/", "", "", ""
		key := originKey(u)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, apiOrigin{url: u, root: root, explicit: explicit})
	}
	for _, raw := range explicit {
		add(raw, false, true)
	}
	hostIPs := make(map[string]map[string]bool)
	rootIPs := make(map[string]bool)
	if ip := net.ParseIP(target); ip != nil {
		rootIPs[ip.String()] = true
	}
	for _, record := range asset.DNSRecords {
		if strings.EqualFold(record.Type, "A") || strings.EqualFold(record.Type, "AAAA") {
			if ip := net.ParseIP(strings.TrimSpace(record.Value)); ip != nil {
				rootIPs[ip.String()] = true
			}
		}
	}
	hostIPs[target] = rootIPs
	for _, sub := range asset.Subdomains {
		ips := make(map[string]bool)
		for _, rawIP := range sub.IPs {
			if ip := net.ParseIP(rawIP); ip != nil {
				ips[ip.String()] = true
			}
		}
		hostIPs[strings.ToLower(strings.TrimSuffix(sub.Name, "."))] = ips
	}
	addPorts := func(host string, root bool) {
		ips := hostIPs[host]
		for _, port := range asset.Ports {
			portTarget := port.Target
			if ip := net.ParseIP(port.Target); ip != nil {
				portTarget = ip.String()
			}
			if !(ips[portTarget] || strings.EqualFold(port.Target, host)) || !isHTTPService(port) {
				continue
			}
			scheme := "http"
			if isHTTPSService(port) {
				scheme = "https"
			}
			hostPort := host
			if strings.Contains(host, ":") {
				hostPort = "[" + host + "]"
			}
			if !((scheme == "http" && port.Number == 80) || (scheme == "https" && port.Number == 443)) {
				hostPort = net.JoinHostPort(host, strconv.Itoa(port.Number))
			}
			add(scheme+"://"+hostPort+"/", root, false)
		}
	}
	addPorts(target, true)
	if net.ParseIP(target) == nil {
		for _, sub := range asset.Subdomains {
			addPorts(strings.ToLower(strings.TrimSuffix(sub.Name, ".")), false)
		}
	}
	return out
}

func webOriginsFromService(service *model.ServiceArtifact, explicit []string) model.WebOriginSet {
	seen := make(map[string]bool)
	var origins model.WebOriginSet
	add := func(raw, source string, isExplicit bool) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return
		}
		u.Path, u.RawPath, u.RawQuery, u.Fragment = "/", "", "", ""
		key := originKey(u)
		if seen[key] || len(origins) >= maxAPIOrigins {
			return
		}
		seen[key] = true
		origins = append(origins, model.WebOrigin{URL: u.String(), Source: source, Explicit: isExplicit})
	}
	for _, raw := range explicit {
		add(raw, "explicit", true)
	}
	if service != nil {
		for _, port := range service.Inventory {
			if !isHTTPService(port) {
				continue
			}
			scheme := "http"
			if isHTTPSService(port) {
				scheme = "https"
			}
			host := port.Target
			if strings.Contains(host, ":") {
				host = "[" + strings.Trim(host, "[]") + "]"
			}
			if !((scheme == "http" && port.Number == 80) || (scheme == "https" && port.Number == 443)) {
				host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port.Number))
			}
			add(scheme+"://"+host+"/", "service", false)
		}
	}
	sort.Slice(origins, func(i, j int) bool { return origins[i].URL < origins[j].URL })
	return origins
}

func isHTTPService(port model.Port) bool {
	service := strings.ToLower(port.Service)
	return strings.Contains(service, "http") || port.Number == 80 || port.Number == 443 || port.Number == 8000 || port.Number == 8080 || port.Number == 8443 || port.Number == 8888
}

func isHTTPSService(port model.Port) bool {
	service := strings.ToLower(port.Service)
	return strings.Contains(service, "https") || strings.Contains(service, "ssl") || port.Number == 443 || port.Number == 8443
}

func (s *apiCollectState) crawlOrigin(ctx context.Context, origin apiOrigin) {
	queue := []apiQueueItem{{url: origin.url.String(), depth: 0}}
	seen := make(map[string]bool)
	seenScripts := make(map[string]bool)
	for len(queue) > 0 && s.htmlPages < maxAPIHTMLPages && s.rawURLs < maxAPIRawURLs {
		item := queue[0]
		queue = queue[1:]
		canonical, err := canonicalAPIURL(item.url)
		if err != nil || seen[canonical] || item.depth > 2 {
			continue
		}
		seen[canonical] = true
		s.htmlPages++
		body, responseURL, status, contentType, err := s.get(ctx, item.url, 1<<20)
		if err != nil {
			s.warn("html_fetch_failed", "HTML 수집 일부가 실패했습니다")
			continue
		}
		if status < 200 || status >= 400 || !isHTMLContentType(contentType) {
			continue
		}
		_, scripts, inline, docs, err := parseHTMLAPI(body, responseURL)
		if err != nil {
			s.warn("html_parse_failed", "HTML 파싱 일부가 실패했습니다")
			continue
		}
		for _, raw := range docs {
			s.fetchDocument(ctx, raw, "html")
		}
		for _, code := range inline {
			s.extractJS(responseURL, code, "inline_js")
		}
		for _, raw := range scripts {
			if s.scripts >= maxAPIScripts || seenScripts[raw] || !sameOriginString(raw, origin.url.String()) {
				if s.scripts >= maxAPIScripts {
					s.warn("api_script_cap", "JavaScript 수집 상한에 도달했습니다")
				}
				continue
			}
			seenScripts[raw] = true
			s.scripts++
			js, finalURL, jsStatus, jsType, fetchErr := s.get(ctx, raw, 2<<20)
			if fetchErr != nil || jsStatus < 200 || jsStatus >= 400 || !isJSContentType(jsType) {
				s.warn("js_fetch_failed", "JavaScript 수집 일부가 실패했습니다")
				continue
			}
			s.extractJS(finalURL, string(js), "javascript")
		}
	}
	if len(queue) > 0 {
		if s.htmlPages >= maxAPIHTMLPages {
			s.warn("api_html_cap", "HTML 페이지 수집 상한에 도달했습니다")
		}
		if s.rawURLs >= maxAPIRawURLs {
			s.warn("api_url_queue_cap", "HTML URL 대기열 상한에 도달했습니다")
		}
	}
}

func parseHTMLAPI(body []byte, documentURL string) (links, scripts, inline, docs []string, err error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	page, _ := url.Parse(documentURL)
	base := page
	baseChosen := false
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			switch strings.ToLower(node.Data) {
			case "base":
				if !baseChosen {
					if raw, ok := htmlAttr(node, "href"); ok {
						if candidate := resolveReference(page, raw); candidate != "" && sameOriginURL(candidate, page) {
							base, _ = url.Parse(candidate)
							baseChosen = true
						}
					}
				}
			case "a", "link":
				if raw, ok := htmlAttr(node, "href"); ok {
					if resolved := resolveReference(base, raw); resolved != "" && sameOriginURL(resolved, page) {
						links = append(links, resolved)
						if looksLikeSpec(raw) {
							docs = append(docs, resolved)
						}
					}
				}
			case "script":
				if raw, ok := htmlAttr(node, "src"); ok {
					if resolved := resolveReference(base, raw); resolved != "" && sameOriginURL(resolved, page) {
						scripts = append(scripts, resolved)
					}
				} else if node.FirstChild != nil {
					var text strings.Builder
					for child := node.FirstChild; child != nil; child = child.NextSibling {
						if child.Type == html.TextNode {
							text.WriteString(child.Data)
						}
					}
					inline = append(inline, text.String())
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	for _, match := range specURLPattern.FindAllStringSubmatch(string(body), -1) {
		if resolved := resolveReference(base, html.UnescapeString(match[1])); resolved != "" && sameOriginURL(resolved, page) {
			docs = append(docs, resolved)
		}
	}
	docs = append(docs, swaggerConfigURLs(string(body), base)...)
	return uniqueStrings(links), uniqueStrings(scripts), inline, uniqueStrings(docs), nil
}

func htmlAttr(node *html.Node, key string) (string, bool) {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, key) {
			return strings.TrimSpace(attr.Val), true
		}
	}
	return "", false
}

func (s *apiCollectState) extractJS(documentURL, source, sourceKind string) {
	if len(source) > 2<<20 {
		s.warn("js_too_large", "JavaScript 크기 상한을 초과했습니다")
		return
	}
	add := func(raw, method, locator, confidence string) {
		raw, ok := decodeJSURL(raw)
		if !ok {
			return
		}
		if strings.ContainsAny(raw, "{}$`") {
			s.addUnresolved(raw, method, documentURL, locator)
			return
		}
		base, _ := url.Parse(documentURL)
		resolved := resolveReference(base, raw)
		if resolved == "" || !s.allowed[originKeyString(resolved)] {
			return
		}
		if locator == "string" {
			canonical, _ := canonicalAPIURL(resolved)
			for _, candidate := range s.candidates {
				existing, _ := canonicalAPIURL(candidate.url)
				if existing == canonical {
					return
				}
			}
		}
		s.addCandidate(apiCandidate{url: resolved, method: method, source: sourceKind, verification: "candidate", confidence: confidence, evidence: newAPIEvidence(sourceKind, documentURL, locator, raw)})
	}
	for _, match := range jsFetchPattern.FindAllStringSubmatch(source, -1) {
		method := http.MethodGet
		if match[2] != "" {
			if methodMatch := jsMethodPattern.FindStringSubmatch(match[2]); len(methodMatch) == 2 {
				method = strings.ToUpper(methodMatch[1])
			} else if strings.Contains(strings.ToLower(match[2]), "method") {
				method = "UNKNOWN"
			}
		}
		add(match[1], method, "fetch", "high")
	}
	for _, match := range jsDynamicFetchPattern.FindAllStringSubmatch(source, -1) {
		method := "UNKNOWN"
		if len(match) > 2 && match[2] != "" {
			if methodMatch := jsMethodPattern.FindStringSubmatch(match[2]); len(methodMatch) == 2 {
				method = strings.ToUpper(methodMatch[1])
			}
		}
		s.addUnresolved(strings.TrimSpace(match[1]), method, documentURL, "fetch")
	}
	for _, match := range jsAxiosPattern.FindAllStringSubmatch(source, -1) {
		method := strings.ToUpper(match[1])
		if method == "" {
			method = "UNKNOWN"
		}
		add(match[2], method, "axios", "high")
	}
	for _, match := range jsAxiosConfigPattern.FindAllStringSubmatch(source, -1) {
		urlMatch := jsURLPropertyPattern.FindStringSubmatch(match[1])
		if len(urlMatch) == 0 {
			continue
		}
		method := "UNKNOWN"
		if methodMatch := jsMethodPattern.FindStringSubmatch(match[1]); len(methodMatch) == 2 {
			method = strings.ToUpper(methodMatch[1])
		}
		if urlMatch[1] != "" {
			add(urlMatch[1], method, "axios.config", "high")
		} else {
			s.addUnresolved(urlMatch[2], method, documentURL, "axios.config")
		}
	}
	for _, match := range jsXHRPattern.FindAllStringSubmatch(source, -1) {
		add(match[2], strings.ToUpper(match[1]), "XMLHttpRequest.open", "high")
	}
	for _, match := range jsCallPattern.FindAllStringSubmatch(source, -1) {
		expression := strings.TrimSpace(match[2])
		if len(expression) > 1 && (expression[0] == '\'' || expression[0] == '"') {
			continue
		}
		if strings.HasPrefix(expression, "{") {
			continue
		}
		method := "UNKNOWN"
		name := strings.ToLower(match[1])
		if name == "fetch" {
			continue
		}
		if dot := strings.LastIndex(name, "."); dot >= 0 && name[dot+1:] != "request" {
			method = strings.ToUpper(name[dot+1:])
		}
		s.addUnresolved(expression, method, documentURL, match[1])
	}
	for _, match := range jsXHRCallPattern.FindAllStringSubmatch(source, -1) {
		method := strings.Trim(strings.TrimSpace(match[1]), `"'`)
		if method == "" || strings.ContainsAny(method, "{}$`()") {
			method = "UNKNOWN"
		} else {
			method = strings.ToUpper(method)
		}
		expression := strings.TrimSpace(match[2])
		if len(expression) > 1 && (expression[0] == '\'' || expression[0] == '"') {
			continue
		}
		s.addUnresolved(expression, method, documentURL, "XMLHttpRequest.open")
	}
	for _, match := range jsURLPattern.FindAllStringSubmatch(source, -1) {
		add(match[1], "UNKNOWN", "string", "low")
	}
	for _, match := range specURLPattern.FindAllStringSubmatch(source, -1) {
		base, _ := url.Parse(documentURL)
		if resolved := resolveReference(base, match[1]); resolved != "" {
			// 문서는 crawl 단계와 별도로 안전한 GET 경로에서 수집된다.
			s.addDocumentCandidate(resolved, sourceKind)
		}
	}
	base, _ := url.Parse(documentURL)
	for _, resolved := range swaggerConfigURLs(source, base) {
		s.addDocumentCandidate(resolved, sourceKind)
	}
}

func (s *apiCollectState) addUnresolved(expression, method, documentURL, locator string) {
	if len(s.unresolved) >= maxAPIEndpoints || expression == "" {
		return
	}
	resolution := "dynamic"
	if strings.Contains(expression, "${") || strings.ContainsAny(expression, "{}") {
		resolution = "templated"
	}
	expression = truncateAPIText(redactAPIValue(expression))
	if method == "" {
		method = "UNKNOWN"
	}
	item := model.APIUnresolvedExpression{Resolution: resolution, Expression: expression, DocumentURL: redactAPIURL(documentURL), Locator: truncateAPIText(locator), Method: strings.ToUpper(method)}
	for _, existing := range s.unresolved {
		if existing == item {
			return
		}
	}
	s.unresolved = append(s.unresolved, item)
}

func swaggerConfigURLs(source string, base *url.URL) []string {
	var out []string
	for _, location := range swaggerBlockPattern.FindAllStringIndex(source, -1) {
		block, ok := jsCallBody(source, location[1])
		if !ok {
			continue
		}
		for _, match := range swaggerURLPattern.FindAllStringSubmatch(block, -1) {
			if resolved := resolveReference(base, match[1]); resolved != "" && sameOriginURL(resolved, base) {
				out = append(out, resolved)
			}
		}
	}
	for _, match := range redocURLPattern.FindAllStringSubmatch(source, -1) {
		if resolved := resolveReference(base, match[1]); resolved != "" && sameOriginURL(resolved, base) {
			out = append(out, resolved)
		}
	}
	return uniqueStrings(out)
}

func jsCallBody(source string, start int) (string, bool) {
	depth := 1
	var quote byte
	escaped := false
	for i := start; i < len(source); i++ {
		character := source[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if character == '\\' {
				escaped = true
				continue
			}
			if character == quote {
				quote = 0
			}
			continue
		}
		switch character {
		case '\'', '"', '`':
			quote = character
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return source[start:i], true
			}
		}
	}
	return "", false
}

func decodeJSURL(raw string) (string, bool) {
	if !strings.Contains(raw, `\`) {
		return raw, true
	}
	raw = strings.ReplaceAll(raw, `\/`, "/")
	decoded, err := strconv.Unquote(`"` + strings.ReplaceAll(raw, `"`, `\"`) + `"`)
	if err != nil {
		return "", false
	}
	return decoded, true
}

func (s *apiCollectState) addDocumentCandidate(raw, source string) {
	if s.docs+len(s.pendingDocuments) >= maxAPIDocuments || !s.allowed[originKeyString(raw)] {
		if s.docs+len(s.pendingDocuments) >= maxAPIDocuments {
			s.warn("openapi_document_cap", "OpenAPI 문서 수집 상한에 도달했습니다")
		}
		return
	}
	redacted := redactAPIURL(raw)
	for _, document := range s.documents {
		if document.URL == redacted {
			return
		}
	}
	for _, pending := range s.pendingDocuments {
		if redactAPIURL(pending.url) == redacted {
			return
		}
	}
	// JS 파서에는 context가 없으므로 원본 URL은 내부 후보에만 두고 결과에는 query 값을 노출하지 않는다.
	s.pendingDocuments = append(s.pendingDocuments, apiDocumentCandidate{url: raw, source: source})
}

func (s *apiCollectState) discoverFallbackDocuments(ctx context.Context) {
	// JS 설정에서 발견한 pending 문서를 evidence-first로 가져온다.
	pending := s.pendingDocuments
	s.pendingDocuments = nil
	for _, document := range pending {
		if ctx.Err() != nil {
			return
		}
		s.fetchDocument(ctx, document.url, document.source)
	}
	for _, origin := range s.origins {
		if ctx.Err() != nil {
			return
		}
		if !origin.root || s.fallback >= 6 || s.docs >= maxAPIDocuments {
			continue
		}
		for _, specPath := range []string{"/openapi.json", "/swagger.json", "/v3/api-docs"} {
			if s.fallback >= 6 {
				break
			}
			u := *origin.url
			u.Path = specPath
			s.fallback++
			s.fetchDocument(ctx, u.String(), "fallback")
		}
	}
}

func (s *apiCollectState) fetchDocument(ctx context.Context, raw, source string) {
	if s.docs >= maxAPIDocuments || !s.allowed[originKeyString(raw)] {
		if s.docs >= maxAPIDocuments {
			s.warn("openapi_document_cap", "OpenAPI 문서 수집 상한에 도달했습니다")
		}
		return
	}
	for _, existing := range s.documents {
		if existing.URL == redactAPIURL(raw) {
			return
		}
	}
	s.docs++
	body, finalURL, status, contentType, err := s.get(ctx, raw, 4<<20)
	format := documentFormat(finalURL, contentType)
	doc := model.APIDocument{URL: redactAPIURL(finalURL), Source: source, Format: format, StatusCode: status, ContentType: contentType}
	if err != nil {
		if source == "fallback" {
			return
		}
		doc.URL = redactAPIURL(raw)
		doc.ParseStatus = "fetch_failed"
		s.warn("openapi_fetch_failed", "OpenAPI 문서 수집 일부가 실패했습니다")
	} else if status < 200 || status >= 300 {
		if source == "fallback" {
			return
		}
		doc.ParseStatus = "http_error"
	} else if format == "yaml" {
		doc.ParseStatus = "unsupported_yaml"
		s.warn("openapi_yaml_unsupported", "YAML OpenAPI 문서는 기록만 하고 파싱하지 않습니다")
	} else if !isJSONContentType(contentType) {
		s.warn("openapi_mime_unsupported", "OpenAPI 문서의 Content-Type을 지원하지 않습니다")
		if source == "fallback" {
			return
		}
		doc.ParseStatus = "unsupported_content_type"
	} else {
		version, candidates, parseErr := parseOpenAPI(body, finalURL, s.allowed)
		doc.Version = version
		if parseErr != nil {
			doc.ParseStatus = "invalid"
			s.warn("openapi_parse_failed", "OpenAPI JSON 파싱 일부가 실패했습니다")
		} else {
			doc.ParseStatus = "parsed"
			for _, candidate := range candidates {
				if hasAPIPlaceholder(candidate.url) {
					s.addUnresolved(candidate.url, candidate.method, finalURL, candidate.evidence.Locator)
				} else {
					s.addCandidate(candidate)
				}
			}
		}
	}
	s.documents = append(s.documents, doc)
}

func parseOpenAPI(body []byte, documentURL string, allowed map[string]bool) (string, []apiCandidate, error) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return "", nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", nil, errors.New("OpenAPI JSON 뒤에 추가 데이터가 있습니다")
	}
	version, _ := root["openapi"].(string)
	validVersion := strings.HasPrefix(version, "3.0.") || strings.HasPrefix(version, "3.1.")
	if version == "" {
		version, _ = root["swagger"].(string)
		validVersion = strings.HasPrefix(version, "2.")
	}
	if version == "" || !validVersion {
		return "", nil, errors.New("OpenAPI 버전이 없습니다")
	}
	document, _ := url.Parse(documentURL)
	defaultBase := *document
	defaultBase.Path, defaultBase.RawPath, defaultBase.RawQuery, defaultBase.Fragment = "/", "", "", ""
	bases := []*url.URL{&defaultBase}
	if strings.HasPrefix(version, "2.") {
		host, _ := root["host"].(string)
		basePath, _ := root["basePath"].(string)
		if host != "" {
			schemes := []string{document.Scheme}
			if rawSchemes, ok := root["schemes"].([]any); ok && len(rawSchemes) > 0 {
				schemes = nil
				for _, rawScheme := range rawSchemes {
					scheme, _ := rawScheme.(string)
					if scheme == "http" || scheme == "https" {
						schemes = append(schemes, scheme)
					}
				}
			}
			bases = nil
			for _, scheme := range schemes {
				if parsed, err := url.Parse(scheme + "://" + host + "/" + strings.TrimPrefix(basePath, "/")); err == nil {
					bases = append(bases, parsed)
				}
			}
		} else {
			base := defaultBase
			base.Path = "/" + strings.TrimPrefix(basePath, "/")
			bases = []*url.URL{&base}
		}
	} else if servers, ok := root["servers"].([]any); ok && len(servers) > 0 {
		bases = nil
		for _, rawServer := range servers {
			server, _ := rawServer.(map[string]any)
			rawURL, _ := server["url"].(string)
			if strings.ContainsAny(rawURL, "{}") {
				continue
			}
			if resolved := resolveReference(document, rawURL); resolved != "" {
				if parsed, err := url.Parse(resolved); err == nil {
					bases = append(bases, parsed)
				}
			}
		}
	}
	paths, ok := root["paths"].(map[string]any)
	if !ok {
		return version, nil, errors.New("OpenAPI paths가 없습니다")
	}
	var out []apiCandidate
	methods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "options": true, "trace": true}
	pathNames := make([]string, 0, len(paths))
	for endpointPath := range paths {
		pathNames = append(pathNames, endpointPath)
	}
	sort.Strings(pathNames)
	for _, endpointPath := range pathNames {
		rawPath := paths[endpointPath]
		operations, _ := rawPath.(map[string]any)
		methodNames := make([]string, 0, len(operations))
		for method := range operations {
			methodNames = append(methodNames, method)
		}
		sort.Strings(methodNames)
		for _, method := range methodNames {
			method = strings.ToLower(method)
			if !methods[method] {
				continue
			}
			for _, base := range bases {
				joined := *base
				joined.Path = strings.TrimSuffix(base.Path, "/") + "/" + strings.TrimPrefix(endpointPath, "/")
				joined.RawPath = ""
				candidateURL := joined.String()
				if candidateURL == "" || !allowed[originKeyString(candidateURL)] {
					continue
				}
				out = append(out, apiCandidate{url: candidateURL, method: strings.ToUpper(method), source: "openapi", verification: "documented", confidence: "high", evidence: newAPIEvidence("openapi_path", documentURL, "paths."+endpointPath+"."+method, endpointPath)})
			}
		}
	}
	return version, out, nil
}

func (s *apiCollectState) get(ctx context.Context, raw string, limit int64) ([]byte, string, int, string, error) {
	if s.requests >= maxAPIRequests || s.bytes >= maxAPIAggregate {
		if s.requests >= maxAPIRequests {
			s.warn("api_request_cap", "API 탐색 요청 상한에 도달했습니다")
		} else {
			s.warn("api_response_bytes_cap", "API 탐색 응답 바이트 상한에 도달했습니다")
		}
		return nil, raw, 0, "", errors.New("API discovery request limit reached")
	}
	current := raw
	visited := make(map[string]bool)
	for redirects := 0; redirects <= 3; redirects++ {
		if s.requests >= maxAPIRequests || s.bytes >= maxAPIAggregate {
			if s.requests >= maxAPIRequests {
				s.warn("api_request_cap", "API 탐색 요청 상한에 도달했습니다")
			} else {
				s.warn("api_response_bytes_cap", "API 탐색 응답 바이트 상한에 도달했습니다")
			}
			return nil, current, 0, "", errors.New("API discovery request limit reached")
		}
		u, err := validateDiscoveryURL(current)
		if err != nil || !s.allowed[originKey(u)] {
			return nil, current, 0, "", errors.New("URL scope rejected")
		}
		canonical, _ := canonicalAPIURL(current)
		if visited[canonical] {
			return nil, current, 0, "", errors.New("redirect loop")
		}
		visited[canonical] = true
		ips, err := s.resolveRequestHost(ctx, u.Hostname())
		if err != nil {
			return nil, current, 0, "", err
		}
		pinned := ips[0].String()
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if s.collector.tls != nil {
			tlsConfig = s.collector.tls.Clone()
			if tlsConfig.MinVersion == 0 {
				tlsConfig.MinVersion = tls.VersionTLS12
			}
		}
		tlsConfig.ServerName = u.Hostname()
		transport := &http.Transport{
			Proxy:                 nil,
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			TLSClientConfig:       tlsConfig,
			DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				return s.collector.dialer.DialContext(dialCtx, network, net.JoinHostPort(pinned, effectivePort(u)))
			},
		}
		client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, current, 0, "", err
		}
		req.Header.Set("User-Agent", "recon-api-discovery/1.0")
		s.requests++
		resp, err := client.Do(req)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, current, 0, "", err
		}
		contentType := normalizedContentType(resp.Header.Get("Content-Type"))
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			drainLimit := int64(4 << 10)
			if remaining := int64(maxAPIAggregate) - s.bytes; remaining < drainLimit {
				drainLimit = remaining
			}
			drained, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, drainLimit))
			s.bytes += drained
			resp.Body.Close()
			transport.CloseIdleConnections()
			if drainErr != nil {
				return nil, current, resp.StatusCode, contentType, drainErr
			}
			if s.bytes >= maxAPIAggregate {
				s.warn("api_response_bytes_cap", "API 탐색 응답 바이트 상한에 도달했습니다")
				return nil, current, resp.StatusCode, contentType, errors.New("aggregate response body limit exceeded")
			}
			location := resp.Header.Get("Location")
			if location == "" || redirects == 3 {
				return nil, current, resp.StatusCode, contentType, errors.New("invalid redirect")
			}
			next := resolveReference(u, location)
			if next == "" || originKeyString(next) != originKey(u) {
				return nil, current, resp.StatusCode, contentType, errors.New("cross-scope redirect")
			}
			current = next
			continue
		}
		remainingAggregate := int64(maxAPIAggregate) - s.bytes
		readLimit := limit + 1
		if remainingAggregate < readLimit {
			readLimit = remainingAggregate
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, readLimit))
		resp.Body.Close()
		transport.CloseIdleConnections()
		s.bytes += int64(len(body))
		if readErr != nil {
			return nil, current, resp.StatusCode, contentType, readErr
		}
		if int64(len(body)) > limit {
			return nil, current, resp.StatusCode, contentType, errors.New("response body limit exceeded")
		}
		if int64(len(body)) == remainingAggregate && (resp.ContentLength < 0 || resp.ContentLength > int64(len(body))) {
			s.warn("api_response_bytes_cap", "API 탐색 응답 바이트 상한에 도달했습니다")
			return nil, current, resp.StatusCode, contentType, errors.New("aggregate response body limit exceeded")
		}
		return body, current, resp.StatusCode, contentType, nil
	}
	return nil, current, 0, "", errors.New("redirect limit reached")
}

func (s *apiCollectState) admitHost(ctx context.Context, host string) error {
	host = strings.ToLower(host)
	if _, exists := s.snapshots[host]; exists {
		return nil
	}
	addresses, err := s.collector.resolver.LookupHost(ctx, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("호스트 %s DNS 확인 실패", host)
	}
	snapshot, err := classifyAPIAddresses(addresses, s.req.AllowPublic)
	if err != nil {
		return fmt.Errorf("호스트 %s 거부: %w", host, err)
	}
	s.snapshots[host] = snapshot
	return nil
}

func (s *apiCollectState) resolveRequestHost(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.ToLower(host)
	if err := s.admitHost(ctx, host); err != nil {
		return nil, err
	}
	addresses, err := s.collector.resolver.LookupHost(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, errors.New("request DNS lookup failed")
	}
	current, err := classifyAPIAddresses(addresses, s.req.AllowPublic)
	if err != nil {
		return nil, err
	}
	if current.class != s.snapshots[host].class {
		return nil, errors.New("DNS address class changed")
	}
	return current.ips, nil
}

func classifyAPIAddresses(addresses []string, allowPublic bool) (apiSnapshot, error) {
	classes := make(map[string]bool)
	var ips []net.IP
	seen := make(map[string]bool)
	for _, raw := range addresses {
		ip := net.ParseIP(raw)
		if ip == nil || rejectedDiscoveryIP(ip) {
			return apiSnapshot{}, errors.New("DNS가 허용되지 않은 주소를 반환했습니다")
		}
		class := "private"
		if ip.IsLoopback() {
			class = "loopback"
		} else if !ip.IsPrivate() {
			class = "public"
		}
		classes[class] = true
		if !seen[ip.String()] {
			seen[ip.String()] = true
			ips = append(ips, ip)
		}
	}
	if len(classes) != 1 {
		return apiSnapshot{}, errors.New("DNS가 서로 다른 주소 클래스를 함께 반환했습니다")
	}
	class := ""
	for value := range classes {
		class = value
	}
	if class == "public" && !allowPublic {
		return apiSnapshot{}, errors.New("공인 IP에는 allow_public이 필요합니다")
	}
	sort.Slice(ips, func(i, j int) bool { return bytes.Compare(ips[i], ips[j]) < 0 })
	return apiSnapshot{class: class, ips: ips}, nil
}

func rejectedDiscoveryIP(ip net.IP) bool {
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsLinkLocalUnicast() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() {
		return false
	}
	if !addr.IsGlobalUnicast() {
		return true
	}
	prefixes := rejectedIPv4Prefixes
	if addr.Is6() {
		if !globalIPv6Prefix.Contains(addr) {
			return true
		}
		prefixes = rejectedIPv6Prefixes
	}
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func validateDiscoveryURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maxAPIURLLength || strings.TrimSpace(raw) != raw {
		return nil, errors.New("invalid URL length")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid discovery URL")
	}
	if _, err := normalizeTarget(strings.ToLower(u.Hostname())); err != nil {
		return nil, err
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid URL port")
		}
	}
	return u, nil
}

func canonicalAPIURL(raw string) (string, error) {
	u, err := validateDiscoveryURL(raw)
	if err != nil {
		return "", err
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	u.RawQuery, u.Fragment = "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func mergeAPIEndpoints(candidates []apiCandidate) []model.APIEndpoint {
	byKey := make(map[string]*model.APIEndpoint)
	for _, candidate := range candidates {
		canonical, err := canonicalAPIURL(candidate.url)
		method := strings.ToUpper(candidate.method)
		if method == "" {
			method = "UNKNOWN"
		}
		key := canonical + "\x00" + method
		if err != nil || len(byKey) >= maxAPIEndpoints && byKey[key] == nil {
			continue
		}
		u, _ := url.Parse(canonical)
		endpoint := byKey[key]
		if endpoint == nil {
			endpoint = &model.APIEndpoint{URL: canonical, Path: u.EscapedPath(), Method: method, Verification: candidate.verification, Confidence: candidate.confidence}
			byKey[key] = endpoint
		}
		source := candidate.source
		if !containsString(endpoint.Sources, source) {
			endpoint.Sources = append(endpoint.Sources, source)
		}
		if len(endpoint.Evidence) < maxAPIEvidence && !containsAPIEvidence(endpoint.Evidence, candidate.evidence) {
			endpoint.Evidence = append(endpoint.Evidence, candidate.evidence)
		}
		if verificationRank(candidate.verification) > verificationRank(endpoint.Verification) {
			endpoint.Verification = candidate.verification
		}
		if confidenceRank(candidate.confidence) > confidenceRank(endpoint.Confidence) {
			endpoint.Confidence = candidate.confidence
		}
	}
	out := make([]model.APIEndpoint, 0, len(byKey))
	for _, endpoint := range byKey {
		sort.Strings(endpoint.Sources)
		out = append(out, *endpoint)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].URL == out[j].URL {
			return out[i].Method < out[j].Method
		}
		return out[i].URL < out[j].URL
	})
	return out
}

func (s *apiCollectState) addCandidate(candidate apiCandidate) {
	if len(s.candidates) >= maxAPIEndpoints*2 || len(candidate.url) > maxAPIURLLength {
		if len(s.candidates) >= maxAPIEndpoints*2 {
			s.warn("api_endpoint_cap", "API 엔드포인트 후보 상한에 도달했습니다")
		} else {
			s.warn("api_url_too_long", "API URL 길이 상한을 초과한 후보를 제외했습니다")
		}
		return
	}
	s.candidates = append(s.candidates, candidate)
}

func (s *apiCollectState) warn(code, message string) {
	if _, exists := s.warnings[code]; !exists {
		s.warnings[code] = ScanWarning{Code: code, Message: message}
	}
}

func newAPIEvidence(kind, documentURL, locator, value string) model.APIEvidence {
	return model.APIEvidence{Kind: truncateAPIText(kind), DocumentURL: redactAPIURL(documentURL), Locator: truncateAPIText(locator), ObservedValue: truncateAPIText(redactAPIValue(value))}
}

func redactAPIURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return truncateAPIText(raw)
	}
	if u.RawQuery != "" {
		query := u.Query()
		for key := range query {
			query.Set(key, "REDACTED")
		}
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func redactAPIValue(value string) string {
	if u, err := url.Parse(value); err == nil && u.RawQuery != "" {
		return redactAPIURL(value)
	}
	return value
}

func truncateAPIText(value string) string {
	if len(value) <= maxAPIEvidenceText {
		return value
	}
	return value[:maxAPIEvidenceText]
}

func resolveReference(base *url.URL, raw string) string {
	if base == nil || raw == "" || len(raw) > maxAPIURLLength || strings.HasPrefix(raw, "//") {
		return ""
	}
	reference, err := url.Parse(raw)
	if err != nil || reference.Opaque != "" || reference.User != nil || reference.Fragment != "" {
		return ""
	}
	resolved := base.ResolveReference(reference)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	return resolved.String()
}

func originKeyString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return originKey(u)
}

func originKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + effectivePort(u)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func sameOriginURL(raw string, base *url.URL) bool { return originKeyString(raw) == originKey(base) }
func sameOriginString(left, right string) bool {
	return originKeyString(left) == originKeyString(right)
}

func normalizedContentType(raw string) string {
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return truncateAPIText(strings.ToLower(strings.TrimSpace(strings.Split(raw, ";")[0])))
	}
	return truncateAPIText(strings.ToLower(mediaType))
}

func isHTMLContentType(value string) bool {
	return value == "text/html" || value == "application/xhtml+xml"
}
func isJSContentType(value string) bool {
	return value == "application/javascript" || value == "text/javascript" || value == "application/x-javascript" || strings.HasSuffix(value, "+javascript")
}
func isJSONContentType(value string) bool {
	return value == "application/json" || strings.HasSuffix(value, "+json")
}

func documentFormat(raw, contentType string) string {
	lower := strings.ToLower(raw)
	if strings.Contains(contentType, "yaml") || strings.HasSuffix(strings.Split(lower, "?")[0], ".yaml") || strings.HasSuffix(strings.Split(lower, "?")[0], ".yml") {
		return "yaml"
	}
	if isJSONContentType(contentType) || strings.HasSuffix(strings.Split(lower, "?")[0], ".json") || strings.HasSuffix(strings.Split(lower, "?")[0], "/api-docs") {
		return "json"
	}
	return "unknown"
}

func looksLikeSpec(raw string) bool {
	lower := strings.ToLower(raw)
	return strings.Contains(lower, "openapi") || strings.Contains(lower, "swagger") || strings.Contains(lower, "api-docs")
}

func hasAPIPlaceholder(raw string) bool {
	if strings.ContainsAny(raw, "{}$`") {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && strings.ContainsAny(u.Path, "{}$`")
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func containsAPIEvidence(values []model.APIEvidence, value model.APIEvidence) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

func verificationRank(value string) int {
	return map[string]int{"candidate": 1, "documented": 2}[value]
}
func confidenceRank(value string) int { return map[string]int{"low": 1, "medium": 2, "high": 3}[value] }
