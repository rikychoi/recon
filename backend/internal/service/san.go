package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// hostLookuper는 SAN 수집 전에 루트 도메인을 IP로 해석하는 최소 인터페이스이다.
type hostLookuper interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// TLSSANCollector는 루트 도메인의 현재 TLS 인증서에서 DNS SAN을 수집한다.
// 이미 해석한 IP로 직접 연결하고 SNI만 원래 도메인으로 보내 DNS 재해석 우회를 막는다.
type TLSSANCollector struct {
	resolver    hostLookuper
	dialContext func(context.Context, string, string) (net.Conn, error)
	timeout     time.Duration
}

// NewTLSSANCollector는 시스템 리졸버와 표준 TLS 연결을 사용하는 SAN 수집기를 생성한다.
func NewTLSSANCollector() *TLSSANCollector {
	dialer := &net.Dialer{}
	return &TLSSANCollector{
		resolver:    net.DefaultResolver,
		dialContext: dialer.DialContext,
		timeout:     5 * time.Second,
	}
}

// Collect는 루트 도메인의 허용된 IP별로 443/TLS handshake를 수행하고 leaf 인증서 DNS SAN을 반환한다.
// 개별 IP 실패는 다른 IP 수집을 막지 않으며, 공인 IP는 allowPublic이 true일 때만 연결한다.
func (c *TLSSANCollector) Collect(ctx context.Context, domain string, allowPublic bool) ([]string, error) {
	ips, err := c.resolver.LookupHost(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("%s IP 해석: %w", domain, err)
	}

	var (
		names []string
		errs  []error
	)
	for _, rawIP := range uniqueSortedStrings(ips) {
		ip := net.ParseIP(rawIP)
		if ip == nil || isPublicIP(ip) && !allowPublic {
			continue
		}
		collected, err := c.collectFromIP(ctx, normalizeDNSName(domain), ip.String())
		if err != nil {
			errs = append(errs, fmt.Errorf("%s TLS SAN 조회: %w", ip, err))
			continue
		}
		names = append(names, collected...)
	}
	return uniqueSortedStrings(names), errors.Join(errs...)
}

// collectFromIP는 단일 IP와 TLS handshake만 수행하고 애플리케이션 데이터는 전송하지 않는다.
func (c *TLSSANCollector) collectFromIP(ctx context.Context, domain, ip string) ([]string, error) {
	timeout := c.timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := c.dialContext(dialCtx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: domain,
		// SAN은 신뢰 판정이 아닌 발견 후보로만 사용하고 뒤에서 DNS로 재검증한다.
		// 만료·자체서명 인증서도 읽기 위해 이 수집 전용 연결에서만 검증을 비활성화한다.
		InsecureSkipVerify: true, //nolint:gosec
	})
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		return nil, err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("peer certificate 없음")
	}
	return append([]string(nil), state.PeerCertificates[0].DNSNames...), nil
}

// filterSANCandidates는 대상 도메인의 실제 하위 DNS 이름만 정규화·중복 제거한다.
// wildcard SAN은 이름 패턴일 뿐 실제 자산이 아니므로 후보로 만들지 않는다.
func filterSANCandidates(domain string, names []string) []string {
	domain = normalizeDNSName(domain)
	suffix := "." + domain
	set := make(map[string]bool)
	for _, name := range names {
		name = normalizeDNSName(name)
		if name == "" || strings.HasPrefix(name, "*.") || net.ParseIP(name) != nil {
			continue
		}
		if !strings.HasSuffix(name, suffix) || !validDNSName(name) {
			continue
		}
		set[name] = true
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// validDNSName은 SAN 후보가 일반적인 ASCII DNS 이름 형식인지 확인한다.
func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || !isDNSAlphaNumeric(label[0]) || !isDNSAlphaNumeric(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			if !isDNSAlphaNumeric(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}

func isDNSAlphaNumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}
