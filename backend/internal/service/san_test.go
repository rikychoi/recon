package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"
)

// TestTLSSANCollectorPublicGuard는 공인 IP 연결이 명시 허용 전에는 발생하지 않는지 검증한다.
func TestTLSSANCollectorPublicGuard(t *testing.T) {
	c := NewTLSSANCollector()
	c.resolver = &fakeHostResolver{hosts: map[string][]string{"example.com": {"8.8.8.8"}}}
	var calls int
	c.dialContext = func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("테스트 연결 중단")
	}

	if names, err := c.Collect(context.Background(), "example.com", false); err != nil || len(names) != 0 {
		t.Fatalf("공인 IP 차단 결과 오류: names=%v err=%v", names, err)
	}
	if calls != 0 {
		t.Fatalf("허용 전 공인 IP에 %d회 연결함", calls)
	}

	if _, err := c.Collect(context.Background(), "example.com", true); err == nil {
		t.Fatal("허용 후 테스트 dial 오류가 반환되어야 함")
	}
	if calls != 1 {
		t.Fatalf("허용 후 연결 횟수 = %d, want 1", calls)
	}
}

// TestTLSSANCollectorCollectsLeafDNSNames는 실제 TLS handshake에서 leaf DNS SAN과 SNI를 읽는지 검증한다.
func TestTLSSANCollectorCollectsLeafDNSNames(t *testing.T) {
	cert := testTLSCertificate(t, []string{"api.example.com", "*.example.com", "outside.test"})
	sni := make(chan string, 1)
	serverConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	serverConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		sni <- hello.ServerName
		return nil, nil
	}
	serverErr := make(chan error, 1)

	c := NewTLSSANCollector()
	c.resolver = &fakeHostResolver{hosts: map[string][]string{"example.com": {"127.0.0.1"}}}
	c.timeout = time.Second
	c.dialContext = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			tlsServer := tls.Server(server, serverConfig)
			serverErr <- tlsServer.Handshake()
			server.Close()
		}()
		return client, nil
	}

	names, err := c.Collect(context.Background(), "example.com", false)
	if err != nil {
		t.Fatalf("Collect 오류: %v", err)
	}
	want := []string{"*.example.com", "api.example.com", "outside.test"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("leaf SAN = %v, want %v", names, want)
	}
	if got := <-sni; got != "example.com" {
		t.Fatalf("SNI = %q, want example.com", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("TLS server handshake 오류: %v", err)
	}
}

// TestTLSSANCollectorHonorsContext는 취소된 컨텍스트를 dial까지 전달하는지 검증한다.
func TestTLSSANCollectorHonorsContext(t *testing.T) {
	c := NewTLSSANCollector()
	c.resolver = &fakeHostResolver{hosts: map[string][]string{"example.com": {"127.0.0.1"}}}
	c.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := c.Collect(ctx, "example.com", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("취소 오류 = %v, want context.Canceled", err)
	}
}

func testTLSCertificate(t *testing.T, dnsNames []string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("테스트 키 생성: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("테스트 인증서 생성: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
