package main

import (
	"net"
	"testing"
)

func TestIsLoopbackAddress(t *testing.T) {
	if !isLoopbackAddress(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}) {
		t.Fatal("IPv4 loopback을 거부했다")
	}
	if isLoopbackAddress(&net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8080}) {
		t.Fatal("wildcard 주소를 허용했다")
	}
}
