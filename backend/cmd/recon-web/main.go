// Command recon-web는 loopback 전용 비동기 스캔 콘솔을 실행한다.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rikychoi/recon/internal/handler"
	"github.com/rikychoi/recon/internal/service"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "recon-web 실패:", err)
		os.Exit(1)
	}
}

func run() error {
	listener, err := net.Listen("tcp4", "127.0.0.1:8080")
	if err != nil {
		return err
	}
	defer listener.Close()
	if !isLoopbackAddress(listener.Addr()) {
		return errors.New("loopback이 아닌 주소에는 바인딩할 수 없습니다")
	}

	runner := service.NewScanRunner(nil)
	manager := service.NewJobManager(runner)
	h, err := handler.NewWebHandler(manager)
	if err != nil {
		_ = manager.Close()
		return err
	}
	server := &http.Server{
		Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
		WriteTimeout: 0, MaxHeaderBytes: 16 * 1024,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = manager.Close()
			return err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = server.Shutdown(shutdownCtx)
		cancel()
	}
	return manager.Close()
}

func isLoopbackAddress(address net.Addr) bool {
	tcpAddress, ok := address.(*net.TCPAddr)
	return ok && tcpAddress.IP.IsLoopback()
}
