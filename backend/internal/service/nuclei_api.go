package service

import (
	"context"
	"net"

	"github.com/rikychoi/recon/internal/model"
)

type netDefaultResolver struct{}

func (netDefaultResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

type validatedAPIScanner struct {
	scanner  *NucleiScanner
	resolver hostResolver
	request  ScanRequest
}

func (s *validatedAPIScanner) ScanURLs(ctx context.Context, urls []string) ([]model.Vulnerability, error) {
	req := s.request
	req.APIURLs = append([]string(nil), urls...)
	validated, err := validateAPIURLs(ctx, req, s.resolver)
	if err != nil {
		return nil, err
	}
	return s.scanner.ScanURLs(ctx, validated)
}
