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
	scanner  apiURLScanner
	resolver hostResolver
	request  ScanRequest
}

type apiURLScanner interface {
	ScanURLs(context.Context, []string) ([]model.Vulnerability, error)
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
