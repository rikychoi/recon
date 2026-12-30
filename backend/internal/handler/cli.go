// Package handler는 CLI와 로컬 웹 입력을 공유 서비스로 전달한다.
package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/rikychoi/recon/internal/model"
	"github.com/rikychoi/recon/internal/service"
)

// Options는 CLI 실행 옵션을 담는다.
type Options struct {
	Domain      string
	Mode        service.ScanMode
	APIURLs     []string
	OriginURL   string
	Format      string
	Timeout     time.Duration
	AllowPublic bool
	Output      string

	Nmap        bool
	Portscan    bool
	Nuclei      bool
	MSF         bool
	MSFSearch   bool
	Full        bool
	Enrich      bool
	NVD         bool
	Takeover    bool
	IncludeInfo bool
}

type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }
func (f *stringListFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

type cliProgressSink struct{ out io.Writer }

func (s cliProgressSink) Publish(event service.ProgressEvent) {
	if s.out != nil {
		fmt.Fprintf(s.out, "[%s] %s\n", event.Phase, event.Message)
	}
}

// Run은 실제 표준 입출력으로 CLI를 실행한다.
func Run(args []string) int {
	return runCLI(args, os.Stdin, os.Stdout, os.Stderr)
}

func runCLI(args []string, in io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("recon", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts Options
	var mode string
	var apiURLs stringListFlag
	fs.StringVar(&opts.Domain, "domain", "", "점검 대상 호스트명 또는 IP (필수)")
	fs.StringVar(&mode, "mode", string(service.ScanModePassive), "스캔 모드 (passive|api|active)")
	fs.Var(&apiURLs, "api-url", "active 모드에서 점검할 명시적 HTTP(S) URL (반복 가능)")
	fs.StringVar(&opts.OriginURL, "origin", "", "API 문서를 수집할 HTTP(S) 루트 URL")
	fs.StringVar(&opts.Format, "format", "text", "출력 형식 (text|json|json-v2)")
	fs.DurationVar(&opts.Timeout, "timeout", 0, "전체 점검 제한 시간 (기본 passive/api=5m, active=15m)")
	fs.BoolVar(&opts.AllowPublic, "allow-public", false, "공인 IP 대상 점검 허용")
	fs.StringVar(&opts.Output, "output", "", "결과 파일 경로 (비면 stdout)")

	fs.BoolVar(&opts.Nmap, "nmap", false, "deprecated: -mode active 사용")
	fs.BoolVar(&opts.Portscan, "portscan", false, "deprecated: -mode active 사용")
	fs.BoolVar(&opts.Nuclei, "nuclei", false, "deprecated: -mode active 사용")
	fs.BoolVar(&opts.MSF, "msf", false, "deprecated: 지원하지 않음")
	fs.BoolVar(&opts.MSFSearch, "msf-search", false, "deprecated: -mode active 사용")
	fs.BoolVar(&opts.Full, "full", false, "deprecated: -mode active 사용")
	fs.BoolVar(&opts.Enrich, "enrich", true, "deprecated: active에서 항상 사용")
	fs.BoolVar(&opts.NVD, "nvd", false, "deprecated: 지원하지 않음")
	fs.BoolVar(&opts.Takeover, "takeover", true, "deprecated: 항상 사용")
	fs.BoolVar(&opts.IncludeInfo, "include-info", false, "deprecated: 지원하지 않음")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "오류: 위치 인자는 지원하지 않습니다.")
		return 2
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	legacy := []string{"nmap", "portscan", "nuclei", "msf", "msf-search", "full", "enrich", "nvd", "takeover", "include-info"}
	legacyUsed := false
	for _, name := range legacy {
		legacyUsed = legacyUsed || visited[name]
	}
	if visited["mode"] && legacyUsed {
		fmt.Fprintln(stderr, "오류: -mode와 deprecated 상세 기능 플래그를 함께 사용할 수 없습니다.")
		return 2
	}
	if visited["msf"] {
		fmt.Fprintln(stderr, "오류: -msf exploit 실행 경로는 제거되었습니다.")
		return 2
	}
	if (visited["takeover"] && !opts.Takeover) || (visited["enrich"] && !opts.Enrich) ||
		(visited["nvd"] && opts.NVD) || (visited["include-info"] && opts.IncludeInfo) {
		fmt.Fprintln(stderr, "오류: deprecated 정책 플래그 값은 현재 고정 스캔 정책과 호환되지 않습니다.")
		return 2
	}

	opts.Mode = service.ScanMode(mode)
	if legacyUsed {
		fmt.Fprintln(stderr, "경고: 상세 기능 플래그는 deprecated입니다. -mode passive|active를 사용하세요.")
		trueFeatures := opts.Nmap || opts.Portscan || opts.Nuclei || opts.MSFSearch
		switch {
		case opts.Full:
			opts.Mode = service.ScanModeActive
		case !trueFeatures:
			opts.Mode = service.ScanModePassive
		case (opts.Nmap || opts.Portscan) && opts.Nuclei && opts.MSFSearch:
			opts.Mode = service.ScanModeActive
		default:
			fmt.Fprintln(stderr, "오류: 일부 기능만 선택한 legacy 조합은 지원하지 않습니다.")
			return 2
		}
		if opts.Full || opts.Portscan {
			fmt.Fprintln(stderr, "경고: active 모드는 내장 포트 스캐너 대신 nmap -sV를 사용합니다.")
		}
	}
	opts.APIURLs = append([]string(nil), apiURLs...)
	if !visited["timeout"] {
		if opts.Mode == service.ScanModeActive {
			opts.Timeout = 15 * time.Minute
		} else {
			opts.Timeout = 5 * time.Minute
		}
	}

	var formatter model.Formatter
	var err error
	opts.Format = strings.ToLower(strings.TrimSpace(opts.Format))
	if opts.Format != "json-v2" {
		formatter, err = model.NewFormatter(opts.Format)
		if err != nil {
			fmt.Fprintln(stderr, "오류:", err)
			return 2
		}
	}
	req := service.ScanRequest{Target: opts.Domain, Mode: opts.Mode, APIURLs: opts.APIURLs, OriginURL: opts.OriginURL, AllowPublic: opts.AllowPublic, Timeout: opts.Timeout}
	runner := service.NewScanRunner(nil)
	if err := runner.Validate(context.Background(), req); err != nil {
		fmt.Fprintln(stderr, "오류:", err)
		return 2
	}
	if opts.Mode == service.ScanModeActive {
		if err := ensureActiveTools(context.Background(), in, stderr); err != nil {
			fmt.Fprintln(stderr, "점검 실패:", err)
			return 1
		}
	}

	outcome, err := runner.Run(context.Background(), req, cliProgressSink{out: stderr})
	if err != nil {
		fmt.Fprintln(stderr, "점검 실패:", err)
		return 1
	}
	for _, warning := range outcome.Warnings {
		fmt.Fprintf(stderr, "경고[%s]: %s\n", warning.Code, warning.Message)
	}

	out := stdout
	var file *os.File
	if opts.Output != "" {
		file, err = os.Create(opts.Output)
		if err != nil {
			fmt.Fprintln(stderr, "출력 파일 생성 실패:", err)
			return 1
		}
		defer file.Close()
		out = file
	}
	if opts.Format == "json-v2" {
		if outcome.Record == nil {
			fmt.Fprintln(stderr, "출력 실패: v2 실행 기록이 없습니다")
			return 1
		}
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(outcome.Record)
	} else if opts.Mode == service.ScanModeAPI && opts.Format == "text" {
		err = writeAPIEndpointList(out, outcome.Result.API.Endpoints)
	} else {
		err = formatter.Format(out, outcome.Result)
	}
	if err != nil {
		fmt.Fprintln(stderr, "출력 실패:", err)
		return 1
	}
	if opts.Output != "" {
		fmt.Fprintf(stderr, "[*] 보고서 저장 완료: %s\n", opts.Output)
	}
	return 0
}

func writeAPIEndpointList(out io.Writer, endpoints []model.APIEndpoint) error {
	for _, endpoint := range endpoints {
		if _, err := fmt.Fprintf(out, "%s %s\n", endpoint.Method, endpoint.URL); err != nil {
			return err
		}
	}
	return nil
}

func ensureActiveTools(ctx context.Context, in io.Reader, out io.Writer) error {
	for _, tool := range []string{"nmap", "nuclei"} {
		if service.ToolAvailable(tool) {
			continue
		}
		fmt.Fprintf(out, "경고: %s 도구가 설치되어 있지 않습니다.\n", tool)
		if service.CanAutoInstall(tool) && isInteractive() && promptYesNo(in, out, fmt.Sprintf("%s 도구를 지금 설치할까요? [y/N]: ", tool)) {
			if err := service.InstallTool(ctx, tool); err != nil {
				return err
			}
		}
		if !service.ToolAvailable(tool) {
			return fmt.Errorf("%s 도구가 필요합니다: %s", tool, service.InstallHint(tool))
		}
	}
	if !service.ToolAvailable("msfconsole") {
		return fmt.Errorf("msfconsole이 필요합니다: %s", service.InstallHint("msfconsole"))
	}
	return nil
}

// isInteractive는 표준 입력이 터미널인지 확인한다.
func isInteractive() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// promptYesNo는 y 또는 yes 응답만 참으로 처리한다.
func promptYesNo(in io.Reader, out io.Writer, question string) bool {
	fmt.Fprint(out, question)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}
