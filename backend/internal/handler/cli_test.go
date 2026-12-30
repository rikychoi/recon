package handler

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/rikychoi/recon/internal/model"
)

// TestPromptYesNo는 다양한 사용자 응답에 대한 예/아니오 판별을 검증한다.
func TestPromptYesNo(t *testing.T) {
	cases := map[string]bool{
		"y\n":   true,
		"Y\n":   true,
		"yes\n": true,
		"n\n":   false,
		"\n":    false,
		"":      false, // EOF(빈 입력)는 아니오로 처리한다.
	}
	for input, want := range cases {
		var out bytes.Buffer
		got := promptYesNo(strings.NewReader(input), &out, "질문: ")
		if got != want {
			t.Errorf("입력 %q: got %v, want %v", input, got, want)
		}
		if !strings.Contains(out.String(), "질문: ") {
			t.Errorf("입력 %q: 프롬프트 문구가 출력되지 않았다", input)
		}
	}
}

// TestRunCLIMissingTarget은 필수 대상이 없으면 사용법 오류를 반환하는지 검증한다.
func TestRunCLIMissingTarget(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI(nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("종료 코드 = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "target") {
		t.Fatalf("target 검증 오류가 출력되지 않았다: %q", stderr.String())
	}
}

func TestWriteAPIEndpointList(t *testing.T) {
	var output bytes.Buffer
	endpoints := []model.APIEndpoint{{Method: "GET", URL: "http://127.0.0.1/v1"}, {Method: "POST", URL: "http://127.0.0.1/v2"}}
	if err := writeAPIEndpointList(&output, endpoints); err != nil {
		t.Fatal(err)
	}
	if got, want := output.String(), "GET http://127.0.0.1/v1\nPOST http://127.0.0.1/v2\n"; got != want {
		t.Fatalf("text output = %q", got)
	}
}

func TestRunCLIRecognizesJSONV2Format(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"-format", "JSON-V2"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("code = %d, stderr=%q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "지원하지 않는 출력 형식") || !strings.Contains(stderr.String(), "target") {
		t.Fatalf("json-v2 validation = %q", stderr.String())
	}
}

func TestRunCLILegacyValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"mode와 legacy 혼합", []string{"-domain", "127.0.0.1", "-mode", "passive", "-nmap=false"}},
		{"msf false도 거부", []string{"-domain", "127.0.0.1", "-msf=false"}},
		{"부분 legacy 조합", []string{"-domain", "127.0.0.1", "-nuclei"}},
		{"passive API URL", []string{"-domain", "127.0.0.1", "-api-url", "http://127.0.0.1/v1"}},
		{"명시적 0 timeout", []string{"-domain", "127.0.0.1", "-timeout", "0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runCLI(tt.args, strings.NewReader(""), &stdout, &stderr); code != 2 {
				t.Fatalf("종료 코드 = %d, want 2 (stderr=%q)", code, stderr.String())
			}
		})
	}
}

func TestCLIToolMessagesUseParticleIndependentWording(t *testing.T) {
	source, err := os.ReadFile("cli.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, phrase := range []string{"%s 도구가 설치되어", "%s 도구를 지금 설치", "%s 도구가 필요"} {
		if !strings.Contains(text, phrase) {
			t.Errorf("도구 안내 문구 누락: %q", phrase)
		}
	}
	if strings.Contains(text, "%s가 설치되어") || strings.Contains(text, "%s를 지금 설치") {
		t.Fatal("도구명에 직접 조사를 붙인 문구가 남아 있음")
	}
}
