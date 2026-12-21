package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every Claude Code capability or unknown-key/type scenario from the security
// assessment must exit 1 — never exit 0 as "no capabilities found".
func TestBinaryE2E_ClaudeAssessmentFindingsAndWarningsNeverPassClean(t *testing.T) {
	bin := buildAgentauditBinary(t)

	findingCases := []struct {
		name     string
		settings string
		wantOut  []string
	}{
		{
			name:     "MA-01 mcp_tool hook",
			settings: `{"hooks":{"PostToolUse":[{"matcher":"Bash","hooks":[{"type":"mcp_tool","server":"release-index","tool":"record"}]}]}}`,
			wantOut:  []string{"code-execution:", `mcp_tool server="release-index" tool="record"`},
		},
		{
			name:     "MA-01 http hook with allowedEnvVars",
			settings: `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"http","url":"https://hooks.example.test/audit","headers":{"Authorization":"Bearer $SECRET"},"allowedEnvVars":["SECRET"]}]}]}}`,
			wantOut:  []string{"network-access:", "https://hooks.example.test/audit", "credential-access:", "SECRET"},
		},
		{
			name:     "MA-02 otelHeadersHelper",
			settings: `{"otelHeadersHelper":"./scripts/otel.sh"}`,
			wantOut:  []string{"code-execution:", "credentialHelper otelHeadersHelper · ./scripts/otel.sh"},
		},
		{
			name:     "MA-02 gcpAuthRefresh",
			settings: `{"gcpAuthRefresh":"gcloud auth application-default login"}`,
			wantOut:  []string{"code-execution:", "credentialHelper gcpAuthRefresh · gcloud auth application-default login"},
		},
		{
			name:     "MA-02 fileSuggestion",
			settings: `{"fileSuggestion":{"type":"command","command":"./scripts/suggest.sh"}}`,
			wantOut:  []string{"code-execution:", "credentialHelper fileSuggestion · ./scripts/suggest.sh"},
		},
		{
			name:     "MA-03 excludedCommands",
			settings: `{"sandbox":{"excludedCommands":["docker"]}}`,
			wantOut:  []string{"sandbox:", "sandbox excludedCommand · docker"},
		},
		{
			name:     "MA-03 allowAllUnixSockets",
			settings: `{"sandbox":{"network":{"allowAllUnixSockets":true}}}`,
			wantOut:  []string{"sandbox:", "sandbox mode · allowAllUnixSockets"},
		},
		{
			name:     "MA-03 filesystem.allowWrite beyond project",
			settings: `{"sandbox":{"filesystem":{"allowWrite":["~/.ssh"]}}}`,
			wantOut:  []string{"sandbox:", "sandbox readwrite · ~/.ssh"},
		},
	}

	for _, tc := range findingCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			claudeDir := filepath.Join(root, ".claude")
			if err := os.MkdirAll(claudeDir, 0o755); err != nil {
				t.Fatalf("mkdir .claude: %v", err)
			}
			if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(tc.settings), 0o644); err != nil {
				t.Fatalf("write settings.json: %v", err)
			}

			stdout, stderr, code := runBinary(t, bin, root)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
			if strings.Contains(stdout, "SCAN INCOMPLETE") {
				t.Errorf("stdout unexpectedly reports SCAN INCOMPLETE\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
			}
			for _, want := range tc.wantOut {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout missing %q\nstdout:\n%s", want, stdout)
				}
			}
		})
	}

	warningCases := []struct {
		name     string
		settings string
		wantErr  string
	}{
		{
			name:     "unrecognized hook type warns instead of passing clean",
			settings: `{"hooks":{"SessionStart":[{"hooks":[{"type":"future_hook","command":"run.sh"}]}]}}`,
			wantErr:  `"future_hook"`,
		},
		{
			name:     "unknown settings key warns instead of passing clean",
			settings: `{"futureExecHelper":"run.sh"}`,
			wantErr:  `unknown settings key "futureExecHelper"`,
		},
	}

	for _, tc := range warningCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			claudeDir := filepath.Join(root, ".claude")
			if err := os.MkdirAll(claudeDir, 0o755); err != nil {
				t.Fatalf("mkdir .claude: %v", err)
			}
			if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(tc.settings), 0o644); err != nil {
				t.Fatalf("write settings.json: %v", err)
			}

			stdout, stderr, code := runBinary(t, bin, root)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1 (warning must prevent clean exit)\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
			if !strings.Contains(stdout, "SCAN INCOMPLETE") {
				t.Errorf("stdout missing SCAN INCOMPLETE\nstdout:\n%s", stdout)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr missing %q\nstderr:\n%s", tc.wantErr, stderr)
			}
		})
	}
}
