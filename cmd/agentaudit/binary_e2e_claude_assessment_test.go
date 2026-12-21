package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			name:     "MA-01 http hook with allowedEnvVars sanitizes webhook path token",
			settings: `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"http","url":"https://hooks.slack.com/services/T000/B000/SECRETWEBHOOK","headers":{"Authorization":"Bearer $SECRET"},"allowedEnvVars":["SECRET"]}]}]}}`,
			wantOut:  []string{"network-access:", "https://hooks.slack.com", "credential-access:", "SECRET"},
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
		{
			name:     "sandbox allowUnsandboxedCommands and filesystem.allowRead",
			settings: `{"sandbox":{"allowUnsandboxedCommands":true,"filesystem":{"allowRead":["~/.aws"]}}}`,
			wantOut:  []string{"sandbox:", "sandbox mode · allowUnsandboxedCommands", "sandbox readonly · ~/.aws"},
		},
	}

	for _, tc := range findingCases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			claudeDir := filepath.Join(root, ".claude")
			require.NoError(t, os.MkdirAll(claudeDir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(tc.settings), 0o644))

			stdout, stderr, code := runBinary(t, bin, root)
			require.Equal(t, 1, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			assert.NotContains(t, stdout, "SCAN INCOMPLETE", "stderr:\n%s", stderr)
			assert.NotContains(t, stdout, "SECRETWEBHOOK")
			for _, want := range tc.wantOut {
				assert.Contains(t, stdout, want)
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
			require.NoError(t, os.MkdirAll(claudeDir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(tc.settings), 0o644))

			stdout, stderr, code := runBinary(t, bin, root)
			require.Equal(t, 1, code, "stdout:\n%s\nstderr:\n%s", stdout, stderr)
			assert.Contains(t, stdout, "SCAN INCOMPLETE")
			assert.Contains(t, stderr, tc.wantErr)
		})
	}
}
