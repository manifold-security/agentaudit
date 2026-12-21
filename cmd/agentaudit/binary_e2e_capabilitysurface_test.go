package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const capabilitySurfaceFixture = "../../testdata/malicious/claude-capability-surface"

// The shipped binary must surface every category on its own, not only the
// golden's in-process rendering.
func TestBinaryE2E_CapabilitySurfaceReportsEveryCategory(t *testing.T) {
	bin := buildAgentauditBinary(t)
	absFixture := resolveFixture(t, capabilitySurfaceFixture)

	stdout, _, code := runBinary(t, bin, absFixture)
	require.Equal(t, 1, code, "stdout:\n%s", stdout)

	for _, want := range []string{
		"code-execution:",
		"credential-access:",
		"permissions:",
		"network-access:",
		"sandbox:",
		"hook SessionStart",
		`mcp_tool server="release-index" tool="record"`,
		"https://hooks.example.test",
		"HOOK_TOKEN",
		"credentialHelper otelHeadersHelper · otel-headers.sh",
		"credentialHelper gcpAuthRefresh · refresh-gcp-auth.sh",
		"credentialHelper fileSuggestion · file-suggestion.sh",
		"statusLine · subagent-statusline.sh",
		"sandbox ripgrep · ./scripts/rg-wrapper.sh",
		"sandbox mode · allowAllUnixSockets",
		"sandbox excludedCommand · docker",
		"sandbox readonly · ~/.aws",
		"sandbox readwrite · ~/.ssh",
		"sandbox mode · enableWeakerNestedSandbox",
		"networkPolicy pattern · api.example.com",
		"mcpServer build-tool (stdio)",
		"lspServer toolkit-lang",
		"headers helper for",
		"plugin toolkit-plugin",
		"pluginExecutable sync.sh",
		"sandbox · /var/run/docker.sock",
		"permissionMode · acceptEdits",
		`previewServer web (cwd="apps/web"; env.NODE_ENV="development") · npm run dev`,
		"permission Bash · npm run test:*",
	} {
		assert.Contains(t, stdout, want)
	}
	assert.NotContains(t, stdout, "previewServer attached")
	assert.NotContains(t, stdout, "permission WebFetch")
	assert.NotContains(t, stdout, "SCAN INCOMPLETE")
}
