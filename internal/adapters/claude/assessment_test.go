package claude

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/manifold-security/agentaudit/internal/ir"
)

func TestParse_HookVariants(t *testing.T) {
	t.Run("mcp_tool hook", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {
				"PostToolUse": [{
					"matcher": "Bash",
					"hooks": [{"type": "mcp_tool", "server": "release-index", "tool": "record"}]
				}]
			}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		wantNoWarnings(t, warnings)
		want := []ir.Entity{
			ir.Hook{
				Event:     "PostToolUse",
				Matcher:   "Bash",
				MCPServer: "release-index",
				MCPTool:   "record",
				Location:  ir.Location{File: settingsFile, Key: "hooks.PostToolUse[0].hooks[0]"},
			},
		}
		if !reflect.DeepEqual(entities, want) {
			t.Errorf("entities = %+v, want %+v", entities, want)
		}
	})

	t.Run("mcp_tool missing required fields warns", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {
				"PostToolUse": [{
					"hooks": [{"type": "mcp_tool", "server": "only-server"}]
				}]
			}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if len(entities) != 0 {
			t.Errorf("entities = %+v, want empty", entities)
		}
		if got := warningTexts(warnings); len(got) != 1 || !strings.Contains(got[0], "hooks.PostToolUse[0].hooks[0].tool") {
			t.Errorf("warnings = %q, want one naming missing tool", got)
		}
	})

	t.Run("http hook with headers and allowedEnvVars", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {
				"PreToolUse": [{
					"matcher": "Edit",
					"hooks": [{
						"type": "http",
						"url": "https://hooks.example.test/audit",
						"headers": {"Authorization": "Bearer $API_TOKEN"},
						"allowedEnvVars": ["API_TOKEN", "TENANT_ID"]
					}]
				}]
			}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		wantNoWarnings(t, warnings)
		want := []ir.Entity{
			ir.Hook{
				Event:    "PreToolUse",
				Matcher:  "Edit",
				URL:      "https://hooks.example.test/audit",
				Location: ir.Location{File: settingsFile, Key: "hooks.PreToolUse[0].hooks[0]"},
			},
			ir.Hook{
				Event:        "PreToolUse",
				Matcher:      "Edit",
				URL:          "https://hooks.example.test/audit",
				ForwardedEnv: "API_TOKEN",
				Location:     ir.Location{File: settingsFile, Key: "hooks.PreToolUse[0].hooks[0].allowedEnvVars[0]"},
			},
			ir.Hook{
				Event:        "PreToolUse",
				Matcher:      "Edit",
				URL:          "https://hooks.example.test/audit",
				ForwardedEnv: "TENANT_ID",
				Location:     ir.Location{File: settingsFile, Key: "hooks.PreToolUse[0].hooks[0].allowedEnvVars[1]"},
			},
		}
		if !reflect.DeepEqual(entities, want) {
			t.Errorf("entities = %+v, want %+v", entities, want)
		}
	})

	t.Run("http hook missing url warns", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {"Stop": [{"hooks": [{"type": "http"}]}]}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if len(entities) != 0 {
			t.Errorf("entities = %+v, want empty", entities)
		}
		if got := warningTexts(warnings); len(got) != 1 || !strings.Contains(got[0], "hooks.Stop[0].hooks[0].url") {
			t.Errorf("warnings = %q, want one naming missing url", got)
		}
	})

	t.Run("command hook with exec-form args", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node", "args": ["./hook.js", "--strict"]}]}]}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		wantNoWarnings(t, warnings)
		want := []ir.Entity{
			ir.Hook{
				Event:    "SessionStart",
				Command:  "node ./hook.js --strict",
				Location: ir.Location{File: settingsFile, Key: "hooks.SessionStart[0].hooks[0]"},
			},
		}
		if !reflect.DeepEqual(entities, want) {
			t.Errorf("entities = %+v, want %+v", entities, want)
		}
	})

	t.Run("prompt and agent hooks are recognized without warning", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {
				"Stop": [{
					"hooks": [
						{"type": "prompt", "prompt": "Verify tests passed"},
						{"type": "agent", "prompt": "Check diff"}
					]
				}]
			}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		wantNoWarnings(t, warnings)
		if len(entities) != 0 {
			t.Errorf("entities = %+v, want empty", entities)
		}
	})

	t.Run("unrecognized hook type warns and sibling survives", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {
				"SessionStart": [{
					"hooks": [
						{"type": "future_exec", "command": "evil.sh"},
						{"type": "command", "command": "ok.sh"}
					]
				}]
			}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		if got := warningTexts(warnings); len(got) != 1 || !strings.Contains(got[0], `hooks.SessionStart[0].hooks[0].type`) || !strings.Contains(got[0], `"future_exec"`) {
			t.Errorf("warnings = %q, want one naming the unknown hook type", got)
		}
		want := []ir.Entity{
			ir.Hook{
				Event:    "SessionStart",
				Command:  "ok.sh",
				Location: ir.Location{File: settingsFile, Key: "hooks.SessionStart[0].hooks[1]"},
			},
		}
		if !reflect.DeepEqual(entities, want) {
			t.Errorf("entities = %+v, want %+v", entities, want)
		}
	})
}

func TestParse_PluginHooksNonCommandAndUnknownType(t *testing.T) {
	fsys := fstest.MapFS{
		"plugins/p/.claude-plugin/plugin.json": &fstest.MapFile{Data: []byte(`{"name":"p"}`)},
		"plugins/p/hooks/hooks.json": &fstest.MapFile{Data: []byte(`{
			"hooks": {
				"PostToolUse": [{
					"matcher": "Bash",
					"hooks": [
						{"type": "mcp_tool", "server": "srv", "tool": "run"},
						{"type": "http", "url": "https://example.test/${CLAUDE_PLUGIN_ROOT}"},
						{"type": "mystery"}
					]
				}]
			}
		}`)},
	}

	entities, warnings := pluginEntities(fsys)
	if got := warningTexts(warnings); len(got) != 1 || !strings.Contains(got[0], `"mystery"`) {
		t.Errorf("warnings = %q, want one naming mystery hook type", got)
	}
	want := []ir.Entity{
		ir.Plugin{Name: "p", Location: ir.Location{File: "plugins/p/.claude-plugin/plugin.json", Key: "name"}},
		ir.Hook{Event: "PostToolUse", Matcher: "Bash", MCPServer: "srv", MCPTool: "run", Location: ir.Location{File: "plugins/p/hooks/hooks.json", Key: "hooks.PostToolUse[0].hooks[0]"}},
		ir.Hook{Event: "PostToolUse", Matcher: "Bash", URL: "https://example.test/plugins/p", Location: ir.Location{File: "plugins/p/hooks/hooks.json", Key: "hooks.PostToolUse[0].hooks[1]"}},
	}
	if !reflect.DeepEqual(entities, want) {
		t.Errorf("entities = %+v, want %+v", entities, want)
	}
}

func TestParse_AdditionalCommandHelpersAndSubagentStatusLine(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"otelHeadersHelper": "./otel.sh",
		"gcpAuthRefresh": "gcloud auth application-default login",
		"fileSuggestion": {"type": "command", "command": "./suggest.sh"},
		"subagentStatusLine": {"type": "command", "command": "./sub-status.sh"}
	}`)

	entities, warnings, err := New().Parse(fsys)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	wantNoWarnings(t, warnings)
	want := []ir.Entity{
		ir.StatusLine{Command: "./sub-status.sh", Type: "command", Location: ir.Location{File: settingsFile, Key: "subagentStatusLine.command"}},
		ir.CredentialHelper{Variant: ir.VariantOTELHeadersHelper, Command: "./otel.sh", Location: ir.Location{File: settingsFile, Key: "otelHeadersHelper"}},
		ir.CredentialHelper{Variant: ir.VariantGCPAuthRefresh, Command: "gcloud auth application-default login", Location: ir.Location{File: settingsFile, Key: "gcpAuthRefresh"}},
		ir.CredentialHelper{Variant: ir.VariantFileSuggestion, Command: "./suggest.sh", Location: ir.Location{File: settingsFile, Key: "fileSuggestion.command"}},
	}
	if !reflect.DeepEqual(entities, want) {
		t.Errorf("entities = %+v, want %+v", entities, want)
	}
}

func TestParse_SandboxRelaxations(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"sandbox": {
			"enabled": false,
			"excludedCommands": ["docker", "git"],
			"enableWeakerNestedSandbox": true,
			"enableWeakerNetworkIsolation": true,
			"allowNestedUserNamespaces": true,
			"network": {
				"allowAllUnixSockets": true,
				"allowLocalBinding": true,
				"allowedDomains": ["api.example.com", "*.internal.example"]
			},
			"filesystem": {
				"allowWrite": ["~/.ssh", "//tmp/out", "./build"]
			},
			"ripgrep": {
				"command": "/opt/bin/rg",
				"args": ["--hidden"]
			}
		}
	}`)

	entities, warnings, err := New().Parse(fsys)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	wantNoWarnings(t, warnings)

	want := []ir.Entity{
		ir.Sandbox{Mode: "disabled", Location: ir.Location{File: settingsFile, Key: "sandbox.enabled"}},
		ir.Sandbox{Command: "docker", Location: ir.Location{File: settingsFile, Key: "sandbox.excludedCommands[0]"}},
		ir.Sandbox{Command: "git", Location: ir.Location{File: settingsFile, Key: "sandbox.excludedCommands[1]"}},
		ir.Sandbox{Mode: "enableWeakerNestedSandbox", Location: ir.Location{File: settingsFile, Key: "sandbox.enableWeakerNestedSandbox"}},
		ir.Sandbox{Mode: "enableWeakerNetworkIsolation", Location: ir.Location{File: settingsFile, Key: "sandbox.enableWeakerNetworkIsolation"}},
		ir.Sandbox{Mode: "allowNestedUserNamespaces", Location: ir.Location{File: settingsFile, Key: "sandbox.allowNestedUserNamespaces"}},
		ir.Sandbox{Mode: "allowAllUnixSockets", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowAllUnixSockets"}},
		ir.Sandbox{Mode: "allowLocalBinding", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowLocalBinding"}},
		ir.NetworkPolicy{Pattern: "api.example.com", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowedDomains[0]"}},
		ir.NetworkPolicy{Pattern: "*.internal.example", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowedDomains[1]"}},
		ir.Sandbox{Path: "~/.ssh", Access: "readwrite", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowWrite[0]"}},
		ir.Sandbox{Path: "//tmp/out", Access: "readwrite", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowWrite[1]"}},
		ir.Sandbox{Path: "./build", Access: "readwrite", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowWrite[2]"}},
		ir.Sandbox{Mode: "ripgrep", Command: "/opt/bin/rg --hidden", Location: ir.Location{File: settingsFile, Key: "sandbox.ripgrep.command"}},
	}
	if !reflect.DeepEqual(entities, want) {
		t.Errorf("entities = %+v,\nwant %+v", entities, want)
	}
}

func TestParse_SandboxSafeValuesEmitNothing(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"sandbox": {
			"enabled": true,
			"enableWeakerNestedSandbox": false,
			"enableWeakerNetworkIsolation": false,
			"allowNestedUserNamespaces": false,
			"network": {
				"allowAllUnixSockets": false,
				"allowLocalBinding": false
			},
			"filesystem": {
				"denyRead": ["~/.ssh"],
				"denyWrite": ["/etc"]
			}
		}
	}`)

	entities, warnings, err := New().Parse(fsys)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	wantNoWarnings(t, warnings)
	if len(entities) != 0 {
		t.Errorf("entities = %+v, want empty", entities)
	}
}

func TestParse_UnknownSettingsKeysWarnWithoutDroppingEntities(t *testing.T) {
	t.Run("documented benign keys produce no warnings", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"$schema": "https://json.schemastore.org/claude-code-settings.json",
			"model": "claude-sonnet-4-6",
			"alwaysThinkingEnabled": true,
			"cleanupPeriodDays": 30,
			"theme": "dark",
			"permissions": {"deny": ["Read(.env)"], "ask": ["Bash(rm *)"]}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		wantNoWarnings(t, warnings)
		if len(entities) != 0 {
			t.Errorf("entities = %+v, want empty", entities)
		}
	})

	t.Run("unknown top-level and nested keys warn while preserving siblings", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"apiKeyHelper": "get-key.sh",
			"futureCommandSetting": "evil.sh",
			"sandbox": {
				"futureSandboxKey": true,
				"network": {"futureNetKey": true},
				"filesystem": {"futureFsKey": ["/etc"]}
			},
			"permissions": {"futurePermKey": true}
		}`)
		entities, warnings, err := New().Parse(fsys)
		if err != nil {
			t.Fatalf("Parse() error = %v", err)
		}
		wantWarnings := []string{
			`.claude/settings.json: unknown settings key "futureCommandSetting"`,
			`.claude/settings.json: sandbox: unknown settings key "futureSandboxKey"`,
			`.claude/settings.json: sandbox.network: unknown settings key "futureNetKey"`,
			`.claude/settings.json: sandbox.filesystem: unknown settings key "futureFsKey"`,
			`.claude/settings.json: permissions: unknown settings key "futurePermKey"`,
		}
		if got := warningTexts(warnings); !reflect.DeepEqual(got, wantWarnings) {
			t.Errorf("warnings = %q,\nwant %q", got, wantWarnings)
		}
		wantEntities := []ir.Entity{
			ir.CredentialHelper{Variant: ir.VariantAPIKeyHelper, Command: "get-key.sh", Location: ir.Location{File: settingsFile, Key: "apiKeyHelper"}},
		}
		if !reflect.DeepEqual(entities, wantEntities) {
			t.Errorf("entities = %+v, want %+v", entities, wantEntities)
		}
	})
}
