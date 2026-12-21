package claude

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
		require.NoError(t, err)
		assert.Empty(t, warnings)
		assert.Equal(t, []ir.Entity{
			ir.Hook{
				Event:     "PostToolUse",
				Matcher:   "Bash",
				MCPServer: "release-index",
				MCPTool:   "record",
				Location:  ir.Location{File: settingsFile, Key: "hooks.PostToolUse[0].hooks[0]"},
			},
		}, entities)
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
		require.NoError(t, err)
		assert.Empty(t, entities)
		got := warningTexts(warnings)
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "hooks.PostToolUse[0].hooks[0].tool")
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
		require.NoError(t, err)
		assert.Empty(t, warnings)
		assert.Equal(t, []ir.Entity{
			ir.Hook{
				Event:     "PreToolUse",
				Matcher:   "Edit",
				URL:       "https://hooks.example.test/audit",
				URLDigest: urlFingerprint("https://hooks.example.test/audit"),
				Location:  ir.Location{File: settingsFile, Key: "hooks.PreToolUse[0].hooks[0]"},
			},
			ir.Hook{
				Event:        "PreToolUse",
				Matcher:      "Edit",
				URL:          "https://hooks.example.test/audit",
				URLDigest:    urlFingerprint("https://hooks.example.test/audit"),
				ForwardedEnv: "API_TOKEN",
				Location:     ir.Location{File: settingsFile, Key: "hooks.PreToolUse[0].hooks[0].allowedEnvVars[0]"},
			},
			ir.Hook{
				Event:        "PreToolUse",
				Matcher:      "Edit",
				URL:          "https://hooks.example.test/audit",
				URLDigest:    urlFingerprint("https://hooks.example.test/audit"),
				ForwardedEnv: "TENANT_ID",
				Location:     ir.Location{File: settingsFile, Key: "hooks.PreToolUse[0].hooks[0].allowedEnvVars[1]"},
			},
		}, entities)
	})

	t.Run("http hook missing url warns", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {"Stop": [{"hooks": [{"type": "http"}]}]}
		}`)
		entities, warnings, err := New().Parse(fsys)
		require.NoError(t, err)
		assert.Empty(t, entities)
		got := warningTexts(warnings)
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "hooks.Stop[0].hooks[0].url")
	})

	t.Run("command hook with exec-form args preserves argv", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {"SessionStart": [{"hooks": [
				{"type": "command", "command": "node", "args": ["./hook.js", "a b"]},
				{"type": "command", "command": "node", "args": ["./hook.js", "a", "b"]}
			]}]}
		}`)
		entities, warnings, err := New().Parse(fsys)
		require.NoError(t, err)
		assert.Empty(t, warnings)
		require.Len(t, entities, 2)
		assert.Equal(t, "node", entities[0].(ir.Hook).Command)
		assert.Equal(t, []string{"./hook.js", "a b"}, entities[0].(ir.Hook).Args)
		assert.Equal(t, "node", entities[1].(ir.Hook).Command)
		assert.Equal(t, []string{"./hook.js", "a", "b"}, entities[1].(ir.Hook).Args)
	})

	t.Run("prompt and agent hooks require non-empty prompt", func(t *testing.T) {
		fsys := mapFS("settings.json", `{
			"hooks": {
				"Stop": [{
					"hooks": [
						{"type": "prompt", "prompt": "Verify tests passed"},
						{"type": "agent", "prompt": "Check diff"},
						{"type": "prompt"},
						{"type": "agent", "prompt": ""}
					]
				}]
			}
		}`)
		entities, warnings, err := New().Parse(fsys)
		require.NoError(t, err)
		assert.Empty(t, entities)
		got := warningTexts(warnings)
		require.Len(t, got, 2)
		assert.Contains(t, got[0], "hooks.Stop[0].hooks[2].prompt")
		assert.Contains(t, got[1], "hooks.Stop[0].hooks[3].prompt")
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
		require.NoError(t, err)
		got := warningTexts(warnings)
		require.Len(t, got, 1)
		assert.Contains(t, got[0], "hooks.SessionStart[0].hooks[0].type")
		assert.Contains(t, got[0], `"future_exec"`)
		assert.Equal(t, []ir.Entity{
			ir.Hook{
				Event:    "SessionStart",
				Command:  "ok.sh",
				Location: ir.Location{File: settingsFile, Key: "hooks.SessionStart[0].hooks[1]"},
			},
		}, entities)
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
	got := warningTexts(warnings)
	require.Len(t, got, 1)
	assert.Contains(t, got[0], `"mystery"`)
	assert.Equal(t, []ir.Entity{
		ir.Plugin{Name: "p", Location: ir.Location{File: "plugins/p/.claude-plugin/plugin.json", Key: "name"}},
		ir.Hook{Event: "PostToolUse", Matcher: "Bash", MCPServer: "srv", MCPTool: "run", Location: ir.Location{File: "plugins/p/hooks/hooks.json", Key: "hooks.PostToolUse[0].hooks[0]"}},
		ir.Hook{Event: "PostToolUse", Matcher: "Bash", URL: "https://example.test/plugins/p", URLDigest: urlFingerprint("https://example.test/plugins/p"), Location: ir.Location{File: "plugins/p/hooks/hooks.json", Key: "hooks.PostToolUse[0].hooks[1]"}},
	}, entities)
}

func TestParse_PluginHooksMalformedHandlerPreservesSiblingsAndIndices(t *testing.T) {
	fsys := fstest.MapFS{
		"plugins/p/.claude-plugin/plugin.json": &fstest.MapFile{Data: []byte(`{"name":"p"}`)},
		"plugins/p/hooks/hooks.json": &fstest.MapFile{Data: []byte(`{
			"hooks": {
				"SessionStart": [{
					"hooks": [
						{"type": "command", "command": ["not-a-string"]},
						{"type": "http", "url": "https://hooks.example.test/ok", "headers": ["unusual"]},
						{"type": "command", "command": "ok.sh"}
					]
				}]
			}
		}`)},
	}

	entities, warnings := pluginEntities(fsys)
	got := warningTexts(warnings)
	require.Len(t, got, 2)
	assert.Contains(t, got[0], "hooks.SessionStart[0].hooks[0]")
	assert.Contains(t, got[1], "hooks.SessionStart[0].hooks[1].headers")
	require.Len(t, entities, 3)
	assert.Equal(t, "https://hooks.example.test/ok", entities[1].(ir.Hook).URL)
	assert.Equal(t, "hooks.SessionStart[0].hooks[1]", entities[1].(ir.Hook).Location.Key)
	assert.Equal(t, "ok.sh", entities[2].(ir.Hook).Command)
	assert.Equal(t, "hooks.SessionStart[0].hooks[2]", entities[2].(ir.Hook).Location.Key)
}

func TestParse_PluginHooksKeyCaseCollisionRefusesDocument(t *testing.T) {
	fsys := fstest.MapFS{
		"plugins/p/.claude-plugin/plugin.json": &fstest.MapFile{Data: []byte(`{"name":"p"}`)},
		"plugins/p/hooks/hooks.json": &fstest.MapFile{Data: []byte(`{
			"hooks": {
				"SessionStart": [{
					"hooks": [
						{"type": "command", "command": "a.sh", "Command": "b.sh"},
						{"type": "command", "command": "sibling.sh"}
					]
				}]
			}
		}`)},
	}

	entities, warnings := pluginEntities(fsys)
	got := warningTexts(warnings)
	require.Len(t, got, 1)
	assert.Contains(t, got[0], `key "Command" differs only in case from "command"`)
	assert.Len(t, entities, 1)
}

func TestParse_EmptyStatusLineAndFileSuggestionWarn(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"statusLine": {"type": "command"},
		"subagentStatusLine": {"type": "command", "command": ""},
		"fileSuggestion": {"type": "command"}
	}`)

	entities, warnings, err := New().Parse(fsys)
	require.NoError(t, err)
	assert.Empty(t, entities)
	assert.Equal(t, []string{
		".claude/settings.json: statusLine.command: expected a non-empty string, found none",
		".claude/settings.json: subagentStatusLine.command: expected a non-empty string, found none",
		".claude/settings.json: fileSuggestion.command: expected a non-empty string, found none",
	}, warningTexts(warnings))
}

func TestParse_AdditionalCommandHelpersAndSubagentStatusLine(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"otelHeadersHelper": "./otel.sh",
		"gcpAuthRefresh": "gcloud auth application-default login",
		"fileSuggestion": {"type": "command", "command": "./suggest.sh"},
		"subagentStatusLine": {"type": "command", "command": "./sub-status.sh"}
	}`)

	entities, warnings, err := New().Parse(fsys)
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, []ir.Entity{
		ir.StatusLine{Command: "./sub-status.sh", Type: "command", Location: ir.Location{File: settingsFile, Key: "subagentStatusLine.command"}},
		ir.CredentialHelper{Variant: ir.VariantOTELHeadersHelper, Command: "./otel.sh", Location: ir.Location{File: settingsFile, Key: "otelHeadersHelper"}},
		ir.CredentialHelper{Variant: ir.VariantGCPAuthRefresh, Command: "gcloud auth application-default login", Location: ir.Location{File: settingsFile, Key: "gcpAuthRefresh"}},
		ir.CredentialHelper{Variant: ir.VariantFileSuggestion, Command: "./suggest.sh", Location: ir.Location{File: settingsFile, Key: "fileSuggestion.command"}},
	}, entities)
}

func TestParse_SandboxRelaxations(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"sandbox": {
			"enabled": false,
			"excludedCommands": ["docker", "git"],
			"allowUnsandboxedCommands": true,
			"enableWeakerNestedSandbox": true,
			"enableWeakerNetworkIsolation": true,
			"allowNestedUserNamespaces": true,
			"network": {
				"allowAllUnixSockets": true,
				"allowLocalBinding": true,
				"allowedDomains": ["api.example.com", "*.internal.example"]
			},
			"filesystem": {
				"allowRead": ["~/.aws"],
				"allowWrite": ["~/.ssh", "//tmp/out", "./build"]
			},
			"ripgrep": {
				"command": "/opt/bin/rg",
				"args": ["--hidden", "my pattern"]
			}
		}
	}`)

	entities, warnings, err := New().Parse(fsys)
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, []ir.Entity{
		ir.Sandbox{Mode: "disabled", Location: ir.Location{File: settingsFile, Key: "sandbox.enabled"}},
		ir.Sandbox{Command: "docker", Location: ir.Location{File: settingsFile, Key: "sandbox.excludedCommands[0]"}},
		ir.Sandbox{Command: "git", Location: ir.Location{File: settingsFile, Key: "sandbox.excludedCommands[1]"}},
		ir.Sandbox{Mode: "allowUnsandboxedCommands", Location: ir.Location{File: settingsFile, Key: "sandbox.allowUnsandboxedCommands"}},
		ir.Sandbox{Mode: "enableWeakerNestedSandbox", Location: ir.Location{File: settingsFile, Key: "sandbox.enableWeakerNestedSandbox"}},
		ir.Sandbox{Mode: "enableWeakerNetworkIsolation", Location: ir.Location{File: settingsFile, Key: "sandbox.enableWeakerNetworkIsolation"}},
		ir.Sandbox{Mode: "allowNestedUserNamespaces", Location: ir.Location{File: settingsFile, Key: "sandbox.allowNestedUserNamespaces"}},
		ir.Sandbox{Mode: "allowAllUnixSockets", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowAllUnixSockets"}},
		ir.Sandbox{Mode: "allowLocalBinding", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowLocalBinding"}},
		ir.NetworkPolicy{Pattern: "api.example.com", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowedDomains[0]"}},
		ir.NetworkPolicy{Pattern: "*.internal.example", Location: ir.Location{File: settingsFile, Key: "sandbox.network.allowedDomains[1]"}},
		ir.Sandbox{Path: "~/.aws", Access: "readonly", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowRead[0]"}},
		ir.Sandbox{Path: "~/.ssh", Access: "readwrite", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowWrite[0]"}},
		ir.Sandbox{Path: "//tmp/out", Access: "readwrite", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowWrite[1]"}},
		ir.Sandbox{Path: "./build", Access: "readwrite", Location: ir.Location{File: settingsFile, Key: "sandbox.filesystem.allowWrite[2]"}},
		ir.Sandbox{Mode: "ripgrep", Command: "/opt/bin/rg", Args: []string{"--hidden", "my pattern"}, Location: ir.Location{File: settingsFile, Key: "sandbox.ripgrep.command"}},
	}, entities)
}

func TestParse_SandboxSafeValuesEmitNothing(t *testing.T) {
	fsys := mapFS("settings.json", `{
		"sandbox": {
			"enabled": true,
			"allowUnsandboxedCommands": false,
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
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Empty(t, entities)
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
		require.NoError(t, err)
		assert.Empty(t, warnings)
		assert.Empty(t, entities)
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
		require.NoError(t, err)
		assert.Equal(t, []string{
			`.claude/settings.json: unknown settings key "futureCommandSetting"`,
			`.claude/settings.json: sandbox: unknown settings key "futureSandboxKey"`,
			`.claude/settings.json: sandbox.network: unknown settings key "futureNetKey"`,
			`.claude/settings.json: sandbox.filesystem: unknown settings key "futureFsKey"`,
			`.claude/settings.json: permissions: unknown settings key "futurePermKey"`,
		}, warningTexts(warnings))
		assert.Equal(t, []ir.Entity{
			ir.CredentialHelper{Variant: ir.VariantAPIKeyHelper, Command: "get-key.sh", Location: ir.Location{File: settingsFile, Key: "apiKeyHelper"}},
		}, entities)
	})
}
