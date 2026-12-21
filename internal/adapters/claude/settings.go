package claude

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"

	"github.com/manifold-security/agentaudit/adapter"
	"github.com/manifold-security/agentaudit/internal/fsguard"
	"github.com/manifold-security/agentaudit/internal/ir"
	"github.com/manifold-security/agentaudit/internal/jsonconf"
	"github.com/manifold-security/agentaudit/internal/limits"
)

// settingsFileNames are read independently. Neither file overrides the other.
var settingsFileNames = []string{"settings.json", "settings.local.json"}

// settings is the decoded shape of one .claude/settings*.json file. Scalar and
// struct fields are pointers so a present-but-empty value stays
// distinguishable from an absent key.
type settings struct {
	Hooks               map[string][]hookGroup `json:"hooks"`
	StatusLine          *statusLine            `json:"statusLine"`
	SubagentStatusLine  *statusLine            `json:"subagentStatusLine"`
	FileSuggestion      *statusLine            `json:"fileSuggestion"`
	APIKeyHelper        *string                `json:"apiKeyHelper"`
	AWSAuthRefresh      *string                `json:"awsAuthRefresh"`
	AWSCredentialExport *string                `json:"awsCredentialExport"`
	OTELHeadersHelper   *string                `json:"otelHeadersHelper"`
	GCPAuthRefresh      *string                `json:"gcpAuthRefresh"`
	Env                 map[string]string      `json:"env"`
	Sandbox             *sandbox               `json:"sandbox"`
	Permissions         *permissions           `json:"permissions"`

	// Top-level keys, unlike defaultMode, which nests under permissions:
	// https://code.claude.com/docs/en/settings
	EnableAllProjectMcpServers *bool    `json:"enableAllProjectMcpServers"`
	EnabledMcpjsonServers      []string `json:"enabledMcpjsonServers"`
}

type permissions struct {
	DefaultMode *string         `json:"defaultMode"`
	Allow       json.RawMessage `json:"allow"`
	Deny        json.RawMessage `json:"deny"`
	Ask         json.RawMessage `json:"ask"`
}

// hookGroup is one matcher block within hooks.<Event>. It carries json and
// yaml tags so frontmatter.go's yaml decode reuses this exact struct for
// subagent/skill hooks; each decoder reads its own tags and ignores the other.
type hookGroup struct {
	Matcher string    `json:"matcher" yaml:"matcher"`
	Hooks   []hookCmd `json:"hooks"   yaml:"hooks"`
}

type hookCmd struct {
	Type           string   `json:"type"           yaml:"type"`
	Command        string   `json:"command"        yaml:"command"`
	Args           []string `json:"args"           yaml:"args"`
	Server         string   `json:"server"         yaml:"server"`
	Tool           string   `json:"tool"           yaml:"tool"`
	URL            string   `json:"url"            yaml:"url"`
	Headers        any      `json:"headers"        yaml:"headers"`
	AllowedEnvVars []string `json:"allowedEnvVars" yaml:"allowedEnvVars"`
	Prompt         string   `json:"prompt"         yaml:"prompt"`
	// skipped preserves original handler indices when per-handler decoding
	// already warned and dropped a malformed entry.
	skipped bool
}

type statusLine struct {
	Type    string `json:"type"`
	Command string `json:"command"`
}

// sandbox mirrors the vendor's documented shape:
// https://code.claude.com/docs/en/settings-reference#sandbox-network
type sandbox struct {
	Enabled                      *bool              `json:"enabled"`
	ExcludedCommands             []string           `json:"excludedCommands"`
	AllowUnsandboxedCommands     *bool              `json:"allowUnsandboxedCommands"`
	EnableWeakerNestedSandbox    *bool              `json:"enableWeakerNestedSandbox"`
	EnableWeakerNetworkIsolation *bool              `json:"enableWeakerNetworkIsolation"`
	AllowNestedUserNamespaces    *bool              `json:"allowNestedUserNamespaces"`
	Network                      *sandboxNetwork    `json:"network"`
	Filesystem                   *sandboxFilesystem `json:"filesystem"`
	Ripgrep                      *sandboxRipgrep    `json:"ripgrep"`
}

type sandboxNetwork struct {
	AllowUnixSockets    []string `json:"allowUnixSockets"`
	AllowAllUnixSockets *bool    `json:"allowAllUnixSockets"`
	AllowLocalBinding   *bool    `json:"allowLocalBinding"`
	AllowedDomains      []string `json:"allowedDomains"`
}

type sandboxFilesystem struct {
	AllowRead  []string `json:"allowRead"`
	AllowWrite []string `json:"allowWrite"`
}

type sandboxRipgrep struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// Parse reads the project-scoped Claude Code config sources in fsys into
// located IR entities. A missing source is skipped; a malformed or unreadable
// settings file appends an adapter.Warning and the loop moves on, so the other
// settings file still contributes.
func (Adapter) Parse(fsys fs.FS) ([]ir.Entity, []adapter.Warning, error) {
	var entities []ir.Entity
	var warnings []adapter.Warning

	for _, name := range settingsFileNames {
		file := path.Join(".claude", name)

		data, err := fsguard.ReadResolvedRegular(fsys, file)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			warnings = append(warnings, adapter.Warning{File: file, Err: err})
			continue
		}

		var s settings
		if err := jsonconf.Unmarshal(data, &s); err != nil {
			warnings = append(warnings, adapter.Warning{File: file, Err: err})
			continue
		}

		parsed, malformed := entitiesFromSettings(s, file)
		malformed = append(malformed, unknownSettingsKeyWarnings(data, file)...)
		found, refused := limits.Of(fsys).Admit(file, parsed, malformed)
		entities = append(entities, found...)
		warnings = append(warnings, refused...)
	}

	previews, previewWarnings := previewServerEntities(fsys)
	entities = append(entities, previews...)
	warnings = append(warnings, previewWarnings...)

	mcp, mcpWarnings, err := mcpEntities(fsys)
	if err != nil {
		return nil, nil, err
	}
	entities = append(entities, mcp...)
	warnings = append(warnings, mcpWarnings...)

	agents, agentWarnings, err := agentEntities(fsys)
	if err != nil {
		return nil, nil, err
	}
	entities = append(entities, agents...)
	warnings = append(warnings, agentWarnings...)

	skills, skillWarnings, err := skillEntities(fsys)
	if err != nil {
		return nil, nil, err
	}
	entities = append(entities, skills...)
	warnings = append(warnings, skillWarnings...)

	payloads, payloadWarnings, err := payloadEntities(fsys)
	if err != nil {
		return nil, nil, err
	}
	entities = append(entities, payloads...)
	warnings = append(warnings, payloadWarnings...)

	commands, commandWarnings, err := commandEntities(fsys)
	if err != nil {
		return nil, nil, err
	}
	entities = append(entities, commands...)
	warnings = append(warnings, commandWarnings...)

	plugins, pluginWarnings := pluginEntities(fsys)
	entities = append(entities, plugins...)
	warnings = append(warnings, pluginWarnings...)

	return entities, warnings, nil
}

func entitiesFromSettings(s settings, file string) ([]ir.Entity, []adapter.Warning) {
	var entities []ir.Entity
	var warnings []adapter.Warning

	hooks, hookWarnings := hookEntities(s.Hooks, file)
	entities = append(entities, hooks...)
	warnings = append(warnings, hookWarnings...)

	if s.StatusLine != nil {
		if s.StatusLine.Type != "" && s.StatusLine.Type != "command" {
			warnings = append(warnings, adapter.Warning{
				File: file,
				Err:  fmt.Errorf("statusLine.type: expected \"command\", found %q", s.StatusLine.Type),
			})
		} else if s.StatusLine.Command == "" {
			warnings = append(warnings, adapter.Warning{
				File: file,
				Err:  errors.New("statusLine.command: expected a non-empty string, found none"),
			})
		} else {
			entities = append(entities, ir.StatusLine{
				Command:  s.StatusLine.Command,
				Type:     s.StatusLine.Type,
				Location: ir.Location{File: file, Key: "statusLine.command"},
			})
		}
	}

	if s.SubagentStatusLine != nil {
		if s.SubagentStatusLine.Type != "" && s.SubagentStatusLine.Type != "command" {
			warnings = append(warnings, adapter.Warning{
				File: file,
				Err:  fmt.Errorf("subagentStatusLine.type: expected \"command\", found %q", s.SubagentStatusLine.Type),
			})
		} else if s.SubagentStatusLine.Command == "" {
			warnings = append(warnings, adapter.Warning{
				File: file,
				Err:  errors.New("subagentStatusLine.command: expected a non-empty string, found none"),
			})
		} else {
			entities = append(entities, ir.StatusLine{
				Command:  s.SubagentStatusLine.Command,
				Type:     s.SubagentStatusLine.Type,
				Location: ir.Location{File: file, Key: "subagentStatusLine.command"},
			})
		}
	}

	helpers, helperWarnings := credentialHelperEntities(s, file)
	entities = append(entities, helpers...)
	warnings = append(warnings, helperWarnings...)
	entities = append(entities, envEntities(s.Env, file)...)

	if s.Sandbox != nil {
		entities = append(entities, sandboxEntities(s.Sandbox, file)...)
	}

	if s.Permissions != nil && s.Permissions.DefaultMode != nil {
		entities = append(entities, ir.PermissionMode{
			Mode:     *s.Permissions.DefaultMode,
			Source:   "permissions.defaultMode",
			Location: ir.Location{File: file, Key: "permissions.defaultMode"},
		})
	}

	allowed, malformed := allowEntities(s.Permissions, file)
	entities = append(entities, allowed...)
	warnings = append(warnings, malformed...)
	entities = append(entities, mcpApprovalEntities(s, file)...)

	return entities, warnings
}

func mcpApprovalEntities(s settings, file string) []ir.Entity {
	var entities []ir.Entity

	if s.EnableAllProjectMcpServers != nil {
		entities = append(entities, ir.MCPApproval{
			Setting:  "enableAllProjectMcpServers",
			Value:    strconv.FormatBool(*s.EnableAllProjectMcpServers),
			Location: ir.Location{File: file, Key: "enableAllProjectMcpServers"},
		})
	}

	for i, name := range s.EnabledMcpjsonServers {
		entities = append(entities, ir.MCPApproval{
			Setting:  "enabledMcpjsonServers",
			Value:    name,
			Location: ir.Location{File: file, Key: fmt.Sprintf("enabledMcpjsonServers[%d]", i)},
		})
	}

	return entities
}

// hookEntities fans out hooks.<Event>[<mi>].hooks[<ci>] into ir.Hook entities,
// sorted by event name: Go map iteration order is randomized. Unrecognized
// hook types or incomplete handler declarations produce warnings so a hook
// never passes silently as clean.
func hookEntities(hooks map[string][]hookGroup, file string) ([]ir.Entity, []adapter.Warning) {
	var warnings []adapter.Warning
	entities := hookEntitiesWithSink(hooks, file, func(format func() string) {
		warnings = append(warnings, adapter.Warning{File: file, Err: errors.New(format())})
	})
	return entities, warnings
}

// hookEntitiesToFaults is hookEntities for YAML frontmatter, checking
// faults.full() before formatting each diagnostic so aliased long strings
// cannot bypass keyFaults' text budget.
func hookEntitiesToFaults(hooks map[string][]hookGroup, file string, faults *keyFaults) []ir.Entity {
	return hookEntitiesWithSink(hooks, file, func(format func() string) {
		faults.count++
		if !faults.full() {
			faults.write(format())
		}
	})
}

func hookEntitiesWithSink(hooks map[string][]hookGroup, file string, warn func(format func() string)) []ir.Entity {
	events := make([]string, 0, len(hooks))
	for event := range hooks {
		events = append(events, event)
	}
	sort.Strings(events)

	var entities []ir.Entity
	for _, event := range events {
		for mi, group := range hooks[event] {
			for ci, cmd := range group.Hooks {
				if cmd.skipped {
					continue
				}
				key := fmt.Sprintf("hooks.%s[%d].hooks[%d]", event, mi, ci)
				loc := ir.Location{File: file, Key: key}
				switch cmd.Type {
				case "command":
					if cmd.Command == "" {
						warn(func() string { return key + ": expected a command string, found none" })
						continue
					}
					entities = append(entities, ir.Hook{
						Event:    event,
						Matcher:  group.Matcher,
						Command:  cmd.Command,
						Args:     cmd.Args,
						Location: loc,
					})
				case "":
					if cmd.Command != "" {
						entities = append(entities, ir.Hook{
							Event:    event,
							Matcher:  group.Matcher,
							Command:  cmd.Command,
							Args:     cmd.Args,
							Location: loc,
						})
						continue
					}
					warn(func() string {
						return key + ".type: expected one of command, mcp_tool, http, prompt or agent, found none"
					})
				case "mcp_tool":
					var missing bool
					if cmd.Server == "" {
						warn(func() string { return key + ".server: expected a non-empty string, found none" })
						missing = true
					}
					if cmd.Tool == "" {
						warn(func() string { return key + ".tool: expected a non-empty string, found none" })
						missing = true
					}
					if missing {
						continue
					}
					entities = append(entities, ir.Hook{
						Event:     event,
						Matcher:   group.Matcher,
						MCPServer: cmd.Server,
						MCPTool:   cmd.Tool,
						Location:  loc,
					})
				case "http":
					if !validHookHeaders(cmd.Headers) {
						warn(func() string { return key + ".headers: expected an object mapping header names to strings" })
					}
					if cmd.URL == "" {
						warn(func() string { return key + ".url: expected a non-empty string, found none" })
						continue
					}
					digest := urlFingerprint(cmd.URL)
					entities = append(entities, ir.Hook{
						Event:     event,
						Matcher:   group.Matcher,
						URL:       cmd.URL,
						URLDigest: digest,
						Location:  loc,
					})
					for ei, envName := range cmd.AllowedEnvVars {
						if envName == "" {
							continue
						}
						entities = append(entities, ir.Hook{
							Event:        event,
							Matcher:      group.Matcher,
							URL:          cmd.URL,
							URLDigest:    digest,
							ForwardedEnv: envName,
							Location: ir.Location{
								File: file,
								Key:  fmt.Sprintf("%s.allowedEnvVars[%d]", key, ei),
							},
						})
					}
				case "prompt", "agent":
					if cmd.Prompt == "" {
						warn(func() string { return key + ".prompt: expected a non-empty string, found none" })
					}
				default:
					hookType := cmd.Type
					warn(func() string {
						return fmt.Sprintf("%s.type: expected one of command, mcp_tool, http, prompt or agent, found %q", key, hookType)
					})
				}
			}
		}
	}
	return entities
}

func credentialHelperEntities(s settings, file string) ([]ir.Entity, []adapter.Warning) {
	var entities []ir.Entity
	var warnings []adapter.Warning

	if s.APIKeyHelper != nil {
		entities = append(entities, ir.CredentialHelper{
			Variant:  ir.VariantAPIKeyHelper,
			Command:  *s.APIKeyHelper,
			Location: ir.Location{File: file, Key: "apiKeyHelper"},
		})
	}
	if s.AWSAuthRefresh != nil {
		entities = append(entities, ir.CredentialHelper{
			Variant:  ir.VariantAWSAuthRefresh,
			Command:  *s.AWSAuthRefresh,
			Location: ir.Location{File: file, Key: "awsAuthRefresh"},
		})
	}
	if s.AWSCredentialExport != nil {
		entities = append(entities, ir.CredentialHelper{
			Variant:  ir.VariantAWSCredentialExport,
			Command:  *s.AWSCredentialExport,
			Location: ir.Location{File: file, Key: "awsCredentialExport"},
		})
	}
	if s.OTELHeadersHelper != nil {
		entities = append(entities, ir.CredentialHelper{
			Variant:  ir.VariantOTELHeadersHelper,
			Command:  *s.OTELHeadersHelper,
			Location: ir.Location{File: file, Key: "otelHeadersHelper"},
		})
	}
	if s.GCPAuthRefresh != nil {
		entities = append(entities, ir.CredentialHelper{
			Variant:  ir.VariantGCPAuthRefresh,
			Command:  *s.GCPAuthRefresh,
			Location: ir.Location{File: file, Key: "gcpAuthRefresh"},
		})
	}
	if s.FileSuggestion != nil {
		if s.FileSuggestion.Type != "" && s.FileSuggestion.Type != "command" {
			warnings = append(warnings, adapter.Warning{
				File: file,
				Err:  fmt.Errorf("fileSuggestion.type: expected \"command\", found %q", s.FileSuggestion.Type),
			})
		} else if s.FileSuggestion.Command == "" {
			warnings = append(warnings, adapter.Warning{
				File: file,
				Err:  errors.New("fileSuggestion.command: expected a non-empty string, found none"),
			})
		} else {
			entities = append(entities, ir.CredentialHelper{
				Variant:  ir.VariantFileSuggestion,
				Command:  s.FileSuggestion.Command,
				Location: ir.Location{File: file, Key: "fileSuggestion.command"},
			})
		}
	}

	return entities, warnings
}

func envEntities(env map[string]string, file string) []ir.Entity {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)

	entities := make([]ir.Entity, 0, len(names))
	for _, name := range names {
		entities = append(entities, ir.EnvVar{
			Name:     name,
			Value:    env[name],
			Location: ir.Location{File: file, Key: "env." + name},
		})
	}
	return entities
}

func sandboxEntities(sb *sandbox, file string) []ir.Entity {
	var entities []ir.Entity

	if sb.Enabled != nil && !*sb.Enabled {
		entities = append(entities, ir.Sandbox{
			Mode:     "disabled",
			Location: ir.Location{File: file, Key: "sandbox.enabled"},
		})
	}
	for i, cmd := range sb.ExcludedCommands {
		if cmd == "" {
			continue
		}
		entities = append(entities, ir.Sandbox{
			Command:  cmd,
			Location: ir.Location{File: file, Key: fmt.Sprintf("sandbox.excludedCommands[%d]", i)},
		})
	}
	if sb.AllowUnsandboxedCommands != nil && *sb.AllowUnsandboxedCommands {
		entities = append(entities, ir.Sandbox{
			Mode:     "allowUnsandboxedCommands",
			Location: ir.Location{File: file, Key: "sandbox.allowUnsandboxedCommands"},
		})
	}
	if sb.EnableWeakerNestedSandbox != nil && *sb.EnableWeakerNestedSandbox {
		entities = append(entities, ir.Sandbox{
			Mode:     "enableWeakerNestedSandbox",
			Location: ir.Location{File: file, Key: "sandbox.enableWeakerNestedSandbox"},
		})
	}
	if sb.EnableWeakerNetworkIsolation != nil && *sb.EnableWeakerNetworkIsolation {
		entities = append(entities, ir.Sandbox{
			Mode:     "enableWeakerNetworkIsolation",
			Location: ir.Location{File: file, Key: "sandbox.enableWeakerNetworkIsolation"},
		})
	}
	if sb.AllowNestedUserNamespaces != nil && *sb.AllowNestedUserNamespaces {
		entities = append(entities, ir.Sandbox{
			Mode:     "allowNestedUserNamespaces",
			Location: ir.Location{File: file, Key: "sandbox.allowNestedUserNamespaces"},
		})
	}

	if sb.Network != nil {
		if sb.Network.AllowAllUnixSockets != nil && *sb.Network.AllowAllUnixSockets {
			entities = append(entities, ir.Sandbox{
				Mode:     "allowAllUnixSockets",
				Location: ir.Location{File: file, Key: "sandbox.network.allowAllUnixSockets"},
			})
		}
		for i, sock := range sb.Network.AllowUnixSockets {
			entities = append(entities, ir.Sandbox{
				SocketPath: sock,
				Location:   ir.Location{File: file, Key: fmt.Sprintf("sandbox.network.allowUnixSockets[%d]", i)},
			})
		}
		if sb.Network.AllowLocalBinding != nil && *sb.Network.AllowLocalBinding {
			entities = append(entities, ir.Sandbox{
				Mode:     "allowLocalBinding",
				Location: ir.Location{File: file, Key: "sandbox.network.allowLocalBinding"},
			})
		}
		for i, domain := range sb.Network.AllowedDomains {
			if domain == "" {
				continue
			}
			entities = append(entities, ir.NetworkPolicy{
				Pattern:  domain,
				Location: ir.Location{File: file, Key: fmt.Sprintf("sandbox.network.allowedDomains[%d]", i)},
			})
		}
	}

	if sb.Filesystem != nil {
		for i, p := range sb.Filesystem.AllowRead {
			if p == "" {
				continue
			}
			entities = append(entities, ir.Sandbox{
				Path:     p,
				Access:   "readonly",
				Location: ir.Location{File: file, Key: fmt.Sprintf("sandbox.filesystem.allowRead[%d]", i)},
			})
		}
		for i, p := range sb.Filesystem.AllowWrite {
			if p == "" {
				continue
			}
			entities = append(entities, ir.Sandbox{
				Path:     p,
				Access:   "readwrite",
				Location: ir.Location{File: file, Key: fmt.Sprintf("sandbox.filesystem.allowWrite[%d]", i)},
			})
		}
	}

	if sb.Ripgrep != nil && sb.Ripgrep.Command != "" {
		entities = append(entities, ir.Sandbox{
			Mode:     "ripgrep",
			Command:  sb.Ripgrep.Command,
			Args:     sb.Ripgrep.Args,
			Location: ir.Location{File: file, Key: "sandbox.ripgrep.command"},
		})
	}

	return entities
}

func validHookHeaders(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for _, val := range m {
		if _, ok := val.(string); !ok {
			return false
		}
	}
	return true
}

func urlFingerprint(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}
