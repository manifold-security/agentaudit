package claude

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/manifold-security/agentaudit/adapter"
)

// knownSettingsKeys enumerates the documented top-level keys of Claude Code's
// settings files (derived from Claude Code's settings schema). Keys outside
// this set emit a warning so a newly introduced Claude Code setting never
// reads as a clean scan.
var knownSettingsKeys = map[string]bool{
	"$schema":                           true,
	"advisorModel":                      true,
	"agent":                             true,
	"agentPushNotifEnabled":             true,
	"allowAllClaudeAiMcps":              true,
	"allowManagedHooksOnly":             true,
	"allowManagedMcpServersOnly":        true,
	"allowManagedPermissionRulesOnly":   true,
	"allowedChannelPlugins":             true,
	"allowedHttpHookUrls":               true,
	"allowedMcpServers":                 true,
	"alwaysThinkingEnabled":             true,
	"apiKeyHelper":                      true,
	"attribution":                       true,
	"autoCompactEnabled":                true,
	"autoMemoryDirectory":               true,
	"autoMemoryEnabled":                 true,
	"autoMode":                          true,
	"autoScrollEnabled":                 true,
	"autoUpdatesChannel":                true,
	"availableModels":                   true,
	"awaySummaryEnabled":                true,
	"awsAuthRefresh":                    true,
	"awsCredentialExport":               true,
	"axScreenReader":                    true,
	"blockedMarketplaces":               true,
	"bypassPermissions":                 true,
	"channelsEnabled":                   true,
	"claudeMd":                          true,
	"claudeMdExcludes":                  true,
	"cleanupPeriodDays":                 true,
	"companyAnnouncements":              true,
	"defaultShell":                      true,
	"deniedMcpServers":                  true,
	"disableAgentView":                  true,
	"disableAllHooks":                   true,
	"disableArtifact":                   true,
	"disableAutoMode":                   true,
	"disableBundledSkills":              true,
	"disableClaudeAiConnectors":         true,
	"disableDeepLinkRegistration":       true,
	"disableRemoteControl":              true,
	"disableSideloadFlags":              true,
	"disableSkillShellExecution":        true,
	"disableWorkflows":                  true,
	"disabledMcpjsonServers":            true,
	"editorMode":                        true,
	"effortLevel":                       true,
	"enableAllProjectMcpServers":        true,
	"enabledMcpjsonServers":             true,
	"enabledPlugins":                    true,
	"enforceAvailableModels":            true,
	"env":                               true,
	"extraKnownMarketplaces":            true,
	"fallbackModel":                     true,
	"fastMode":                          true,
	"fastModePerSessionOptIn":           true,
	"feedbackSurveyRate":                true,
	"fileCheckpointingEnabled":          true,
	"fileSuggestion":                    true,
	"footerLinksRegexes":                true,
	"forceLoginMethod":                  true,
	"forceLoginOrgUUID":                 true,
	"forceRemoteSettingsRefresh":        true,
	"gcpAuthRefresh":                    true,
	"hooks":                             true,
	"httpHookAllowedEnvVars":            true,
	"includeCoAuthoredBy":               true,
	"includeGitInstructions":            true,
	"inputNeededNotifEnabled":           true,
	"language":                          true,
	"leftArrowOpensAgents":              true,
	"managedMcpServers":                 true,
	"maxSkillDescriptionChars":          true,
	"minimumVersion":                    true,
	"model":                             true,
	"modelOverrides":                    true,
	"otelHeadersHelper":                 true,
	"outputStyle":                       true,
	"parentSettingsBehavior":            true,
	"permissions":                       true,
	"plansDirectory":                    true,
	"pluginConfigs":                     true,
	"pluginSuggestionMarketplaces":      true,
	"pluginTrustMessage":                true,
	"policyHelper":                      true,
	"prUrlTemplate":                     true,
	"preferredNotifChannel":             true,
	"prefersReducedMotion":              true,
	"remoteControlAtStartup":            true,
	"requiredMaximumVersion":            true,
	"requiredMinimumVersion":            true,
	"respectGitignore":                  true,
	"respondToBashCommands":             true,
	"sandbox":                           true,
	"showClearContextOnPlanAccept":      true,
	"showThinkingSummaries":             true,
	"showTurnDuration":                  true,
	"skillListingBudgetFraction":        true,
	"skillOverrides":                    true,
	"skipDangerousModePermissionPrompt": true,
	"skipWebFetchPreflight":             true,
	"skippedMarketplaces":               true,
	"skippedPlugins":                    true,
	"spinnerTipsEnabled":                true,
	"spinnerTipsOverride":               true,
	"spinnerVerbs":                      true,
	"sshConfigs":                        true,
	"sshHostAllowlist":                  true,
	"statusLine":                        true,
	"strictKnownMarketplaces":           true,
	"strictPluginOnlyCustomization":     true,
	"subagentStatusLine":                true,
	"syntaxHighlightingDisabled":        true,
	"teammateMode":                      true,
	"terminalProgressBarEnabled":        true,
	"theme":                             true,
	"tui":                               true,
	"useAutoModeDuringPlan":             true,
	"verbose":                           true,
	"viewMode":                          true,
	"voice":                             true,
	"voiceEnabled":                      true,
	"wheelScrollAccelerationEnabled":    true,
	"workflowKeywordTriggerEnabled":     true,
	"worktree":                          true,
	"wslInheritsWindowsSettings":        true,
}

var knownSandboxKeys = map[string]bool{
	"allowAppleEvents":             true,
	"allowNestedUserNamespaces":    true,
	"allowUnsandboxedCommands":     true,
	"autoAllowBashIfSandboxed":     true,
	"bwrapPath":                    true,
	"credentials":                  true,
	"enableWeakerNestedSandbox":    true,
	"enableWeakerNetworkIsolation": true,
	"enabled":                      true,
	"enabledPlatforms":             true,
	"excludedCommands":             true,
	"failIfUnavailable":            true,
	"filesystem":                   true,
	"ignoreViolations":             true,
	"network":                      true,
	"ripgrep":                      true,
	"socatPath":                    true,
}

var knownSandboxNetworkKeys = map[string]bool{
	"allowAllUnixSockets":     true,
	"allowLocalBinding":       true,
	"allowMachLookup":         true,
	"allowManagedDomainsOnly": true,
	"allowUnixSockets":        true,
	"allowedDomains":          true,
	"deniedDomains":           true,
	"httpProxyPort":           true,
	"socksProxyPort":          true,
	"strictAllowlist":         true,
}

var knownSandboxFilesystemKeys = map[string]bool{
	"allowManagedReadPathsOnly": true,
	"allowRead":                 true,
	"allowWrite":                true,
	"denyRead":                  true,
	"denyWrite":                 true,
}

var knownPermissionsKeys = map[string]bool{
	"additionalDirectories":                true,
	"allow":                                true,
	"ask":                                  true,
	"blockReadsOutsideWorkingDirectories":  true,
	"blockWritesOutsideWorkingDirectories": true,
	"defaultMode":                          true,
	"deny":                                 true,
	"disableAutoMode":                      true,
	"disableBypassPermissionsMode":         true,
}

// unknownSettingsKeyWarnings reports any key in data (at top level or inside
// sandbox/permissions objects) that is not in the known Claude Code schema.
// Warnings are emitted in deterministic sorted order and do not suppress the
// file's parsed entities.
func unknownSettingsKeyWarnings(data []byte, file string) []adapter.Warning {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || len(top) == 0 {
		return nil
	}

	var warnings []adapter.Warning
	warnings = append(warnings, unknownKeysIn(top, knownSettingsKeys, file, "")...)

	if raw, ok := top["sandbox"]; ok {
		var sb map[string]json.RawMessage
		if err := json.Unmarshal(raw, &sb); err == nil && len(sb) > 0 {
			warnings = append(warnings, unknownKeysIn(sb, knownSandboxKeys, file, "sandbox")...)
			if netRaw, ok := sb["network"]; ok {
				var netMap map[string]json.RawMessage
				if err := json.Unmarshal(netRaw, &netMap); err == nil && len(netMap) > 0 {
					warnings = append(warnings, unknownKeysIn(netMap, knownSandboxNetworkKeys, file, "sandbox.network")...)
				}
			}
			if fsRaw, ok := sb["filesystem"]; ok {
				var fsMap map[string]json.RawMessage
				if err := json.Unmarshal(fsRaw, &fsMap); err == nil && len(fsMap) > 0 {
					warnings = append(warnings, unknownKeysIn(fsMap, knownSandboxFilesystemKeys, file, "sandbox.filesystem")...)
				}
			}
		}
	}

	if raw, ok := top["permissions"]; ok {
		var perms map[string]json.RawMessage
		if err := json.Unmarshal(raw, &perms); err == nil && len(perms) > 0 {
			warnings = append(warnings, unknownKeysIn(perms, knownPermissionsKeys, file, "permissions")...)
		}
	}

	return warnings
}

func unknownKeysIn(obj map[string]json.RawMessage, known map[string]bool, file, prefix string) []adapter.Warning {
	var unknown []string
	for k := range obj {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)

	warnings := make([]adapter.Warning, 0, len(unknown))
	for _, k := range unknown {
		var err error
		if prefix == "" {
			err = fmt.Errorf("unknown settings key %q", k)
		} else {
			err = fmt.Errorf("%s: unknown settings key %q", prefix, k)
		}
		warnings = append(warnings, adapter.Warning{File: file, Err: err})
	}
	return warnings
}
