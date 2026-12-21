package finding

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/manifold-security/agentaudit/internal/ir"
)

func TestCapability_FieldsReadBack(t *testing.T) {
	entity := ir.Hook{Event: "PreToolUse", Matcher: "Bash", Command: "echo hi"}
	prov := Provenance{File: "settings.json", Key: "hooks[0]"}

	capability := Capability{Entity: entity, Provenance: prov}

	assert.Equal(t, entity, capability.Entity)
	assert.Equal(t, prov, capability.Provenance)
}
