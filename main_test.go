package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func TestCapabilities_AdvertisesEveryHandler(t *testing.T) {
	caps := plugin.NewSimpleAdapter(slackCollector{}).Capabilities()
	assert.Equal(t, "slack", caps.Source)
	for _, want := range []string{typeWorkspaceAudit, typeMFAEnforcement, typeChannelRetention} {
		assert.Contains(t, caps.SupportedTypes, want)
	}
}

func TestFixtureMode_BuildsEnvelope(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "slack_mfa_enforcement.json"), []byte(`[
	  {"name":"alice@acme.com","compliant":true,"detail":{"two_factor_type":"totp"}},
	  {"name":"bob@acme.com","compliant":false,"reason":"2fa not enabled"}
	]`), 0o644))
	t.Setenv(envFixture, dir)

	out, err := (slackCollector{}).Handlers()[1].Handle(context.Background(), plugin.EvidenceRef{Type: typeMFAEnforcement})
	require.NoError(t, err)
	m := out.(map[string]any)
	members := m["members"].([]item)
	assert.Len(t, members, 2)
	assert.False(t, members[1].Compliant)
}

func TestProbe_PassesWithFixtureDir(t *testing.T) {
	t.Setenv(envFixture, t.TempDir())
	require.NoError(t, (slackCollector{}).Probe(context.Background()))
}

func TestClassifyAuditAction_FlagsHighRisk(t *testing.T) {
	for _, a := range []string{"app_added", "user_admin_added", "guest_invited", "tokens_revoked", "owner_transferred"} {
		c, _ := classifyAuditAction(a)
		assert.False(t, c, "action %s should be flagged", a)
	}
	c, _ := classifyAuditAction("file_uploaded")
	assert.True(t, c)
}

func TestLoadFixture_FailsOnMalformedJSON(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "slack_mfa_enforcement.json"), []byte("{not json"), 0o644))
	t.Setenv(envFixture, dir)
	_, err := (slackCollector{}).Handlers()[1].Handle(context.Background(), plugin.EvidenceRef{Type: typeMFAEnforcement})
	require.Error(t, err)
}
