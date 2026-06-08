// concord-plugin-slack emits workspace audit, MFA enforcement, and retention evidence for Concord.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	plugin "github.com/concord-dev/concord/pkg/plugin"
	"github.com/concord-dev/concord/pkg/plugin/evidence"
)

const (
	source  = "slack"
	version = "v0.1.0"

	typeWorkspaceAudit  = "slack_workspace_audit"
	typeMFAEnforcement  = "slack_mfa_enforcement"
	typeChannelRetention = "slack_channel_retention"

	envToken   = "SLACK_BOT_TOKEN"
	envFixture = "CONCORD_SLACK_FIXTURE_DIR"
)

type slackCollector struct{}

func (slackCollector) Source() string  { return source }
func (slackCollector) Version() string { return version }

func (slackCollector) Probe(_ context.Context) error {
	if os.Getenv(envFixture) != "" {
		return nil
	}
	if os.Getenv(envToken) == "" {
		return fmt.Errorf("set %s for live mode, or %s for offline mode", envToken, envFixture)
	}
	return nil
}

func (slackCollector) Handlers() []plugin.TypeHandler {
	return []plugin.TypeHandler{
		{Type: typeWorkspaceAudit, Description: "Recent workspace audit events", Handle: handleWorkspaceAudit},
		{Type: typeMFAEnforcement, Description: "Two-factor enforcement state for every member", Handle: handleMFAEnforcement},
		{Type: typeChannelRetention, Description: "Message retention setting per channel", Handle: handleChannelRetention},
	}
}

func handleWorkspaceAudit(_ context.Context, ref plugin.EvidenceRef) (any, error) {
	if items, ok := loadFixture(ref); ok {
		return wrap(items, "events")
	}
	return nil, errors.New("slack: live API client lands in v0.2.0; supply params.fixture or " + envFixture)
}

func handleMFAEnforcement(_ context.Context, ref plugin.EvidenceRef) (any, error) {
	if items, ok := loadFixture(ref); ok {
		return wrap(items, "members")
	}
	return nil, errors.New("slack: live API client lands in v0.2.0; supply params.fixture or " + envFixture)
}

func handleChannelRetention(_ context.Context, ref plugin.EvidenceRef) (any, error) {
	if items, ok := loadFixture(ref); ok {
		return wrap(items, "channels")
	}
	return nil, errors.New("slack: live API client lands in v0.2.0; supply params.fixture or " + envFixture)
}

type item struct {
	Name      string         `json:"name"`
	Compliant bool           `json:"compliant"`
	Reason    string         `json:"reason,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

func wrap(items []item, key string) (any, error) {
	if items == nil {
		items = []item{}
	}
	return map[string]any{
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
		key:          items,
	}, nil
}

func loadFixture(ref plugin.EvidenceRef) ([]item, bool) {
	path := evidence.String(ref.Params, "fixture")
	if path == "" {
		root := os.Getenv(envFixture)
		if root == "" {
			return nil, false
		}
		path = root + "/" + ref.Type + ".json"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var items []item
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	return items, true
}

func main() {
	plugin.ServeSimple(slackCollector{},
		plugin.WithDocs("https://github.com/concord-dev/concord-plugin-slack"),
		plugin.WithOptionalEnv(envToken, envFixture),
		plugin.WithPermissions(plugin.Permissions{Network: []string{"slack.com"}}),
	)
}
