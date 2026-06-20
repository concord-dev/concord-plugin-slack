// Package slack emits real Slack workspace evidence (2FA enforcement, channel inventory, audit log).
package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/slack-go/slack"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
	"github.com/concord-dev/concord-plugin-sdk/plugin/evidence"
)

const maxItems = 5000

const (
	source  = "slack"
	version = "v0.2.0"

	typeWorkspaceAudit   = "slack_workspace_audit"
	typeMFAEnforcement   = "slack_mfa_enforcement"
	typeChannelRetention = "slack_channel_retention"

	envToken    = "SLACK_BOT_TOKEN"
	envOrgToken = "SLACK_ORG_TOKEN"
	envFixture  = "CONCORD_SLACK_FIXTURE_DIR"
)

// Collector emits Slack workspace evidence (2FA enforcement, channel
// inventory, audit log) for protocol v1.
type Collector struct{}

// New returns a Slack collector.
func New() Collector { return Collector{} }

func (Collector) Source() string  { return source }
func (Collector) Version() string { return version }

func (Collector) Probe(ctx context.Context) error {
	if os.Getenv(envFixture) != "" {
		return nil
	}
	tok := os.Getenv(envToken)
	if tok == "" {
		return fmt.Errorf("set %s for live mode, or %s for offline mode", envToken, envFixture)
	}
	api := newAPI(tok)
	if _, err := api.AuthTestContext(ctx); err != nil {
		return fmt.Errorf("calling slack auth.test: %w", err)
	}
	return nil
}

func (Collector) Handlers() []plugin.TypeHandler {
	return []plugin.TypeHandler{
		{Type: typeWorkspaceAudit, Description: "Enterprise audit log entries (requires SLACK_ORG_TOKEN)", Handle: handleWorkspaceAudit},
		{Type: typeMFAEnforcement, Description: "Two-factor enforcement state for every active human member", Handle: handleMFAEnforcement},
		{Type: typeChannelRetention, Description: "Channel inventory + retention metadata", Handle: handleChannelRetention},
	}
}

func handleMFAEnforcement(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "members"), nil
	}
	api, err := liveClient(envToken)
	if err != nil {
		return nil, err
	}
	users, err := api.GetUsersContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing slack users: %w", err)
	}
	out := make([]item, 0, len(users))
	for _, u := range users {
		if u.Deleted || u.IsBot || u.IsAppUser || u.ID == "USLACKBOT" {
			continue
		}
		compliant := u.Has2FA
		reason := ""
		if !compliant {
			reason = "two-factor authentication disabled"
		}
		out = append(out, item{
			Name:      labelFor(u),
			Compliant: compliant,
			Reason:    reason,
			Detail: map[string]any{
				"user_id":         u.ID,
				"is_admin":        u.IsAdmin,
				"is_owner":        u.IsOwner,
				"two_factor_type": u.TwoFactorType,
			},
		})
	}
	return wrap(out, "members"), nil
}

func handleChannelRetention(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "channels"), nil
	}
	api, err := liveClient(envToken)
	if err != nil {
		return nil, err
	}
	maxMembers := evidence.Int(ref.Params, "max_members_for_private", 0)

	var out []item
	cursor := ""
	for {
		channels, next, err := api.GetConversationsContext(ctx, &slack.GetConversationsParameters{
			Cursor:          cursor,
			Limit:           200,
			Types:           []string{"public_channel", "private_channel"},
			ExcludeArchived: true,
		})
		if err != nil {
			return nil, fmt.Errorf("listing slack conversations: %w", err)
		}
		for _, c := range channels {
			compliant, reason := classifyChannel(c, maxMembers)
			out = append(out, item{
				Name:      "#" + c.Name,
				Compliant: compliant,
				Reason:    reason,
				Detail: map[string]any{
					"channel_id":  c.ID,
					"is_private":  c.IsPrivate,
					"num_members": c.NumMembers,
					"created":     time.Unix(int64(c.Created), 0).UTC().Format(time.RFC3339),
				},
			})
		}
		if next == "" {
			break
		}
		cursor = next
		if len(out) >= maxItems {
			break
		}
	}
	return wrap(out, "channels"), nil
}

func handleWorkspaceAudit(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "events"), nil
	}
	tok := os.Getenv(envOrgToken)
	if tok == "" {
		tok = os.Getenv(envToken)
	}
	if tok == "" {
		return nil, errors.New("audit log requires SLACK_ORG_TOKEN (Enterprise Grid auditlogs:read)")
	}
	hours := evidence.Int(ref.Params, "lookback_hours", 24)
	oldest := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()

	q := url.Values{}
	q.Set("limit", "200")
	q.Set("oldest", fmt.Sprintf("%d", oldest))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.slack.com/audit/v1/logs?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("building slack audit request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching slack audit logs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("slack audit logs returned %d", resp.StatusCode)
	}
	var body struct {
		Entries []struct {
			ID         string `json:"id"`
			DateCreate int64  `json:"date_create"`
			Action     string `json:"action"`
			Actor      struct {
				Type string `json:"type"`
				User struct {
					Email string `json:"email"`
					ID    string `json:"id"`
				} `json:"user"`
			} `json:"actor"`
			Entity struct {
				Type string `json:"type"`
			} `json:"entity"`
		} `json:"entries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("decoding slack audit logs: %w", err)
	}
	out := make([]item, 0, len(body.Entries))
	for _, e := range body.Entries {
		compliant, reason := classifyAuditAction(e.Action)
		out = append(out, item{
			Name:      e.Action,
			Compliant: compliant,
			Reason:    reason,
			Detail: map[string]any{
				"id":          e.ID,
				"date_create": time.Unix(e.DateCreate, 0).UTC().Format(time.RFC3339),
				"actor_email": e.Actor.User.Email,
				"actor_id":    e.Actor.User.ID,
				"entity_type": e.Entity.Type,
			},
		})
	}
	return wrap(out, "events"), nil
}

func classifyAuditAction(action string) (bool, string) {
	switch {
	case strings.HasPrefix(action, "user_login_failed"),
		strings.HasPrefix(action, "user_admin_added"),
		strings.HasPrefix(action, "app_added"),
		strings.HasPrefix(action, "guest_invited"),
		strings.HasPrefix(action, "tokens_revoked"),
		strings.HasPrefix(action, "owner_transferred"):
		return false, "high-risk admin / external action — review required"
	}
	return true, ""
}

func classifyChannel(c slack.Channel, maxMembers int) (bool, string) {
	if maxMembers > 0 && c.IsPrivate && c.NumMembers > maxMembers {
		return false, fmt.Sprintf("private channel exceeds member cap of %d", maxMembers)
	}
	return true, ""
}

func labelFor(u slack.User) string {
	if u.Profile.Email != "" {
		return u.Profile.Email
	}
	if u.Name != "" {
		return "@" + u.Name
	}
	return u.ID
}

func newAPI(tok string) *slack.Client {
	return slack.New(tok, slack.OptionHTTPClient(&http.Client{Timeout: 15 * time.Second}))
}

func liveClient(envName string) (*slack.Client, error) {
	tok := os.Getenv(envName)
	if tok == "" {
		return nil, fmt.Errorf("%s is empty", envName)
	}
	return newAPI(tok), nil
}

type item struct {
	Name      string         `json:"name"`
	Compliant bool           `json:"compliant"`
	Reason    string         `json:"reason,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

func wrap(items []item, key string) map[string]any {
	if items == nil {
		items = []item{}
	}
	return map[string]any{
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
		key:          items,
	}
}

func loadFixture(ref plugin.EvidenceRef) ([]item, error) {
	path := evidence.String(ref.Params, "fixture")
	if path == "" {
		root := os.Getenv(envFixture)
		if root == "" {
			return nil, nil
		}
		path = filepath.Join(root, ref.Type+".json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading fixture %s: %w", path, err)
	}
	var items []item
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parsing fixture %s: %w", path, err)
	}
	return items, nil
}

// ServeOptions returns the SDK options used when serving this collector.
func ServeOptions() []plugin.SimpleOption {
	return []plugin.SimpleOption{
		plugin.WithDocs("https://github.com/concord-dev/concord-plugin-slack"),
		plugin.WithOptionalEnv(envToken, envOrgToken, envFixture),
		plugin.WithPermissions(plugin.Permissions{Network: []string{"slack.com", "api.slack.com"}}),
	}
}
