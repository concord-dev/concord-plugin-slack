# concord-plugin-slack

Concord collector for Slack workspaces. v0.2.0 calls the **real Slack
Web API** via `slack-go/slack`; fixture mode is kept as the offline /
CI fallback.

## Evidence types

| Type | What it actually does in live mode |
|---|---|
| `slack_mfa_enforcement` | `users.list` — emits one item per active human member with `has_2fa`, `is_admin`, `is_owner`. Non-compliant when `has_2fa = false`. |
| `slack_channel_retention` | `conversations.list` paginated — public + private channels with member counts. Non-compliant when a private channel exceeds `params.max_members_for_private`. |
| `slack_workspace_audit` | `https://api.slack.com/audit/v1/logs` — Enterprise Grid audit log over `params.lookback_hours` (default 24). Non-compliant on high-risk actions (`app_added`, `user_admin_added`, `guest_invited`, `owner_transferred`, `tokens_revoked`, `user_login_failed`). |

## Auth

| Env var | Required for | Notes |
|---|---|---|
| `SLACK_BOT_TOKEN` | mfa + channels | Bot token with `users:read.email`, `users:read`, `channels:read`, `groups:read` |
| `SLACK_ORG_TOKEN` | audit logs | Enterprise Grid org token with `auditlogs:read` |
| `CONCORD_SLACK_FIXTURE_DIR` | offline / CI | When set, reads `<type>.json` from this directory |

`Probe()` calls `auth.test` against `SLACK_BOT_TOKEN` so misconfigured
credentials fail at boot, not at the first evidence collection.

## Status

- v0.1.0 — SDK shape + fixture mode only (stub release; do not use in production)
- v0.2.0 — **real Slack Web API via slack-go/slack** ← current
