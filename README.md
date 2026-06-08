# concord-plugin-slack

Concord collector for Slack workspace evidence. Built on plugin SDK v2.

## Evidence types

| Type | Surface |
|---|---|
| `slack_workspace_audit` | Recent workspace audit events |
| `slack_mfa_enforcement` | Two-factor state for every workspace member |
| `slack_channel_retention` | Per-channel message retention configuration |

## Auth

Set `SLACK_BOT_TOKEN` (Enterprise Grid requires `auditlogs:read`).
For offline / CI runs, point `CONCORD_SLACK_FIXTURE_DIR` at a
directory of JSON files named after the evidence type.

## Versioning

v0.1.0 ships SDK shape + fixture mode. Live API wiring lands in
v0.2.0; evidence shape is forward-compatible.
