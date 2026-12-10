# Privacy Policy

The full VitaBridge Privacy Policy is published on the official website:

- **English:** https://vitabridge.org/en/legal/privacy/
- **简体中文:** https://vitabridge.org/legal/privacy/

## Summary for `vitabridge-server`

- **Official node vs. self-hosting:** This repository provides the open-source backend that powers the optional cloud hot-cache and remote MCP server (`https://api.vitabridge.org`), and can also be self-hosted under your own infrastructure and privacy terms.
- **Strictly read-only health data & opt-in dashboard scope:** All 9 MCP tools exposed at `/mcp` are strictly read-only (`readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`) and serve only the authenticated account's cached health data via revocable `vb_mcp_*` keys. An individual key can optionally be granted `can_write_dashboard=true` to customize Web Dashboard layout or pin AI insight cards under `/v1/dashboard/*`, while health data ingest and account mutations remain strictly forbidden (`403`).
- **Rolling cache, not a permanent backup:** Live sync records expire after 30 days and on-demand historical backfills expire after 7 days (purged automatically by `expires_at`).
- **PII filtering & encryption at rest:** Identity/communications PII (raw Bluetooth MAC addresses, real names, phone numbers, notification bodies, avatars) and unstructured GPS/raw sensor dumps are stripped on ingest. Optional fields such as free-text workout notes and simplified `route_points` are off by default. When `DATA_ENCRYPTION_KEY` is configured, stored health payloads, Web Dashboard state (`dashboard_states.payload_json`), and email values are encrypted at rest with AES-256-GCM; passwords use Argon2id and API keys are stored as SHA-256 hashes.
- **Full user control & deletion:** Users can clear all cached cloud data and dashboard state (`DELETE /v1/account/data`) or permanently delete their account (`DELETE /v1/account`) at any time from the VitaBridge Android app or Web Console without affecting local device data.
