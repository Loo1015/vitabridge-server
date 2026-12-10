# Privacy Policy

The full VitaBridge Privacy Policy is published on the official website:

- **English:** https://vitabridge.org/en/legal/privacy/
- **简体中文:** https://vitabridge.org/legal/privacy/

## Summary for `vitabridge-server`

- **Official node vs. self-hosting:** This repository provides the open-source backend that powers the optional cloud hot-cache and remote MCP server (`https://api.vitabridge.org`), and can also be self-hosted under your own infrastructure and privacy terms.
- **Strictly read-only MCP access:** All 9 MCP tools exposed at `/mcp` are read-only (`readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`) and serve only the authenticated account's cached health data via revocable `vb_mcp_*` keys.
- **Rolling cache, not a permanent backup:** Live sync records expire after 30 days and on-demand historical backfills expire after 7 days (purged automatically by `expires_at`).
- **PII filtering & encryption at rest:** Identity/communications PII (raw Bluetooth MAC addresses, real names, phone numbers, notification bodies, avatars) and unstructured GPS/raw sensor dumps are stripped on ingest. Optional fields such as free-text workout notes and simplified `route_points` are off by default. When `DATA_ENCRYPTION_KEY` is configured, stored health payloads and email values are encrypted at rest with AES-256-GCM; passwords use Argon2id and read-only keys are stored as SHA-256 hashes.
- **Full user control & deletion:** Users can clear all cached cloud data (`DELETE /v1/account/data`) or permanently delete their account (`DELETE /v1/account`) at any time from the VitaBridge Android app without affecting local device data.
