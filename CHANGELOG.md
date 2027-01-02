# Changelog

All notable changes to `veiled.rb` are documented in this file.

## [0.2.1] - 2027-01-02

### Added
- `Veiled::GatewayClient#restore_session(session_id:, seq:, resume_gateway_url:)` for restoring gateway session state across fresh connections during `RESUME` conformance (#4).

### Fixed
- `Veiled::Compat::Discordrb::NetHTTPPatch` now disables SSL (`use_ssl = false`) when rewriting HTTPS Discord endpoints to plain HTTP loopback/proxy endpoints (#3).

## [0.2.0] - 2026-12-31

### Added
- Full Ruby 3.2+ stdlib REST v10 `Veiled::RestClient` covering Users (`@me` + data-URI avatar), Guilds, Channels, Messages CRUD + multipart uploads, Polls (create/voters/expire), Application Commands & Permissions v2, Members (`guilds.join`, `flags`, timeouts, bulk-ban, prune), Soundboard CRUD + float volume + send, AutoMod CRUD, Audit Logs, Stage Instances, Webhooks CRUD + execute, Role Connections Metadata, and Monetization / Test Entitlements.
- Automatic `429 Retry-After` backoff and URL-encoded `X-Audit-Log-Reason` header support.
- Zero-dependency RFC 6455 WebSocket client (`Veiled::WebSocketClient`) and raw Gateway v10 client (`Veiled::GatewayClient`) with persistent `Zlib::Inflate` (`zlib-stream`) decompression, `HELLO`, `IDENTIFY`, `HEARTBEAT`/`HEARTBEAT_ACK`, `RESUME`, `REQUEST_GUILD_MEMBERS`, and `VOICE_STATE_UPDATE`.
- Ed25519 interaction signature verification (`Veiled::InteractionVerifier`) via native `OpenSSL::PKey` SPKI DER with a pure-Ruby RFC 8032 fallback.
- Zero-code-change `discordrb` compatibility shim (`Veiled::Compat::Discordrb`).
- Open-source reference bot (`examples/reference-bot/bot.rb`).
- Minitest conformance suite (`test/conformance_test.rb`) with in-process HTTP + WebSocket `zlib-stream` loopback servers.
- GitHub Actions CI, GitHub Pages guide deployment, and RubyGems release workflows.
