# veiled.rb

Official Ruby 3.2+ Bot API v10 & Gateway v10 SDK for [Veiled](https://veiled.lol), built purely on Ruby stdlib with zero external dependencies and a zero-code-change `discordrb` compatibility shim.

[![CI](https://github.com/veiled-official/veiled.rb/actions/workflows/ci.yml/badge.svg)](https://github.com/veiled-official/veiled.rb/actions/workflows/ci.yml)
[![Gem Version](https://img.shields.io/gem/v/veiled.svg)](https://rubygems.org/gems/veiled)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Features

- **Zero external dependencies** — built purely on Ruby 3.2+ stdlib (`net/http`, `json`, `zlib`, `openssl`, `socket`, `uri`).
- **Full REST v10 coverage** — Users (`@me` + data-URI avatar), Guilds, Channels, Messages CRUD + multipart uploads, Polls (create/voters/expire), Application Commands & Permissions v2, Members (`guilds.join`, `flags`, timeouts, bulk-ban, prune), Soundboard (CRUD + float volume + send), AutoMod CRUD, Audit Logs, Stage Instances, Webhooks CRUD + execute, Role Connections Metadata, and Monetization / Test Entitlements.
- **Automatic Rate Limit & Audit Log Handling** — Transparent `429 Retry-After` backoff and URL-encoded `X-Audit-Log-Reason` header support.
- **Raw Gateway v10 (`zlib-stream`)** — Built-in RFC 6455 WebSocket client with persistent `Zlib::Inflate` decompression, `HELLO`, `IDENTIFY`, `HEARTBEAT`/`HEARTBEAT_ACK`, `RESUME`, `REQUEST_GUILD_MEMBERS`, and `VOICE_STATE_UPDATE`.
- **Ed25519 Interaction Verification** — `Veiled::InteractionVerifier.verify` and `verify_request` using native `OpenSSL::PKey` Ed25519 SPKI DER with a pure-Ruby RFC 8032 fallback.
- **Zero-Code-Change `discordrb` Compatibility** — `Veiled::Compat::Discordrb.patch!` rewrites `discord.com/api/v10` → `api.veiled.lol/api/v10`, `gateway.discord.gg` → `gateway.veiled.lol`, and `cdn.discordapp.com` → `cdn.veiled.lol`.

## Installation

Add to your `Gemfile`:

```ruby
gem "veiled"
```

Or install directly:

```bash
gem install veiled
```

## Quick Start

```ruby
require "veiled"

rest = Veiled::RestClient.new(ENV.fetch("VEILED_BOT_TOKEN"))
me = rest.get_current_user
puts "Logged in as #{me["username"]} (#{me["id"]})"

rest.create_message(
  "CHANNEL_ID",
  { content: "Hello from veiled.rb!" },
  reason: "Automated greeting"
)

gateway = Veiled::GatewayClient.new(
  token: ENV.fetch("VEILED_BOT_TOKEN"),
  intents: Veiled::GatewayClient::Intents::GUILDS |
           Veiled::GatewayClient::Intents::GUILD_MESSAGES |
           Veiled::GatewayClient::Intents::MESSAGE_CONTENT,
  on_dispatch: ->(event, data) { puts "dispatch=#{event} keys=#{data.keys}" }
)
gateway.run
```

## Zero-Code-Change `discordrb` Migration

```ruby
require "discordrb"
require "veiled/compat/discordrb"

Veiled::Compat::Discordrb.patch!

# Existing discordrb code now routes to Veiled automatically.
bot = Discordrb::Bot.new(token: ENV.fetch("VEILED_BOT_TOKEN"))
bot.run
```

## Ed25519 Interaction Verification

```ruby
require "veiled"

valid = Veiled::InteractionVerifier.verify_request(
  headers: request.env,
  body: raw_body,
  public_key_hex: ENV.fetch("VEILED_PUBLIC_KEY")
)
```

## Reference Bot

See [examples/reference-bot/bot.rb](examples/reference-bot/bot.rb) for a complete runnable bot with REST v10, Gateway v10 (`zlib-stream`), slash command registration, and poll creation.

## Testing

```bash
ruby -cw lib/veiled.rb
ruby -Ilib test/conformance_test.rb
```

## License

MIT — see [LICENSE](LICENSE).
