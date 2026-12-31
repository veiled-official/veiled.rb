$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "veiled"
require "json"

token = ENV["VEILED_BOT_TOKEN"]
if token.nil? || token.empty?
  warn "Set VEILED_BOT_TOKEN to run the Veiled reference bot."
  exit 1
end

api_base = ENV.fetch("VEILED_API_BASE", Veiled::DEFAULT_API_BASE)
gateway_url = ENV.fetch("VEILED_GATEWAY_URL", Veiled::DEFAULT_GATEWAY_URL)
guild_id = ENV["VEILED_GUILD_ID"]

rest = Veiled::RestClient.new(token, api_base: api_base)

me = rest.get_current_user
puts "[veiled.rb] Logged in via REST v10 as #{me["username"]} (#{me["id"]})"

if guild_id && !guild_id.empty?
  cmd = rest.create_guild_application_command(
    me["id"],
    guild_id,
    {
      name: "ping",
      description: "Check Veiled gateway & REST latency",
      type: 1
    }
  )
  puts "[veiled.rb] Registered /#{cmd["name"]} (#{cmd["id"]}) in guild #{guild_id}"
end

intents =
  Veiled::GatewayClient::Intents::GUILDS |
  Veiled::GatewayClient::Intents::GUILD_MESSAGES |
  Veiled::GatewayClient::Intents::MESSAGE_CONTENT |
  Veiled::GatewayClient::Intents::GUILD_VOICE_STATES

gateway = Veiled::GatewayClient.new(
  token: token,
  intents: intents,
  gateway_url: gateway_url,
  on_hello: ->(interval_ms) { puts "[veiled.rb] Gateway HELLO (heartbeat_interval=#{interval_ms}ms)" },
  on_heartbeat_ack: -> { puts "[veiled.rb] Gateway HEARTBEAT_ACK" },
  on_dispatch: lambda do |event, data|
    case event
    when "READY"
      puts "[veiled.rb] Gateway READY session=#{data["session_id"]}"
    when "MESSAGE_CREATE"
      next if data.dig("author", "bot")

      content = data["content"].to_s.strip
      channel_id = data["channel_id"]
      if content == "!ping"
        rest.create_message(channel_id, { content: "Pong from veiled.rb #{Veiled::VERSION}!" })
      elsif content == "!poll"
        rest.create_poll_message(
          channel_id,
          poll: {
            question: { text: "Favorite Veiled SDK language?" },
            answers: [
              { poll_media: { text: "Ruby" } },
              { poll_media: { text: "Go" } }
            ],
            duration: 1
          },
          reason: "Reference bot poll command"
        )
      end
    when "INTERACTION_CREATE"
      if data["type"] == 2 && data.dig("data", "name") == "ping"
        rest.create_interaction_response(
          data["id"],
          data["token"],
          {
            type: 4,
            data: { content: "Pong from veiled.rb!" }
          }
        )
      end
    end
  end
)

trap("INT") { gateway.close }
trap("TERM") { gateway.close }

gateway.run
