require "net/http"
require "json"
require "uri"
require "securerandom"
require "base64"
require_relative "version"
require_relative "errors"

module Veiled
  class RestClient
    attr_reader :api_base, :max_retries, :open_timeout, :read_timeout

    def initialize(
      token,
      api_base: DEFAULT_API_BASE,
      max_retries: 5,
      open_timeout: 10,
      read_timeout: 30,
      user_agent: USER_AGENT,
      sleep_proc: nil
    )
      @token = token.to_s
      @api_base = api_base.to_s.sub(%r{/+\z}, "")
      @max_retries = max_retries
      @open_timeout = open_timeout
      @read_timeout = read_timeout
      @user_agent = user_agent
      @sleep_proc = sleep_proc || Kernel.method(:sleep)
    end

    def request(method, path, query: nil, body: nil, files: nil, reason: nil, headers: {}, auth: true)
      url = build_url(path, query)
      attempts = 0

      loop do
        attempts += 1
        response = execute_http(
          method: method,
          uri: url,
          body: body,
          files: files,
          reason: reason,
          extra_headers: headers,
          auth: auth
        )

        status = response.code.to_i
        parsed = parse_response_body(response.body)

        if status == 429
          retry_after = extract_retry_after(response, parsed)
          if attempts <= @max_retries
            @sleep_proc.call(retry_after)
            next
          end

          raise RateLimitError.new(
            "Veiled API rate limit exceeded (HTTP 429) after #{attempts - 1} retries",
            status: status,
            code: parsed.is_a?(Hash) ? parsed["code"] : nil,
            body: parsed,
            retry_after: retry_after
          )
        end

        if status >= 200 && status < 300
          return parsed
        end

        msg = if parsed.is_a?(Hash) && parsed["message"]
                "Veiled API error #{status}: #{parsed["message"]}"
              else
                "Veiled API error #{status}"
              end

        raise APIError.new(
          msg,
          status: status,
          code: parsed.is_a?(Hash) ? parsed["code"] : nil,
          body: parsed
        )
      end
    end

    def get_gateway
      request(:get, "/gateway", auth: false)
    end

    def get_gateway_bot
      request(:get, "/gateway/bot")
    end

    def get_current_user
      request(:get, "/users/@me")
    end

    def modify_current_user(username: nil, avatar: :unset, banner: :unset)
      payload = {}
      payload[:username] = username unless username.nil?
      payload[:avatar] = avatar unless avatar == :unset
      payload[:banner] = banner unless banner == :unset
      request(:patch, "/users/@me", body: payload)
    end

    def get_user(user_id)
      request(:get, "/users/#{user_id}")
    end

    def get_current_user_guilds(before: nil, after: nil, limit: nil, with_counts: nil)
      request(:get, "/users/@me/guilds", query: compact_hash(before: before, after: after, limit: limit, with_counts: with_counts))
    end

    def leave_guild(guild_id)
      request(:delete, "/users/@me/guilds/#{guild_id}")
    end

    def create_dm(recipient_id)
      request(:post, "/users/@me/channels", body: { recipient_id: recipient_id.to_s })
    end

    def self.encode_data_uri(bytes, mime_type: "image/png")
      "data:#{mime_type};base64,#{Base64.strict_encode64(bytes)}"
    end

    def create_guild(params)
      request(:post, "/guilds", body: params)
    end

    def get_guild(guild_id, with_counts: nil)
      request(:get, "/guilds/#{guild_id}", query: compact_hash(with_counts: with_counts))
    end

    def modify_guild(guild_id, params, reason: nil)
      request(:patch, "/guilds/#{guild_id}", body: params, reason: reason)
    end

    def delete_guild(guild_id)
      request(:delete, "/guilds/#{guild_id}")
    end

    def get_guild_channels(guild_id)
      request(:get, "/guilds/#{guild_id}/channels")
    end

    def create_guild_channel(guild_id, params, reason: nil)
      request(:post, "/guilds/#{guild_id}/channels", body: params, reason: reason)
    end

    def get_guild_roles(guild_id)
      request(:get, "/guilds/#{guild_id}/roles")
    end

    def create_guild_role(guild_id, params = {}, reason: nil)
      request(:post, "/guilds/#{guild_id}/roles", body: params, reason: reason)
    end

    def modify_guild_role(guild_id, role_id, params, reason: nil)
      request(:patch, "/guilds/#{guild_id}/roles/#{role_id}", body: params, reason: reason)
    end

    def delete_guild_role(guild_id, role_id, reason: nil)
      request(:delete, "/guilds/#{guild_id}/roles/#{role_id}", reason: reason)
    end

    def get_guild_bans(guild_id, limit: nil, before: nil, after: nil)
      request(:get, "/guilds/#{guild_id}/bans", query: compact_hash(limit: limit, before: before, after: after))
    end

    def create_guild_ban(guild_id, user_id, delete_message_seconds: nil, reason: nil)
      body = compact_hash(delete_message_seconds: delete_message_seconds)
      request(:put, "/guilds/#{guild_id}/bans/#{user_id}", body: body.empty? ? {} : body, reason: reason)
    end

    def remove_guild_ban(guild_id, user_id, reason: nil)
      request(:delete, "/guilds/#{guild_id}/bans/#{user_id}", reason: reason)
    end

    def get_channel(channel_id)
      request(:get, "/channels/#{channel_id}")
    end

    def modify_channel(channel_id, params, reason: nil)
      request(:patch, "/channels/#{channel_id}", body: params, reason: reason)
    end

    def delete_channel(channel_id, reason: nil)
      request(:delete, "/channels/#{channel_id}", reason: reason)
    end

    def trigger_typing_indicator(channel_id)
      request(:post, "/channels/#{channel_id}/typing")
    end

    def get_channel_invites(channel_id)
      request(:get, "/channels/#{channel_id}/invites")
    end

    def create_channel_invite(channel_id, params = {}, reason: nil)
      request(:post, "/channels/#{channel_id}/invites", body: params, reason: reason)
    end

    def edit_channel_permissions(channel_id, overwrite_id, params, reason: nil)
      request(:put, "/channels/#{channel_id}/permissions/#{overwrite_id}", body: params, reason: reason)
    end

    def delete_channel_permission(channel_id, overwrite_id, reason: nil)
      request(:delete, "/channels/#{channel_id}/permissions/#{overwrite_id}", reason: reason)
    end

    def get_channel_messages(channel_id, around: nil, before: nil, after: nil, limit: nil)
      request(:get, "/channels/#{channel_id}/messages", query: compact_hash(around: around, before: before, after: after, limit: limit))
    end

    def get_channel_message(channel_id, message_id)
      request(:get, "/channels/#{channel_id}/messages/#{message_id}")
    end

    def create_message(channel_id, params = {}, files: nil, reason: nil)
      request(:post, "/channels/#{channel_id}/messages", body: params, files: files, reason: reason)
    end

    def edit_message(channel_id, message_id, params = {}, files: nil, reason: nil)
      request(:patch, "/channels/#{channel_id}/messages/#{message_id}", body: params, files: files, reason: reason)
    end

    def delete_message(channel_id, message_id, reason: nil)
      request(:delete, "/channels/#{channel_id}/messages/#{message_id}", reason: reason)
    end

    def bulk_delete_messages(channel_id, message_ids, reason: nil)
      request(:post, "/channels/#{channel_id}/messages/bulk-delete", body: { messages: message_ids.map(&:to_s) }, reason: reason)
    end

    def crosspost_message(channel_id, message_id)
      request(:post, "/channels/#{channel_id}/messages/#{message_id}/crosspost")
    end

    def create_reaction(channel_id, message_id, emoji)
      encoded = encode_path_component(emoji)
      request(:put, "/channels/#{channel_id}/messages/#{message_id}/reactions/#{encoded}/@me")
    end

    def delete_own_reaction(channel_id, message_id, emoji)
      encoded = encode_path_component(emoji)
      request(:delete, "/channels/#{channel_id}/messages/#{message_id}/reactions/#{encoded}/@me")
    end

    def delete_user_reaction(channel_id, message_id, emoji, user_id)
      encoded = encode_path_component(emoji)
      request(:delete, "/channels/#{channel_id}/messages/#{message_id}/reactions/#{encoded}/#{user_id}")
    end

    def get_pinned_messages(channel_id)
      request(:get, "/channels/#{channel_id}/pins")
    end

    def pin_message(channel_id, message_id, reason: nil)
      request(:put, "/channels/#{channel_id}/pins/#{message_id}", reason: reason)
    end

    def unpin_message(channel_id, message_id, reason: nil)
      request(:delete, "/channels/#{channel_id}/pins/#{message_id}", reason: reason)
    end

    def create_poll_message(channel_id, poll:, content: nil, reason: nil)
      body = { poll: poll }
      body[:content] = content unless content.nil?
      create_message(channel_id, body, reason: reason)
    end

    def get_answer_voters(channel_id, message_id, answer_id, after: nil, limit: nil)
      request(:get, "/channels/#{channel_id}/polls/#{message_id}/answers/#{answer_id}", query: compact_hash(after: after, limit: limit))
    end

    def end_poll(channel_id, message_id)
      request(:post, "/channels/#{channel_id}/polls/#{message_id}/expire")
    end

    def get_global_application_commands(application_id, with_localizations: nil)
      request(:get, "/applications/#{application_id}/commands", query: compact_hash(with_localizations: with_localizations))
    end

    def create_global_application_command(application_id, params)
      request(:post, "/applications/#{application_id}/commands", body: params)
    end

    def edit_global_application_command(application_id, command_id, params)
      request(:patch, "/applications/#{application_id}/commands/#{command_id}", body: params)
    end

    def delete_global_application_command(application_id, command_id)
      request(:delete, "/applications/#{application_id}/commands/#{command_id}")
    end

    def bulk_overwrite_global_application_commands(application_id, commands)
      request(:put, "/applications/#{application_id}/commands", body: commands)
    end

    def get_guild_application_commands(application_id, guild_id, with_localizations: nil)
      request(:get, "/applications/#{application_id}/guilds/#{guild_id}/commands", query: compact_hash(with_localizations: with_localizations))
    end

    def create_guild_application_command(application_id, guild_id, params)
      request(:post, "/applications/#{application_id}/guilds/#{guild_id}/commands", body: params)
    end

    def edit_guild_application_command(application_id, guild_id, command_id, params)
      request(:patch, "/applications/#{application_id}/guilds/#{guild_id}/commands/#{command_id}", body: params)
    end

    def delete_guild_application_command(application_id, guild_id, command_id)
      request(:delete, "/applications/#{application_id}/guilds/#{guild_id}/commands/#{command_id}")
    end

    def bulk_overwrite_guild_application_commands(application_id, guild_id, commands)
      request(:put, "/applications/#{application_id}/guilds/#{guild_id}/commands", body: commands)
    end

    def get_guild_application_command_permissions(application_id, guild_id)
      request(:get, "/applications/#{application_id}/guilds/#{guild_id}/commands/permissions")
    end

    def get_application_command_permissions(application_id, guild_id, command_id)
      request(:get, "/applications/#{application_id}/guilds/#{guild_id}/commands/#{command_id}/permissions")
    end

    def edit_application_command_permissions(application_id, guild_id, command_id, permissions:, bearer_token: nil)
      extra = bearer_token ? { "Authorization" => "Bearer #{bearer_token}" } : {}
      request(
        :put,
        "/applications/#{application_id}/guilds/#{guild_id}/commands/#{command_id}/permissions",
        body: { permissions: permissions },
        headers: extra,
        auth: bearer_token.nil?
      )
    end

    def create_interaction_response(interaction_id, interaction_token, params, files: nil)
      request(:post, "/interactions/#{interaction_id}/#{interaction_token}/callback", body: params, files: files, auth: false)
    end

    def get_original_interaction_response(application_id, interaction_token)
      request(:get, "/webhooks/#{application_id}/#{interaction_token}/messages/@original", auth: false)
    end

    def edit_original_interaction_response(application_id, interaction_token, params, files: nil)
      request(:patch, "/webhooks/#{application_id}/#{interaction_token}/messages/@original", body: params, files: files, auth: false)
    end

    def delete_original_interaction_response(application_id, interaction_token)
      request(:delete, "/webhooks/#{application_id}/#{interaction_token}/messages/@original", auth: false)
    end

    def create_followup_message(application_id, interaction_token, params, files: nil)
      request(:post, "/webhooks/#{application_id}/#{interaction_token}", body: params, files: files, auth: false)
    end

    def get_guild_member(guild_id, user_id)
      request(:get, "/guilds/#{guild_id}/members/#{user_id}")
    end

    def list_guild_members(guild_id, limit: nil, after: nil)
      request(:get, "/guilds/#{guild_id}/members", query: compact_hash(limit: limit, after: after))
    end

    def search_guild_members(guild_id, query:, limit: nil)
      request(:get, "/guilds/#{guild_id}/members/search", query: compact_hash(query: query, limit: limit))
    end

    def add_guild_member(guild_id, user_id, access_token:, nick: nil, roles: nil, mute: nil, deaf: nil)
      body = compact_hash(access_token: access_token, nick: nick, roles: roles, mute: mute, deaf: deaf)
      request(:put, "/guilds/#{guild_id}/members/#{user_id}", body: body)
    end

    def modify_guild_member(guild_id, user_id, params, reason: nil)
      request(:patch, "/guilds/#{guild_id}/members/#{user_id}", body: params, reason: reason)
    end

    def remove_guild_member(guild_id, user_id, reason: nil)
      request(:delete, "/guilds/#{guild_id}/members/#{user_id}", reason: reason)
    end

    def add_guild_member_role(guild_id, user_id, role_id, reason: nil)
      request(:put, "/guilds/#{guild_id}/members/#{user_id}/roles/#{role_id}", reason: reason)
    end

    def remove_guild_member_role(guild_id, user_id, role_id, reason: nil)
      request(:delete, "/guilds/#{guild_id}/members/#{user_id}/roles/#{role_id}", reason: reason)
    end

    def bulk_guild_ban(guild_id, user_ids:, delete_message_seconds: nil, reason: nil)
      body = compact_hash(user_ids: user_ids.map(&:to_s), delete_message_seconds: delete_message_seconds)
      request(:post, "/guilds/#{guild_id}/bulk-ban", body: body, reason: reason)
    end

    def get_guild_prune_count(guild_id, days: nil, include_roles: nil)
      roles_str = include_roles.is_a?(Array) ? include_roles.join(",") : include_roles
      request(:get, "/guilds/#{guild_id}/prune", query: compact_hash(days: days, include_roles: roles_str))
    end

    def begin_guild_prune(guild_id, days: 7, compute_prune_count: true, include_roles: nil, reason: nil)
      body = compact_hash(days: days, compute_prune_count: compute_prune_count, include_roles: include_roles)
      request(:post, "/guilds/#{guild_id}/prune", body: body, reason: reason)
    end

    def list_default_soundboard_sounds
      request(:get, "/soundboard-default-sounds")
    end

    def list_guild_soundboard_sounds(guild_id)
      request(:get, "/guilds/#{guild_id}/soundboard-sounds")
    end

    def get_guild_soundboard_sound(guild_id, sound_id)
      request(:get, "/guilds/#{guild_id}/soundboard-sounds/#{sound_id}")
    end

    def create_guild_soundboard_sound(guild_id, name:, sound:, volume: nil, emoji_id: nil, emoji_name: nil, reason: nil)
      body = compact_hash(
        name: name,
        sound: sound,
        volume: volume.nil? ? nil : volume.to_f,
        emoji_id: emoji_id,
        emoji_name: emoji_name
      )
      request(:post, "/guilds/#{guild_id}/soundboard-sounds", body: body, reason: reason)
    end

    def modify_guild_soundboard_sound(guild_id, sound_id, name: nil, volume: :unset, emoji_id: :unset, emoji_name: :unset, reason: nil)
      body = {}
      body[:name] = name unless name.nil?
      body[:volume] = volume.nil? ? nil : volume.to_f unless volume == :unset
      body[:emoji_id] = emoji_id unless emoji_id == :unset
      body[:emoji_name] = emoji_name unless emoji_name == :unset
      request(:patch, "/guilds/#{guild_id}/soundboard-sounds/#{sound_id}", body: body, reason: reason)
    end

    def delete_guild_soundboard_sound(guild_id, sound_id, reason: nil)
      request(:delete, "/guilds/#{guild_id}/soundboard-sounds/#{sound_id}", reason: reason)
    end

    def send_soundboard_sound(channel_id, sound_id:, source_guild_id: nil)
      body = compact_hash(sound_id: sound_id.to_s, source_guild_id: source_guild_id&.to_s)
      request(:post, "/channels/#{channel_id}/send-soundboard-sound", body: body)
    end

    def list_auto_moderation_rules(guild_id)
      request(:get, "/guilds/#{guild_id}/auto-moderation/rules")
    end

    def get_auto_moderation_rule(guild_id, rule_id)
      request(:get, "/guilds/#{guild_id}/auto-moderation/rules/#{rule_id}")
    end

    def create_auto_moderation_rule(guild_id, params, reason: nil)
      request(:post, "/guilds/#{guild_id}/auto-moderation/rules", body: params, reason: reason)
    end

    def modify_auto_moderation_rule(guild_id, rule_id, params, reason: nil)
      request(:patch, "/guilds/#{guild_id}/auto-moderation/rules/#{rule_id}", body: params, reason: reason)
    end

    def delete_auto_moderation_rule(guild_id, rule_id, reason: nil)
      request(:delete, "/guilds/#{guild_id}/auto-moderation/rules/#{rule_id}", reason: reason)
    end

    def get_guild_audit_log(guild_id, user_id: nil, action_type: nil, before: nil, after: nil, limit: nil)
      request(
        :get,
        "/guilds/#{guild_id}/audit-logs",
        query: compact_hash(user_id: user_id, action_type: action_type, before: before, after: after, limit: limit)
      )
    end

    def create_stage_instance(channel_id:, topic:, privacy_level: 2, send_start_notification: nil, guild_scheduled_event_id: nil, reason: nil)
      body = compact_hash(
        channel_id: channel_id.to_s,
        topic: topic,
        privacy_level: privacy_level,
        send_start_notification: send_start_notification,
        guild_scheduled_event_id: guild_scheduled_event_id
      )
      request(:post, "/stage-instances", body: body, reason: reason)
    end

    def get_stage_instance(channel_id)
      request(:get, "/stage-instances/#{channel_id}")
    end

    def modify_stage_instance(channel_id, topic: nil, privacy_level: nil, reason: nil)
      body = compact_hash(topic: topic, privacy_level: privacy_level)
      request(:patch, "/stage-instances/#{channel_id}", body: body, reason: reason)
    end

    def delete_stage_instance(channel_id, reason: nil)
      request(:delete, "/stage-instances/#{channel_id}", reason: reason)
    end

    def create_webhook(channel_id, name:, avatar: nil, reason: nil)
      body = compact_hash(name: name, avatar: avatar)
      request(:post, "/channels/#{channel_id}/webhooks", body: body, reason: reason)
    end

    def get_channel_webhooks(channel_id)
      request(:get, "/channels/#{channel_id}/webhooks")
    end

    def get_guild_webhooks(guild_id)
      request(:get, "/guilds/#{guild_id}/webhooks")
    end

    def get_webhook(webhook_id, token: nil)
      path = token ? "/webhooks/#{webhook_id}/#{token}" : "/webhooks/#{webhook_id}"
      request(:get, path, auth: token.nil?)
    end

    def modify_webhook(webhook_id, params, token: nil, reason: nil)
      path = token ? "/webhooks/#{webhook_id}/#{token}" : "/webhooks/#{webhook_id}"
      request(:patch, path, body: params, reason: reason, auth: token.nil?)
    end

    def delete_webhook(webhook_id, token: nil, reason: nil)
      path = token ? "/webhooks/#{webhook_id}/#{token}" : "/webhooks/#{webhook_id}"
      request(:delete, path, reason: reason, auth: token.nil?)
    end

    def execute_webhook(webhook_id, webhook_token, params = {}, wait: nil, thread_id: nil, files: nil)
      request(
        :post,
        "/webhooks/#{webhook_id}/#{webhook_token}",
        query: compact_hash(wait: wait, thread_id: thread_id),
        body: params,
        files: files,
        auth: false
      )
    end

    def get_webhook_message(webhook_id, webhook_token, message_id, thread_id: nil)
      request(:get, "/webhooks/#{webhook_id}/#{webhook_token}/messages/#{message_id}", query: compact_hash(thread_id: thread_id), auth: false)
    end

    def edit_webhook_message(webhook_id, webhook_token, message_id, params = {}, thread_id: nil, files: nil)
      request(
        :patch,
        "/webhooks/#{webhook_id}/#{webhook_token}/messages/#{message_id}",
        query: compact_hash(thread_id: thread_id),
        body: params,
        files: files,
        auth: false
      )
    end

    def delete_webhook_message(webhook_id, webhook_token, message_id, thread_id: nil)
      request(:delete, "/webhooks/#{webhook_id}/#{webhook_token}/messages/#{message_id}", query: compact_hash(thread_id: thread_id), auth: false)
    end

    def get_application_role_connection_metadata_records(application_id)
      request(:get, "/applications/#{application_id}/role-connections/metadata")
    end

    def update_application_role_connection_metadata_records(application_id, records)
      request(:put, "/applications/#{application_id}/role-connections/metadata", body: records)
    end

    def list_skus(application_id)
      request(:get, "/applications/#{application_id}/skus")
    end

    def list_entitlements(application_id, user_id: nil, sku_ids: nil, before: nil, after: nil, limit: nil, guild_id: nil, exclude_ended: nil)
      sku_str = sku_ids.is_a?(Array) ? sku_ids.join(",") : sku_ids
      request(
        :get,
        "/applications/#{application_id}/entitlements",
        query: compact_hash(
          user_id: user_id,
          sku_ids: sku_str,
          before: before,
          after: after,
          limit: limit,
          guild_id: guild_id,
          exclude_ended: exclude_ended
        )
      )
    end

    def create_test_entitlement(application_id, sku_id:, owner_id:, owner_type:)
      request(
        :post,
        "/applications/#{application_id}/entitlements",
        body: { sku_id: sku_id.to_s, owner_id: owner_id.to_s, owner_type: owner_type.to_i }
      )
    end

    def delete_test_entitlement(application_id, entitlement_id)
      request(:delete, "/applications/#{application_id}/entitlements/#{entitlement_id}")
    end

    def consume_entitlement(application_id, entitlement_id)
      request(:post, "/applications/#{application_id}/entitlements/#{entitlement_id}/consume")
    end

    private

    def build_url(path, query)
      clean_path = path.start_with?("/") ? path : "/#{path}"
      uri = URI.parse("#{@api_base}#{clean_path}")
      if query && !query.empty?
        existing = uri.query ? URI.decode_www_form(uri.query) : []
        query.each { |k, v| existing << [k.to_s, v.to_s] unless v.nil? }
        uri.query = URI.encode_www_form(existing) unless existing.empty?
      end
      uri
    end

    def execute_http(method:, uri:, body:, files:, reason:, extra_headers:, auth:)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == "https")
      http.open_timeout = @open_timeout
      http.read_timeout = @read_timeout

      req_class = case method.to_s.downcase
                  when "get"    then Net::HTTP::Get
                  when "post"   then Net::HTTP::Post
                  when "put"    then Net::HTTP::Put
                  when "patch"  then Net::HTTP::Patch
                  when "delete" then Net::HTTP::Delete
                  else
                    raise ArgumentError, "Unsupported HTTP method: #{method}"
                  end

      req = req_class.new(uri.request_uri)
      req["User-Agent"] = @user_agent
      req["Accept"] = "application/json"

      if auth && !@token.empty?
        req["Authorization"] = @token.start_with?("Bot ", "Bearer ") ? @token : "Bot #{@token}"
      end

      if reason && !reason.to_s.empty?
        req["X-Audit-Log-Reason"] = encode_audit_log_reason(reason)
      end

      extra_headers.each { |k, v| req[k] = v }

      if files && !files.empty?
        boundary = "----VeiledBoundary#{SecureRandom.hex(12)}"
        req["Content-Type"] = "multipart/form-data; boundary=#{boundary}"
        req.body = build_multipart_body(boundary, body, files)
      elsif !body.nil?
        req["Content-Type"] = "application/json"
        req.body = JSON.generate(body)
      end

      http.request(req)
    end

    def build_multipart_body(boundary, body, files)
      parts = +"".b
      unless body.nil?
        parts << "--#{boundary}\r\n".b
        parts << "Content-Disposition: form-data; name=\"payload_json\"\r\n".b
        parts << "Content-Type: application/json\r\n\r\n".b
        parts << JSON.generate(body).b
        parts << "\r\n".b
      end

      files.each_with_index do |file, idx|
        filename = file[:filename] || file["filename"] || "file_#{idx}.bin"
        content_type = file[:content_type] || file["content_type"] || "application/octet-stream"
        data = (file[:data] || file["data"] || "").b

        parts << "--#{boundary}\r\n".b
        parts << "Content-Disposition: form-data; name=\"files[#{idx}]\"; filename=\"#{filename}\"\r\n".b
        parts << "Content-Type: #{content_type}\r\n\r\n".b
        parts << data
        parts << "\r\n".b
      end

      parts << "--#{boundary}--\r\n".b
      parts
    end

    def parse_response_body(raw)
      return nil if raw.nil? || raw.empty?

      JSON.parse(raw)
    rescue JSON::ParserError
      raw
    end

    def extract_retry_after(response, parsed)
      header_val = response["retry-after"] || response["x-ratelimit-reset-after"]
      if header_val && !header_val.empty?
        val = header_val.to_f
        return val if val >= 0.0
      end

      if parsed.is_a?(Hash) && parsed["retry_after"]
        val = parsed["retry_after"].to_f
        return val if val >= 0.0
      end

      1.0
    end

    def encode_audit_log_reason(reason)
      URI.encode_www_form_component(reason.to_s).gsub("+", "%20")
    end

    def encode_path_component(str)
      URI.encode_www_form_component(str.to_s).gsub("+", "%20")
    end

    def compact_hash(hash)
      hash.reject { |_k, v| v.nil? }
    end
  end
end
