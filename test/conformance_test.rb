require "minitest/autorun"
require "socket"
require "json"
require "zlib"
require "openssl"
require "base64"
require "digest"
require "uri"
require "veiled"

class LoopbackHTTPServer
  attr_reader :port, :requests

  def initialize(&handler)
    @handler = handler
    @requests = []
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @running = true
    @thread = Thread.new { serve_loop }
  end

  def base_url
    "http://127.0.0.1:#{@port}/api/v10"
  end

  def close
    @running = false
    @server.close unless @server.closed?
    @thread.kill
    @thread.join(1)
  end

  private

  def serve_loop
    while @running
      client = @server.accept
      handle_client(client)
    end
  rescue IOError, Errno::EBADF, Errno::EINVAL
    nil
  end

  def handle_client(client)
    request_line = client.gets("\r\n")
    return unless request_line

    method, full_path, _version = request_line.strip.split(" ", 3)
    headers = {}
    while (line = client.gets("\r\n"))
      break if line == "\r\n"

      k, v = line.split(":", 2)
      headers[k.strip.downcase] = v.strip if k && v
    end

    content_length = headers["content-length"].to_i
    body = content_length.positive? ? client.read(content_length) : ""

    path, query_str = full_path.split("?", 2)
    req = {
      method: method,
      path: path,
      query: query_str,
      headers: headers,
      body: body
    }
    @requests << req

    status, resp_headers, resp_body = @handler.call(req)
    resp_headers ||= {}
    resp_body_bytes = resp_body.to_s.b

    status_text = { 200 => "OK", 201 => "Created", 204 => "No Content", 400 => "Bad Request", 429 => "Too Many Requests", 404 => "Not Found" }.fetch(status, "OK")
    out = +"HTTP/1.1 #{status} #{status_text}\r\n"
    out << "Content-Type: application/json\r\n" unless resp_headers.keys.any? { |k| k.downcase == "content-type" }
    out << "Content-Length: #{resp_body_bytes.bytesize}\r\n"
    out << "Connection: close\r\n"
    resp_headers.each { |k, v| out << "#{k}: #{v}\r\n" }
    out << "\r\n"
    client.write(out.b + resp_body_bytes)
  ensure
    client&.close
  end
end

class LoopbackGatewayServer
  GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

  attr_reader :port, :received_payloads

  def initialize
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @received_payloads = []
    @deflater = Zlib::Deflate.new
    @thread = Thread.new { serve_one }
  end

  def url
    "ws://127.0.0.1:#{@port}/?v=10&encoding=json&compress=zlib-stream"
  end

  def close
    @server.close unless @server.closed?
    @deflater.close unless @deflater.closed?
    @thread.kill
    @thread.join(1)
  end

  private

  def serve_one
    client = @server.accept
    headers = {}
    client.gets("\r\n")
    while (line = client.gets("\r\n"))
      break if line == "\r\n"

      k, v = line.split(":", 2)
      headers[k.strip.downcase] = v.strip if k && v
    end

    accept_key = Base64.strict_encode64(Digest::SHA1.digest("#{headers["sec-websocket-key"]}#{GUID}"))
    client.write(
      "HTTP/1.1 101 Switching Protocols\r\n" \
      "Upgrade: websocket\r\n" \
      "Connection: Upgrade\r\n" \
      "Sec-WebSocket-Accept: #{accept_key}\r\n\r\n"
    )

    send_zlib_json(client, { op: 10, d: { heartbeat_interval: 45_000 } })

    ident = read_client_json(client)
    @received_payloads << ident if ident

    send_zlib_json(client, {
      op: 0,
      s: 1,
      t: "READY",
      d: {
        v: 10,
        session_id: "sess-rb-123",
        resume_gateway_url: "wss://gateway.veiled.lol"
      }
    })

    hb = read_client_json(client)
    @received_payloads << hb if hb
    send_zlib_json(client, { op: 11 })

    2.times do
      msg = read_client_json(client)
      @received_payloads << msg if msg
    end

    send_frame(client, 0x8, [1000].pack("n"))
  rescue IOError, Errno::EBADF, EOFError
    nil
  ensure
    client&.close
  end

  def send_zlib_json(client, obj)
    raw = JSON.generate(obj)
    compressed = @deflater.deflate(raw, Zlib::SYNC_FLUSH)
    send_frame(client, 0x2, compressed)
  end

  def send_frame(client, opcode, payload)
    bytes = payload.b
    len = bytes.bytesize
    header = [0x80 | opcode].pack("C")
    header << if len < 126
                [len].pack("C")
              elsif len < 65_536
                [126, len].pack("Cn")
              else
                [127, len].pack("CQ>")
              end
    client.write(header + bytes)
  end

  def read_client_json(client)
    first_two = client.read(2)
    return nil unless first_two && first_two.bytesize == 2

    _b1, b2 = first_two.unpack("C2")
    masked = (b2 & 0x80) != 0
    len = b2 & 0x7F
    len = client.read(2).unpack1("n") if len == 126
    len = client.read(8).unpack1("Q>") if len == 127
    mask_key = masked ? client.read(4).bytes : nil
    payload = len.positive? ? client.read(len) : "".b

    if mask_key
      unmasked = +"".b
      payload.each_byte.with_index { |b, i| unmasked << (b ^ mask_key[i & 3]) }
      payload = unmasked
    end

    JSON.parse(payload.force_encoding(Encoding::UTF_8))
  end
end

class VeiledConformanceTest < Minitest::Test
  def test_ed25519_verification_openssl_and_pure_ruby
    key = OpenSSL::PKey.generate_key("ED25519")
    spki = key.public_to_der
    raw_pub = spki.byteslice(-32, 32)
    pub_hex = raw_pub.unpack1("H*")

    timestamp = "1700000000"
    body = '{"type":1}'
    message = "#{timestamp}#{body}".b
    sig_bytes = key.sign(nil, message)
    sig_hex = sig_bytes.unpack1("H*")

    assert Veiled::InteractionVerifier.verify(
      public_key_hex: pub_hex,
      signature_hex: sig_hex,
      timestamp: timestamp,
      body: body
    )
    assert Veiled::InteractionVerifier.verify_request(
      headers: { "X-Signature-Ed25519" => sig_hex, "X-Signature-Timestamp" => timestamp },
      body: body,
      public_key_hex: pub_hex
    )

    assert Veiled::InteractionVerifier.verify_openssl(raw_pub, sig_bytes, message)
    assert Veiled::InteractionVerifier.verify_pure_ruby(raw_pub, sig_bytes, message)

    refute Veiled::InteractionVerifier.verify(
      public_key_hex: pub_hex,
      signature_hex: sig_hex,
      timestamp: timestamp,
      body: '{"type":2}'
    )
    refute Veiled::InteractionVerifier.verify_pure_ruby(raw_pub, sig_bytes, "#{timestamp}{\"type\":2}".b)
    refute Veiled::InteractionVerifier.verify(
      public_key_hex: "not-hex",
      signature_hex: sig_hex,
      timestamp: timestamp,
      body: body
    )
  end

  def test_zlib_stream_inflater_multiple_frames_and_chunked_delivery
    deflater = Zlib::Deflate.new
    inflater = Veiled::ZlibStreamInflater.new

    msg1 = JSON.generate({ op: 10, d: { heartbeat_interval: 41_250 } })
    msg2 = JSON.generate({ op: 0, t: "READY", s: 1, d: { session_id: "s1" } })

    frame1 = deflater.deflate(msg1, Zlib::SYNC_FLUSH)
    frame2 = deflater.deflate(msg2, Zlib::SYNC_FLUSH)

    half = frame1.bytesize / 2
    assert_nil inflater.push(frame1.byteslice(0, half))
    out1 = inflater.push(frame1.byteslice(half..-1))
    assert_equal msg1, out1

    out2 = inflater.push(frame2)
    assert_equal msg2, out2
  ensure
    deflater&.close
    inflater&.close
  end

  def test_discordrb_compat_url_rewriting_and_patch
    assert_equal "https://api.veiled.lol/api/v10", Veiled::Compat::Discordrb::API_BASE
    assert_equal "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream", Veiled::Compat::Discordrb::GATEWAY_URL
    assert_equal "https://cdn.veiled.lol", Veiled::Compat::Discordrb::CDN_BASE

    assert_equal(
      "https://api.veiled.lol/api/v10/channels/123/messages?limit=5",
      Veiled::Compat::Discordrb.rewrite_url("https://discord.com/api/v10/channels/123/messages?limit=5")
    )
    assert_equal(
      "https://api.veiled.lol/api/v10/users/@me",
      Veiled::Compat::Discordrb.rewrite_url("https://discordapp.com/api/v9/users/@me")
    )
    assert_equal(
      "https://cdn.veiled.lol/avatars/42/abc.png?size=256",
      Veiled::Compat::Discordrb.rewrite_url("https://cdn.discordapp.com/avatars/42/abc.png?size=256")
    )
    assert_equal(
      "wss://gateway.veiled.lol/?v=10&encoding=json&compress=zlib-stream",
      Veiled::Compat::Discordrb.rewrite_url("wss://gateway.discord.gg/?v=10&encoding=json")
    )

    Object.const_set(:Discordrb, Module.new) unless defined?(::Discordrb)
    unless defined?(::Discordrb::API)
      api_mod = Module.new do
        const_set(:APIBASE, "https://discord.com/api/v9")
        const_set(:CDN_URL, "https://cdn.discordapp.com")
        def self.api_base
          APIBASE
        end
      end
      ::Discordrb.const_set(:API, api_mod)
    end

    Veiled::Compat::Discordrb.patch!
    assert Veiled::Compat::Discordrb.patched?
    assert_equal Veiled::Compat::Discordrb::API_BASE, ::Discordrb::API::APIBASE
    assert_equal Veiled::Compat::Discordrb::CDN_BASE, ::Discordrb::API::CDN_URL
    assert_equal Veiled::Compat::Discordrb::API_BASE, ::Discordrb::API.api_base

    http = Net::HTTP.new("discord.com", 443)
    assert_equal "api.veiled.lol", http.address

    Veiled::Compat::Discordrb.patch!(api_base: "http://127.0.0.1:4915/api/v10")
    local_http = Net::HTTP.new("discord.com", 443)
    local_http.use_ssl = true
    assert_equal "127.0.0.1", local_http.address
    assert_equal 4915, local_http.port
    assert_equal false, local_http.use_ssl?
  ensure
    Veiled::Compat::Discordrb.unpatch!
  end

  def test_rest_v10_loopback_endpoints_audit_reason_and_429_retry
    rate_limit_hits = 0

    server = LoopbackHTTPServer.new do |req|
      if req[:path] == "/api/v10/channels/c1/messages" && req[:method] == "POST"
        rate_limit_hits += 1
        if rate_limit_hits == 1
          next [429, { "Retry-After" => "0.02" }, JSON.generate({ message: "You are being rate limited.", retry_after: 0.02, global: false })]
        end
      end

      parsed_body = req[:body].empty? ? nil : (JSON.parse(req[:body]) rescue req[:body])
      [
        200,
        {},
        JSON.generate({
          ok: true,
          method: req[:method],
          path: req[:path],
          query: req[:query],
          auth: req[:headers]["authorization"],
          reason: req[:headers]["x-audit-log-reason"],
          body: parsed_body
        })
      ]
    end

    slept = []
    client = Veiled::RestClient.new(
      "test-bot-token",
      api_base: server.base_url,
      sleep_proc: ->(sec) { slept << sec }
    )

    me = client.get_current_user
    assert_equal "/api/v10/users/@me", me["path"]
    assert_equal "Bot test-bot-token", me["auth"]

    avatar_uri = Veiled::RestClient.encode_data_uri("PNGDATA", mime_type: "image/png")
    mod_me = client.modify_current_user(username: "VeiledRuby", avatar: avatar_uri)
    assert_equal "PATCH", mod_me["method"]
    assert_equal avatar_uri, mod_me.dig("body", "avatar")

    msg = client.create_message("c1", { content: "hello" }, reason: "Moderation: spam & links!")
    assert_equal 2, rate_limit_hits
    assert_equal [0.02], slept
    assert_equal "Moderation%3A%20spam%20%26%20links%21", msg["reason"]
    assert_equal "hello", msg.dig("body", "content")

    poll = client.create_poll_message("c1", poll: { question: { text: "Q?" }, answers: [{ poll_media: { text: "A" } }] })
    assert_equal "Q?", poll.dig("body", "poll", "question", "text")
    voters = client.get_answer_voters("c1", "m1", 1, limit: 25)
    assert_equal "/api/v10/channels/c1/polls/m1/answers/1", voters["path"]
    expired = client.end_poll("c1", "m1")
    assert_equal "/api/v10/channels/c1/polls/m1/expire", expired["path"]

    cmd = client.create_guild_application_command("app1", "g1", { name: "ping", description: "Ping" })
    assert_equal "/api/v10/applications/app1/guilds/g1/commands", cmd["path"]
    perms = client.edit_application_command_permissions("app1", "g1", "cmd1", permissions: [{ id: "r1", type: 1, permission: true }], bearer_token: "oauth-tok")
    assert_equal "Bearer oauth-tok", perms["auth"]
    assert_equal "/api/v10/applications/app1/guilds/g1/commands/cmd1/permissions", perms["path"]

    joined = client.add_guild_member("g1", "u1", access_token: "join-tok", nick: "Rubyist")
    assert_equal "PUT", joined["method"]
    assert_equal "join-tok", joined.dig("body", "access_token")

    flagged = client.modify_guild_member("g1", "u1", { flags: 4 }, reason: "Bypass verification")
    assert_equal 4, flagged.dig("body", "flags")

    bb = client.bulk_guild_ban("g1", user_ids: %w[u1 u2], delete_message_seconds: 3600, reason: "Raid cleanup")
    assert_equal "/api/v10/guilds/g1/bulk-ban", bb["path"]
    assert_equal %w[u1 u2], bb.dig("body", "user_ids")

    prune = client.begin_guild_prune("g1", days: 14, reason: "Inactive members")
    assert_equal "/api/v10/guilds/g1/prune", prune["path"]
    assert_equal 14, prune.dig("body", "days")

    sb = client.create_guild_soundboard_sound("g1", name: "airhorn", sound: "data:audio/ogg;base64,T2dnUw==", volume: 0.75)
    assert_equal "/api/v10/guilds/g1/soundboard-sounds", sb["path"]
    assert_in_delta 0.75, sb.dig("body", "volume"), 1e-6

    sb_mod = client.modify_guild_soundboard_sound("g1", "s1", volume: 0.5)
    assert_in_delta 0.5, sb_mod.dig("body", "volume"), 1e-6

    sb_send = client.send_soundboard_sound("vc1", sound_id: "s1", source_guild_id: "g1")
    assert_equal "/api/v10/channels/vc1/send-soundboard-sound", sb_send["path"]

    am = client.create_auto_moderation_rule("g1", { name: "Block Bad Words", event_type: 1, trigger_type: 1 })
    assert_equal "/api/v10/guilds/g1/auto-moderation/rules", am["path"]

    audit = client.get_guild_audit_log("g1", action_type: 22, limit: 10)
    assert_equal "/api/v10/guilds/g1/audit-logs", audit["path"]
    assert_includes audit["query"], "action_type=22"

    stage = client.create_stage_instance(channel_id: "st1", topic: "Ruby Townhall")
    assert_equal "/api/v10/stage-instances", stage["path"]
    assert_equal "Ruby Townhall", stage.dig("body", "topic")

    wh = client.create_webhook("c1", name: "DeployHook")
    assert_equal "/api/v10/channels/c1/webhooks", wh["path"]
    wh_exec = client.execute_webhook("wh1", "whtok", { content: "Deployed!" }, wait: true)
    assert_equal "/api/v10/webhooks/wh1/whtok", wh_exec["path"]
    assert_nil wh_exec["auth"]

    rc = client.update_application_role_connection_metadata_records("app1", [{ type: 2, key: "level", name: "Level", description: "Min level" }])
    assert_equal "/api/v10/applications/app1/role-connections/metadata", rc["path"]

    ent = client.create_test_entitlement("app1", sku_id: "sku1", owner_id: "u1", owner_type: 2)
    assert_equal "/api/v10/applications/app1/entitlements", ent["path"]
    assert_equal 2, ent.dig("body", "owner_type")
  ensure
    server&.close
  end

  def test_rest_multipart_file_upload_and_400_50035_error_normalization
    captured_multipart = nil

    server = LoopbackHTTPServer.new do |req|
      if req[:path] == "/api/v10/channels/c1/messages" && req[:method] == "POST"
        captured_multipart = req
        next [200, {}, JSON.generate({ id: "m-file-1", channel_id: "c1", attachments: [{ filename: "hello.txt" }] })]
      end

      if req[:path].include?("99999999999999999999999999999")
        next [
          400,
          {},
          JSON.generate({ code: 50035, message: "Invalid Form Body: snowflake exceeds uint64 range" })
        ]
      end

      [404, {}, JSON.generate({ message: "Not Found" })]
    end

    client = Veiled::RestClient.new("test-bot-token", api_base: server.base_url)

    resp = client.create_message(
      "c1",
      { content: "see attached file" },
      files: [{ filename: "hello.txt", content_type: "text/plain", data: "hello veiled ruby multipart" }]
    )
    assert_equal "m-file-1", resp["id"]
    refute_nil captured_multipart

    ct = captured_multipart[:headers]["content-type"]
    assert ct.start_with?("multipart/form-data; boundary="), "expected multipart content-type, got #{ct.inspect}"
    boundary = ct.split("boundary=", 2).last
    raw = captured_multipart[:body]

    assert_includes raw, "--#{boundary}\r\n"
    assert_includes raw, 'Content-Disposition: form-data; name="payload_json"'
    assert_includes raw, '{"content":"see attached file"}'
    assert_includes raw, 'Content-Disposition: form-data; name="files[0]"; filename="hello.txt"'
    assert_includes raw, "Content-Type: text/plain"
    assert_includes raw, "hello veiled ruby multipart"
    assert_includes raw, "--#{boundary}--\r\n"

    err = assert_raises(Veiled::APIError) do
      client.get_channel("99999999999999999999999999999")
    end
    assert_equal 400, err.status
    assert_equal 50035, err.code
    assert_equal 50035, err.body["code"]
    assert_includes err.message, "Invalid Form Body"
  ensure
    server&.close
  end

  def test_gateway_restore_session
    gateway = Veiled::GatewayClient.new(token: "test-token", intents: 1)
    assert_same gateway, gateway.restore_session(session_id: "session", sequence: 42)
    assert_equal "session", gateway.session_id
    assert_equal 42, gateway.seq
    assert_raises(ArgumentError) { gateway.restore_session(session_id: "", sequence: -1) }
  end

  def test_gateway_v10_zlib_stream_loopback_lifecycle
    server = LoopbackGatewayServer.new
    dispatched = []
    hello_ms = nil
    acked = false

    gw = Veiled::GatewayClient.new(
      token: "gw-test-token",
      intents: Veiled::GatewayClient::Intents::GUILDS | Veiled::GatewayClient::Intents::GUILD_VOICE_STATES,
      gateway_url: server.url,
      on_hello: ->(ms) { hello_ms = ms },
      on_heartbeat_ack: -> { acked = true },
      on_dispatch: ->(event, data) { dispatched << [event, data] }
    )

    gw.connect!
    p1 = gw.step
    assert_equal 10, p1["op"]
    assert_equal 45_000, hello_ms

    p2 = gw.step
    assert_equal "READY", p2["t"]
    assert_equal "sess-rb-123", gw.session_id
    assert_equal 1, gw.seq
    assert_equal 1, dispatched.length

    gw.send_heartbeat
    p3 = gw.step
    assert_equal 11, p3["op"]
    assert acked

    gw.send_voice_state_update(guild_id: "g1", channel_id: "vc1", self_mute: true, self_deaf: false)
    gw.send_resume

    assert_nil gw.step

    ops = server.received_payloads.map { |p| p["op"] }
    assert_equal [2, 1, 4, 6], ops
    assert_equal "gw-test-token", server.received_payloads[0].dig("d", "token")
    assert_equal "vc1", server.received_payloads[2].dig("d", "channel_id")
    assert_equal "sess-rb-123", server.received_payloads[3].dig("d", "session_id")
  ensure
    gw&.close
    server&.close
  end
end
