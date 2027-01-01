require "socket"
require "openssl"
require "uri"
require "base64"
require "digest"
require "securerandom"
require "json"
require "zlib"
require_relative "version"
require_relative "errors"

module Veiled
  class ZlibStreamInflater
    ZLIB_SUFFIX = "\x00\x00\xff\xff".b.freeze

    def initialize
      @inflater = Zlib::Inflate.new
      @buffer = +"".b
    end

    def push(chunk)
      @buffer << chunk.b
      return nil unless @buffer.bytesize >= 4 && @buffer.end_with?(ZLIB_SUFFIX)

      payload = @inflater.inflate(@buffer)
      @buffer.clear
      payload.force_encoding(Encoding::UTF_8)
    end

    def reset!
      close
      @inflater = Zlib::Inflate.new
      @buffer = +"".b
    end

    def close
      @inflater.close unless @inflater.closed?
    rescue Zlib::Error
      nil
    end
  end

  class WebSocketClient
    GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    OPCODE_CONT   = 0x0
    OPCODE_TEXT   = 0x1
    OPCODE_BINARY = 0x2
    OPCODE_CLOSE  = 0x8
    OPCODE_PING   = 0x9
    OPCODE_PONG   = 0xA

    attr_reader :url

    def initialize(url, open_timeout: 10, headers: {})
      @url = url
      @open_timeout = open_timeout
      @headers = headers
      @socket = nil
      @write_mutex = Mutex.new
      @closed = true
    end

    def connect
      uri = URI.parse(@url)
      host = uri.host
      use_ssl = (uri.scheme == "wss")
      port = uri.port || (use_ssl ? 443 : 80)
      path = uri.request_uri

      tcp = TCPSocket.new(host, port)
      tcp.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

      if use_ssl
        ctx = OpenSSL::SSL::SSLContext.new
        ctx.set_params(verify_mode: OpenSSL::SSL::VERIFY_PEER)
        ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
        ssl.hostname = host
        ssl.sync_close = true
        ssl.connect
        @socket = ssl
      else
        @socket = tcp
      end

      perform_handshake(host, port, path, use_ssl)
      @closed = false
      self
    end

    def closed?
      @closed || @socket.nil? || @socket.closed?
    end

    def send_text(text)
      send_frame(OPCODE_TEXT, text.to_s.b)
    end

    def send_binary(bytes)
      send_frame(OPCODE_BINARY, bytes.b)
    end

    def send_pong(payload = "".b)
      send_frame(OPCODE_PONG, payload.b)
    end

    def send_close(code = 1000, reason = "")
      return if closed?

      payload = [code].pack("n") + reason.to_s.b
      send_frame(OPCODE_CLOSE, payload)
    rescue IOError, SystemCallError, GatewayError
      nil
    end

    def read_message
      msg_opcode = nil
      fragments = +"".b

      loop do
        fin, opcode, payload = read_frame
        return [OPCODE_CLOSE, payload] if opcode == OPCODE_CLOSE

        if opcode == OPCODE_PING
          send_pong(payload)
          next
        end
        next if opcode == OPCODE_PONG

        if opcode != OPCODE_CONT
          msg_opcode = opcode
          fragments = +"".b
        end

        fragments << payload
        return [msg_opcode, fragments] if fin
      end
    end

    def close(code = 1000, reason = "")
      return if @closed

      send_close(code, reason)
      @closed = true
      @socket&.close
    rescue IOError, SystemCallError
      nil
    end

    private

    def perform_handshake(host, port, path, use_ssl)
      ws_key = Base64.strict_encode64(SecureRandom.random_bytes(16))
      host_header = (use_ssl && port == 443) || (!use_ssl && port == 80) ? host : "#{host}:#{port}"

      lines = [
        "GET #{path} HTTP/1.1",
        "Host: #{host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Key: #{ws_key}",
        "Sec-WebSocket-Version: 13",
        "User-Agent: #{USER_AGENT}"
      ]
      @headers.each { |k, v| lines << "#{k}: #{v}" }
      lines << ""
      lines << ""

      @socket.write(lines.join("\r\n"))

      status_line = @socket.gets("\r\n")
      raise GatewayError, "WebSocket handshake failed: empty response" unless status_line
      raise GatewayError, "WebSocket handshake rejected: #{status_line.strip}" unless status_line.include?("101")

      resp_headers = {}
      while (line = @socket.gets("\r\n"))
        break if line == "\r\n"

        k, v = line.split(":", 2)
        resp_headers[k.strip.downcase] = v.strip if k && v
      end

      expected_accept = Base64.strict_encode64(Digest::SHA1.digest("#{ws_key}#{GUID}"))
      return if resp_headers["sec-websocket-accept"] == expected_accept

      raise GatewayError, "WebSocket handshake failed: invalid Sec-WebSocket-Accept"
    end

    def send_frame(opcode, payload)
      raise GatewayError, "WebSocket is closed" if closed?

      mask_key = SecureRandom.random_bytes(4).bytes
      len = payload.bytesize

      header = [0x80 | opcode].pack("C")
      if len < 126
        header << [0x80 | len].pack("C")
      elsif len < 65_536
        header << [0x80 | 126, len].pack("Cn")
      else
        header << [0x80 | 127, len].pack("CQ>")
      end
      header << mask_key.pack("C4")

      masked = +"".b
      payload.each_byte.with_index do |b, i|
        masked << (b ^ mask_key[i & 3])
      end

      @write_mutex.synchronize do
        @socket.write(header + masked)
      end
    end

    def read_frame
      first_two = read_exact(2)
      b1, b2 = first_two.unpack("C2")
      fin = (b1 & 0x80) != 0
      opcode = b1 & 0x0F
      masked = (b2 & 0x80) != 0
      len = b2 & 0x7F

      if len == 126
        len = read_exact(2).unpack1("n")
      elsif len == 127
        len = read_exact(8).unpack1("Q>")
      end

      mask_key = masked ? read_exact(4).bytes : nil
      payload = len.positive? ? read_exact(len) : "".b

      if mask_key
        unmasked = +"".b
        payload.each_byte.with_index do |b, i|
          unmasked << (b ^ mask_key[i & 3])
        end
        payload = unmasked
      end

      [fin, opcode, payload]
    end

    def read_exact(n)
      buf = +"".b
      while buf.bytesize < n
        chunk = @socket.read(n - buf.bytesize)
        raise EOFError, "WebSocket connection closed" if chunk.nil? || chunk.empty?

        buf << chunk
      end
      buf
    end
  end

  class GatewayClient
    module Opcodes
      DISPATCH              = 0
      HEARTBEAT             = 1
      IDENTIFY              = 2
      PRESENCE_UPDATE       = 3
      VOICE_STATE_UPDATE    = 4
      RESUME                = 6
      RECONNECT             = 7
      REQUEST_GUILD_MEMBERS = 8
      INVALID_SESSION       = 9
      HELLO                 = 10
      HEARTBEAT_ACK         = 11
    end

    module Intents
      GUILDS                        = 1 << 0
      GUILD_MEMBERS                 = 1 << 1
      GUILD_MODERATION              = 1 << 2
      GUILD_EMOJIS_AND_STICKERS     = 1 << 3
      GUILD_INTEGRATIONS            = 1 << 4
      GUILD_WEBHOOKS                = 1 << 5
      GUILD_INVITES                 = 1 << 6
      GUILD_VOICE_STATES            = 1 << 7
      GUILD_PRESENCES               = 1 << 8
      GUILD_MESSAGES                = 1 << 9
      GUILD_MESSAGE_REACTIONS       = 1 << 10
      GUILD_MESSAGE_TYPING          = 1 << 11
      DIRECT_MESSAGES               = 1 << 12
      DIRECT_MESSAGE_REACTIONS      = 1 << 13
      DIRECT_MESSAGE_TYPING         = 1 << 14
      MESSAGE_CONTENT               = 1 << 15
      GUILD_SCHEDULED_EVENTS        = 1 << 16
      AUTO_MODERATION_CONFIGURATION = 1 << 20
      AUTO_MODERATION_EXECUTION     = 1 << 21
      GUILD_MESSAGE_POLLS           = 1 << 24
      DIRECT_MESSAGE_POLLS          = 1 << 25
    end

    attr_reader :url, :seq, :session_id, :resume_gateway_url, :heartbeat_interval_ms, :last_heartbeat_ack

    def initialize(
      token:,
      intents:,
      gateway_url: DEFAULT_GATEWAY_URL,
      shard: nil,
      large_threshold: 50,
      presence: nil,
      properties: nil,
      on_dispatch: nil,
      on_hello: nil,
      on_heartbeat_ack: nil,
      on_close: nil
    )
      @token = token.to_s.sub(/\ABot\s+/i, "")
      @intents = intents.to_i
      @url = ensure_gateway_query(gateway_url)
      @shard = shard
      @large_threshold = large_threshold
      @presence = presence
      @properties = properties || {
        os: RUBY_PLATFORM,
        browser: "veiled.rb",
        device: "veiled.rb"
      }
      @on_dispatch = on_dispatch
      @on_hello = on_hello
      @on_heartbeat_ack = on_heartbeat_ack
      @on_close = on_close

      @seq = nil
      @session_id = nil
      @resume_gateway_url = nil
      @heartbeat_interval_ms = nil
      @last_heartbeat_ack = false
      @ws = nil
      @inflater = ZlibStreamInflater.new
      @heartbeat_thread = nil
      @running = false
    end

    def restore_session(session_id:, sequence:)
      raise ArgumentError, "Invalid session" unless session_id.is_a?(String) && !session_id.empty? && sequence.is_a?(Integer) && sequence >= 0
      raise "Restore session before connecting" if @running
      @session_id = session_id
      @seq = sequence
      self
    end

    def run
      connect!
      read_loop
    ensure
      stop_heartbeat
      @inflater.close
    end

    def connect!
      @inflater.reset!
      @ws = WebSocketClient.new(@url)
      @ws.connect
      @running = true
      self
    end

    def step
      return nil unless @running && @ws && !@ws.closed?

      opcode, raw = @ws.read_message
      if opcode == WebSocketClient::OPCODE_CLOSE
        code = raw.bytesize >= 2 ? raw.unpack1("n") : 1000
        @running = false
        @on_close&.call(code)
        return nil
      end

      json_str = if opcode == WebSocketClient::OPCODE_BINARY
                   @inflater.push(raw)
                 else
                   raw.force_encoding(Encoding::UTF_8)
                 end
      return :buffering if json_str.nil?

      payload = JSON.parse(json_str)
      handle_payload(payload)
      payload
    rescue EOFError
      @running = false
      @on_close&.call(1006)
      nil
    end

    def send_payload(op, data)
      @ws.send_text(JSON.generate({ op: op, d: data }))
    end

    def send_heartbeat
      send_payload(Opcodes::HEARTBEAT, @seq)
    end

    def send_identify
      d = {
        token: @token,
        intents: @intents,
        properties: @properties,
        large_threshold: @large_threshold
      }
      d[:shard] = @shard if @shard
      d[:presence] = @presence if @presence
      send_payload(Opcodes::IDENTIFY, d)
    end

    def send_resume(session_id: @session_id, seq: @seq)
      send_payload(Opcodes::RESUME, {
        token: @token,
        session_id: session_id,
        seq: seq
      })
    end

    def send_voice_state_update(guild_id:, channel_id:, self_mute: false, self_deaf: false)
      send_payload(Opcodes::VOICE_STATE_UPDATE, {
        guild_id: guild_id.to_s,
        channel_id: channel_id&.to_s,
        self_mute: !!self_mute,
        self_deaf: !!self_deaf
      })
    end

    def request_guild_members(guild_id:, query: "", limit: 0, presences: false, user_ids: nil, nonce: nil)
      d = { guild_id: guild_id.to_s, limit: limit, presences: presences }
      if user_ids
        d[:user_ids] = user_ids.map(&:to_s)
      else
        d[:query] = query
      end
      d[:nonce] = nonce if nonce
      send_payload(Opcodes::REQUEST_GUILD_MEMBERS, d)
    end

    def update_presence(status: "online", activities: [], afk: false, since: nil)
      send_payload(Opcodes::PRESENCE_UPDATE, {
        since: since,
        activities: activities,
        status: status,
        afk: afk
      })
    end

    def close(code = 1000, reason = "normal closure")
      @running = false
      stop_heartbeat
      @ws&.close(code, reason)
      @inflater.close
    end

    private

    def read_loop
      while @running
        res = step
        break if res.nil?
      end
    end

    def handle_payload(payload)
      op = payload["op"]
      @seq = payload["s"] unless payload["s"].nil?

      case op
      when Opcodes::HELLO
        @heartbeat_interval_ms = payload.dig("d", "heartbeat_interval").to_i
        @on_hello&.call(@heartbeat_interval_ms)
        start_heartbeat(@heartbeat_interval_ms)
        if @session_id && !@seq.nil?
          send_resume
        else
          send_identify
        end
      when Opcodes::DISPATCH
        event = payload["t"]
        data = payload["d"]
        if event == "READY" && data.is_a?(Hash)
          @session_id = data["session_id"]
          @resume_gateway_url = data["resume_gateway_url"]
        end
        @on_dispatch&.call(event, data)
      when Opcodes::HEARTBEAT
        send_heartbeat
      when Opcodes::HEARTBEAT_ACK
        @last_heartbeat_ack = true
        @on_heartbeat_ack&.call
      when Opcodes::RECONNECT
        close(4000, "reconnect requested")
      when Opcodes::INVALID_SESSION
        resumable = payload["d"] == true
        unless resumable
          @session_id = nil
          @seq = nil
        end
        send_identify
      end
    end

    def start_heartbeat(interval_ms)
      stop_heartbeat
      return unless interval_ms.positive?

      interval_sec = interval_ms / 1000.0
      @heartbeat_thread = Thread.new do
        sleep(interval_sec * rand(0.1..0.5))
        while @running && @ws && !@ws.closed?
          begin
            send_heartbeat
          rescue StandardError
            break
          end
          sleep(interval_sec)
        end
      end
    end

    def stop_heartbeat
      @heartbeat_thread&.kill
      @heartbeat_thread = nil
    end

    def ensure_gateway_query(url)
      uri = URI.parse(url)
      params = uri.query ? URI.decode_www_form(uri.query).to_h : {}
      params["v"] ||= "10"
      params["encoding"] ||= "json"
      params["compress"] ||= "zlib-stream"
      uri.query = URI.encode_www_form(params)
      uri.to_s
    end
  end
end
