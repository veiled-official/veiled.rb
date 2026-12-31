require "openssl"
require "digest"

module Veiled
  module InteractionVerifier
    ED25519_SPKI_PREFIX = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00".b.freeze

    P  = (1 << 255) - 19
    L  = (1 << 252) + 27_742_317_777_372_353_535_851_937_790_883_648_493
    D  = (-121_665 * 121_666.pow(P - 2, P)) % P
    I  = 2.pow((P - 1) / 4, P)
    BY = (4 * 5.pow(P - 2, P)) % P
    BX = begin
      x2 = ((BY * BY - 1) * (D * BY * BY + 1).pow(P - 2, P)) % P
      x = x2.pow((P + 3) / 8, P)
      x = (x * I) % P if (x * x - x2) % P != 0
      x = P - x if x.odd?
      x
    end
    BASE_POINT = [BX, BY, 1, (BX * BY) % P].freeze

    module_function

    def verify(public_key_hex:, signature_hex:, timestamp:, body:)
      pubkey = decode_hex(public_key_hex, 32)
      signature = decode_hex(signature_hex, 64)
      return false unless pubkey && signature

      message = "#{timestamp}#{body}".b

      begin
        verify_openssl(pubkey, signature, message)
      rescue OpenSSL::PKey::PKeyError, NotImplementedError
        verify_pure_ruby(pubkey, signature, message)
      end
    end

    def verify_request(headers:, body:, public_key_hex:)
      normalized = {}
      headers.each { |k, v| normalized[k.to_s.downcase.tr("_", "-")] = v }

      signature = normalized["x-signature-ed25519"] || normalized["http-x-signature-ed25519"]
      timestamp = normalized["x-signature-timestamp"] || normalized["http-x-signature-timestamp"]
      return false if signature.nil? || timestamp.nil?

      verify(
        public_key_hex: public_key_hex,
        signature_hex: signature,
        timestamp: timestamp,
        body: body
      )
    end

    def verify_openssl(pubkey_bytes, signature_bytes, message_bytes)
      pkey = OpenSSL::PKey.read(ED25519_SPKI_PREFIX + pubkey_bytes)
      pkey.verify(nil, signature_bytes, message_bytes)
    end

    def verify_pure_ruby(pubkey_bytes, signature_bytes, message_bytes)
      return false unless pubkey_bytes.bytesize == 32 && signature_bytes.bytesize == 64

      r_bytes = signature_bytes.byteslice(0, 32)
      s_bytes = signature_bytes.byteslice(32, 32)
      s = le_bytes_to_int(s_bytes)
      return false if s >= L

      a_point = decode_point(pubkey_bytes)
      r_point = decode_point(r_bytes)
      return false unless a_point && r_point

      h = le_bytes_to_int(Digest::SHA512.digest(r_bytes + pubkey_bytes + message_bytes)) % L
      sb = scalar_mult(BASE_POINT, s)
      r_plus_ha = point_add(r_point, scalar_mult(a_point, h))
      points_equal?(sb, r_plus_ha)
    end

    def decode_hex(hex, expected_bytes)
      return nil unless hex.is_a?(String)
      return nil unless hex.bytesize == expected_bytes * 2 && /\A[0-9a-fA-F]+\z/.match?(hex)

      [hex].pack("H*")
    end

    def le_bytes_to_int(bytes)
      val = 0
      bytes.each_byte.with_index { |b, i| val |= (b << (8 * i)) }
      val
    end

    def decode_point(bytes)
      y = le_bytes_to_int(bytes)
      sign = (y >> 255) & 1
      y &= (1 << 255) - 1
      return nil if y >= P

      y2 = (y * y) % P
      u = (y2 - 1) % P
      v = (D * y2 + 1) % P
      v3 = (v * v * v) % P
      v7 = (v3 * v3 * v) % P
      x = (u * v3 * (u * v7).pow((P - 5) / 8, P)) % P

      vx2 = (v * x * x) % P
      if vx2 != u
        if vx2 == (-u) % P
          x = (x * I) % P
        else
          return nil
        end
      end

      return nil if x.zero? && sign == 1

      x = P - x if (x & 1) != sign
      [x, y, 1, (x * y) % P]
    end

    def point_add(p1, p2)
      x1, y1, z1, t1 = p1
      x2, y2, z2, t2 = p2

      a = ((y1 - x1) * (y2 - x2)) % P
      b = ((y1 + x1) * (y2 + x2)) % P
      c = (2 * D * t1 * t2) % P
      d = (2 * z1 * z2) % P
      e = (b - a) % P
      f = (d - c) % P
      g = (d + c) % P
      h = (b + a) % P

      [(e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P]
    end

    def scalar_mult(point, scalar)
      result = [0, 1, 1, 0]
      addend = point
      k = scalar
      while k.positive?
        result = point_add(result, addend) if k.odd?
        addend = point_add(addend, addend)
        k >>= 1
      end
      result
    end

    def points_equal?(p1, p2)
      x1, y1, z1 = p1
      x2, y2, z2 = p2
      ((x1 * z2 - x2 * z1) % P).zero? && ((y1 * z2 - y2 * z1) % P).zero?
    end
  end
end
