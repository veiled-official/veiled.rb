module Veiled
  class Error < StandardError; end

  class APIError < Error
    attr_reader :status, :code, :body, :retry_after

    def initialize(message, status: nil, code: nil, body: nil, retry_after: nil)
      super(message)
      @status = status
      @code = code
      @body = body
      @retry_after = retry_after
    end
  end

  class RateLimitError < APIError; end

  class GatewayError < Error
    attr_reader :close_code

    def initialize(message, close_code: nil)
      super(message)
      @close_code = close_code
    end
  end
end
