require_relative "veiled/version"
require_relative "veiled/errors"
require_relative "veiled/rest_client"
require_relative "veiled/gateway_client"
require_relative "veiled/interaction_verifier"
require_relative "veiled/compat/discordrb"

module Veiled
  class << self
    def rest(token, **options)
      RestClient.new(token, **options)
    end
    alias new rest

    def gateway(**options)
      GatewayClient.new(**options)
    end

    def verify_interaction(**options)
      InteractionVerifier.verify(**options)
    end
  end
end
