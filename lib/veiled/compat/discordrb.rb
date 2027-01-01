require "uri"
require "net/http"
require_relative "../version"

module Veiled
  module Compat
    module Discordrb
      API_BASE    = Veiled::DEFAULT_API_BASE
      GATEWAY_URL = Veiled::DEFAULT_GATEWAY_URL
      CDN_BASE    = Veiled::DEFAULT_CDN_BASE

      DISCORD_API_HOSTS = %w[discord.com www.discord.com discordapp.com www.discordapp.com ptb.discord.com canary.discord.com].freeze
      DISCORD_CDN_HOSTS = %w[cdn.discordapp.com media.discordapp.net].freeze
      DISCORD_GW_HOSTS  = %w[gateway.discord.gg].freeze

      @patched = false
      @active_api_base = API_BASE
      @active_gateway_url = GATEWAY_URL
      @active_cdn_base = CDN_BASE

      module NetHTTPPatch
        def initialize(address, port = nil)
          @veiled_rewritten_scheme = nil
          if Veiled::Compat::Discordrb.patched? && address.is_a?(String)
            rewritten = Veiled::Compat::Discordrb.rewrite_host(address)
            if rewritten
              uri = URI.parse(rewritten)
              @veiled_rewritten_scheme = uri.scheme
              address = uri.host
              port = uri.port if port.nil? || port == 443 || port == 80
            end
          end
          super(address, port)
        end

        def use_ssl=(flag)
          if @veiled_rewritten_scheme == "http"
            super(false)
          else
            super(flag)
          end
        end
      end

      class << self
        attr_reader :active_api_base, :active_gateway_url, :active_cdn_base

        def patched?
          @patched
        end

        def rewrite_url(url, api_base: @active_api_base, gateway_url: @active_gateway_url, cdn_base: @active_cdn_base)
          return url unless url.is_a?(String) && !url.empty?

          uri = URI.parse(url)
          host = uri.host&.downcase
          return url unless host

          if DISCORD_GW_HOSTS.include?(host)
            target = URI.parse(gateway_url)
            if uri.query && !uri.query.empty?
              target_params = target.query ? URI.decode_www_form(target.query).to_h : {}
              source_params = URI.decode_www_form(uri.query).to_h
              target.query = URI.encode_www_form(target_params.merge(source_params))
            end
            return target.to_s
          end

          if DISCORD_CDN_HOSTS.include?(host)
            base = cdn_base.sub(%r{/+\z}, "")
            suffix = uri.path.to_s
            suffix += "?#{uri.query}" if uri.query && !uri.query.empty?
            return "#{base}#{suffix}"
          end

          if DISCORD_API_HOSTS.include?(host) && uri.path.to_s.start_with?("/api")
            base = api_base.sub(%r{/+\z}, "")
            tail = uri.path.sub(%r{\A/api(?:/v\d+)?}, "")
            tail += "?#{uri.query}" if uri.query && !uri.query.empty?
            return "#{base}#{tail}"
          end

          url
        rescue URI::InvalidURIError
          url
        end

        def rewrite_host(host)
          lower = host.to_s.downcase
          return @active_api_base if DISCORD_API_HOSTS.include?(lower)
          return @active_cdn_base if DISCORD_CDN_HOSTS.include?(lower)
          return @active_gateway_url if DISCORD_GW_HOSTS.include?(lower)

          nil
        end

        def patch!(api_base: API_BASE, gateway_url: GATEWAY_URL, cdn_base: CDN_BASE, patch_net_http: true)
          @active_api_base = api_base.to_s.sub(%r{/+\z}, "")
          @active_gateway_url = gateway_url.to_s
          @active_cdn_base = cdn_base.to_s.sub(%r{/+\z}, "")
          @patched = true

          patch_discordrb_module!
          install_net_http_patch! if patch_net_http

          {
            api_base: @active_api_base,
            gateway_url: @active_gateway_url,
            cdn_base: @active_cdn_base
          }
        end

        def unpatch!
          @patched = false
          @active_api_base = API_BASE
          @active_gateway_url = GATEWAY_URL
          @active_cdn_base = CDN_BASE
          true
        end

        private

        def patch_discordrb_module!
          return unless defined?(::Discordrb)

          if defined?(::Discordrb::API)
            api_mod = ::Discordrb::API
            replace_constant(api_mod, :APIBASE, @active_api_base) if api_mod.const_defined?(:APIBASE, false)
            replace_constant(api_mod, :CDN_URL, @active_cdn_base) if api_mod.const_defined?(:CDN_URL, false)

            api_base_val = @active_api_base
            cdn_base_val = @active_cdn_base
            gw_val = @active_gateway_url

            api_mod.singleton_class.define_method(:api_base) { api_base_val }
            api_mod.singleton_class.define_method(:cdn_url) { cdn_base_val }
            if api_mod.respond_to?(:gateway)
              api_mod.singleton_class.define_method(:gateway) { |_token = nil| %({"url":"#{gw_val}"}) }
            end
          end

          return unless defined?(::Discordrb::Gateway)

          gw_mod = ::Discordrb::Gateway
          replace_constant(gw_mod, :GATEWAY_URL, @active_gateway_url) if gw_mod.const_defined?(:GATEWAY_URL, false)
        end

        def replace_constant(mod, const_name, value)
          mod.send(:remove_const, const_name) if mod.const_defined?(const_name, false)
          mod.const_set(const_name, value.freeze)
        end

        def install_net_http_patch!
          return if Net::HTTP.ancestors.include?(NetHTTPPatch)

          Net::HTTP.prepend(NetHTTPPatch)
        end
      end
    end
  end
end
