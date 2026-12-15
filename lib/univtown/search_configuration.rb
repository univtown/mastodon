# frozen_string_literal: true

module Univtown
  module SearchConfiguration
    BACKENDS = %w(auto elasticsearch pgroonga none).freeze
    DEFAULT_SCHEMA = 'univtown_search'
    SCHEMA_NAME_RE = /\A[a-z_][a-z0-9_]{0,62}\z/
    DEFAULT_QUERY_TIMEOUT = '10s'

    class ConfigurationError < StandardError; end

    module_function

    def backend
      case search_backend
      when 'elasticsearch'
        :elasticsearch
      when 'pgroonga'
        :pgroonga
      when 'none'
        :none
      else
        if env_value('ES_ENABLED') == 'true'
          :elasticsearch
        elsif env_value('PGROONGA_ENABLED') == 'true'
          :pgroonga
        else
          :none
        end
      end
    end

    def elasticsearch?
      backend == :elasticsearch
    end

    def pgroonga?
      backend == :pgroonga
    end

    def elasticsearch_active?
      return false if pgroonga? || search_backend == 'none'

      defined?(Chewy) ? Chewy.enabled? : elasticsearch?
    end

    def enabled?
      pgroonga? || elasticsearch_active?
    end

    def active?
      enabled?
    end

    def backend_name
      return 'pgroonga' if pgroonga?
      return 'elasticsearch' if elasticsearch_active?

      'database'
    end

    def pgroonga_schema
      name = env_value('PGROONGA_SCHEMA')
      return DEFAULT_SCHEMA if name.to_s.empty?

      raise ConfigurationError, "Invalid PGROONGA_SCHEMA #{name.inspect}: must match #{SCHEMA_NAME_RE.inspect}" unless name.match?(SCHEMA_NAME_RE)

      name
    end

    def pgroonga_database_url
      value = env_value('PGROONGA_DATABASE_URL')
      value.to_s.empty? ? nil : value
    end

    def pgroonga_query_timeout
      raw = env_value('PGROONGA_QUERY_TIMEOUT')
      raw.to_s.empty? ? DEFAULT_QUERY_TIMEOUT : raw
    end

    def pgroonga_query_timeout_ms
      parse_duration_ms(pgroonga_query_timeout)
    end

    def pgroonga_vacuum_enabled?
      value = env_value('PGROONGA_VACUUM_ENABLED')
      value.to_s.empty? || value == 'true'
    end

    def parse_duration_ms(value)
      match = /\A(\d+(?:\.\d+)?)\s*(ms|s|m|h)?\z/i.match(value.to_s.strip)
      raise ConfigurationError, "Invalid duration: #{value.inspect}" if match.nil?

      amount = match[1].to_f
      multiplier = case match[2]&.downcase
                   when 'ms' then 1
                   when 's', nil then 1000
                   when 'm' then 60_000
                   when 'h' then 3_600_000
                   end
      milliseconds = (amount * multiplier).round
      raise ConfigurationError, "Invalid duration: #{value.inspect}" unless milliseconds.positive?

      milliseconds
    end

    def validate_configuration!
      resolve_backend_name!
      return true unless pgroonga?

      pgroonga_schema
      pgroonga_query_timeout_ms
      pgroonga_database_url
      pgroonga_vacuum_enabled?
      true
    end

    def search_backend
      value = env_value('SEARCH_BACKEND')
      return 'auto' if value.to_s.empty?

      value = value.strip.downcase
      return value if BACKENDS.include?(value)

      raise ConfigurationError, "Invalid SEARCH_BACKEND #{value.inspect}: expected one of #{BACKENDS.join(', ')}"
    end

    def resolve_backend_name!
      search_backend
    end

    def env_value(key)
      ENV.fetch(key, nil)
    end
    private_class_method :env_value
  end
end
