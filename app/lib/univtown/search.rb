# frozen_string_literal: true

module Univtown
  module Search
    BACKENDS = SearchConfiguration::BACKENDS
    DEFAULT_SCHEMA = SearchConfiguration::DEFAULT_SCHEMA
    SCHEMA_NAME_RE = SearchConfiguration::SCHEMA_NAME_RE
    DEFAULT_QUERY_TIMEOUT = SearchConfiguration::DEFAULT_QUERY_TIMEOUT
    ConfigurationError = SearchConfiguration::ConfigurationError

    module_function

    def backend
      SearchConfiguration.backend
    end

    def enabled?
      SearchConfiguration.enabled?
    end

    def elasticsearch?
      SearchConfiguration.elasticsearch?
    end

    def pgroonga?
      SearchConfiguration.pgroonga?
    end

    def elasticsearch_active?
      SearchConfiguration.elasticsearch_active?
    end

    def active?
      enabled?
    end

    def backend_name
      SearchConfiguration.backend_name
    end

    def enqueue(index_name, ids)
      return nil unless pgroonga?

      Pgroonga::Buffer.enqueue(index_name, ids)
    end

    def pgroonga_schema
      SearchConfiguration.pgroonga_schema
    end

    def pgroonga_database_url
      SearchConfiguration.pgroonga_database_url
    end

    def pgroonga_query_timeout
      SearchConfiguration.pgroonga_query_timeout
    end

    def pgroonga_query_timeout_ms
      SearchConfiguration.pgroonga_query_timeout_ms
    end

    def pgroonga_vacuum_enabled?
      SearchConfiguration.pgroonga_vacuum_enabled?
    end

    def parse_duration_ms(value)
      SearchConfiguration.parse_duration_ms(value)
    end

    def validate_configuration!
      SearchConfiguration.validate_configuration!
    end

    def search_backend
      SearchConfiguration.search_backend
    end

    def resolve_backend_name!
      SearchConfiguration.resolve_backend_name!
    end
  end
end
