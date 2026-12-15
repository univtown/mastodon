# frozen_string_literal: true

require 'json'
require 'pg'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      module Schema
        SCHEMA_VERSION = 1

        ENTITIES = %w(statuses accounts tags instances).freeze
        ALL_TABLES = %w(schema_metadata statuses accounts tags instances).freeze

        STATUSES_INDEXES = {
          'statuses_text_normalized_pgroonga' => "USING pgroonga (text_normalized) WITH (tokenizer='TokenBigram', normalizer='NormalizerNFKC150')",
          'statuses_tags_gin' => 'USING gin (tags)',
          'statuses_searchable_by_gin' => 'USING gin (searchable_by)',
          'statuses_properties_gin' => 'USING gin (properties)',
          'statuses_account_id_status_id_idx' => 'USING btree (account_id, status_id DESC)',
          'statuses_created_at_status_id_idx' => 'USING btree (created_at DESC, status_id DESC)',
          'statuses_public_status_id_idx' => 'USING btree (status_id DESC) WHERE is_public = true',
        }.freeze

        ACCOUNTS_INDEXES = {
          'accounts_username_pgroonga' => "USING pgroonga (username pgroonga_text_term_search_ops_v2) WITH (normalizer='NormalizerNFKC150')",
          'accounts_display_name_searchable_text_pgroonga' => "USING pgroonga (display_name, searchable_text) WITH (tokenizer='TokenBigramSplitSymbolAlphaDigit', normalizer='NormalizerNFKC150')",
          'accounts_properties_gin' => 'USING gin (properties)',
        }.freeze

        TAGS_INDEXES = {
          'tags_name_term_pgroonga' => "USING pgroonga (name pgroonga_text_term_search_ops_v2) WITH (normalizer='NormalizerNFKC150')",
          'tags_name_pgroonga' => "USING pgroonga (name) WITH (tokenizer='TokenBigramSplitSymbolAlphaDigit', normalizer='NormalizerNFKC150')",
        }.freeze

        INSTANCES_INDEXES = {
          'instances_domain_pgroonga' => "USING pgroonga (domain pgroonga_text_term_search_ops_v2) WITH (normalizer='NormalizerNFKC150')",
        }.freeze

        INDEXES_BY_ENTITY = {
          'statuses' => STATUSES_INDEXES,
          'accounts' => ACCOUNTS_INDEXES,
          'tags' => TAGS_INDEXES,
          'instances' => INSTANCES_INDEXES,
        }.freeze

        EXPECTED_INDEXES = INDEXES_BY_ENTITY.values.flat_map(&:keys).freeze

        module_function

        def schema_name
          Univtown::Search.pgroonga_schema
        end

        def validate_schema_name!(name)
          raise Univtown::Search::ConfigurationError, "Invalid PGroonga schema name: #{name.inspect}" unless name.is_a?(String) && name.match?(Univtown::Search::SCHEMA_NAME_RE)

          name
        end

        def quoted_schema
          PG::Connection.quote_ident(validate_schema_name!(schema_name))
        end

        def statements(only: nil)
          schema = quoted_schema
          entities = normalize_only(only)
          list = ["CREATE SCHEMA IF NOT EXISTS #{schema}", metadata_table_sql(schema)]

          list << statuses_table_sql(schema) if entities.include?('statuses')
          list << accounts_table_sql(schema) if entities.include?('accounts')
          list << tags_table_sql(schema) if entities.include?('tags')
          list << instances_table_sql(schema) if entities.include?('instances')

          entities.each do |entity|
            INDEXES_BY_ENTITY.fetch(entity).each do |index_name, definition|
              list << "CREATE INDEX IF NOT EXISTS #{index_name} ON #{schema}.#{entity} #{definition}"
            end
          end

          list
        end

        def normalize_only(only)
          return ENTITIES.dup if only.nil?

          values = Array(only).map(&:to_s).map { |value| value == 'public_statuses' ? 'statuses' : value }.uniq
          return ENTITIES.dup if values.empty?

          invalid = values - ENTITIES
          raise ArgumentError, "Unknown search entities: #{invalid.join(', ')}" if invalid.any?

          values
        end

        def metadata_table_sql(schema)
          <<~SQL.squish
            CREATE TABLE IF NOT EXISTS #{schema}.schema_metadata (
              key text PRIMARY KEY,
              value text NOT NULL,
              updated_at timestamptz NOT NULL DEFAULT now()
            )
          SQL
        end

        def statuses_table_sql(schema)
          <<~SQL.squish
            CREATE TABLE IF NOT EXISTS #{schema}.statuses (
              status_id bigint PRIMARY KEY,
              account_id bigint NOT NULL,
              is_public boolean NOT NULL DEFAULT false,
              searchable_by bigint[] NOT NULL DEFAULT '{}',
              language text,
              properties text[] NOT NULL DEFAULT '{}',
              tags text[] NOT NULL DEFAULT '{}',
              text_raw text NOT NULL DEFAULT '',
              text_normalized text NOT NULL DEFAULT '',
              created_at timestamptz NOT NULL
            )
          SQL
        end

        def accounts_table_sql(schema)
          <<~SQL.squish
            CREATE TABLE IF NOT EXISTS #{schema}.accounts (
              account_id bigint PRIMARY KEY,
              username text NOT NULL,
              display_name text NOT NULL DEFAULT '',
              searchable_text text NOT NULL DEFAULT '',
              properties text[] NOT NULL DEFAULT '{}',
              followers_count bigint NOT NULL DEFAULT 0,
              following_count bigint NOT NULL DEFAULT 0,
              last_status_at timestamptz
            )
          SQL
        end

        def tags_table_sql(schema)
          <<~SQL.squish
            CREATE TABLE IF NOT EXISTS #{schema}.tags (
              tag_id bigint PRIMARY KEY,
              name text NOT NULL,
              reviewed boolean NOT NULL DEFAULT false,
              usage bigint NOT NULL DEFAULT 0,
              last_status_at timestamptz
            )
          SQL
        end

        def instances_table_sql(schema)
          <<~SQL.squish
            CREATE TABLE IF NOT EXISTS #{schema}.instances (
              domain text PRIMARY KEY,
              accounts_count bigint NOT NULL DEFAULT 0
            )
          SQL
        end

        def extension_installed?
          Connection.with_connection do |connection|
            truthy?(connection.select_value("SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'pgroonga')"))
          end
        end

        def pgroonga_version
          Connection.with_connection do |connection|
            connection.select_value("SELECT extversion FROM pg_extension WHERE extname = 'pgroonga' LIMIT 1")
          end
        end

        def ensure_extension!
          Connection.with_connection do |connection|
            connection.execute('CREATE EXTENSION IF NOT EXISTS pgroonga')
          end
          true
        end

        def schema_exists?
          Connection.with_connection do |connection|
            truthy?(
              connection.select_value(
                "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = #{SqlHelper.quote(schema_name, connection: connection)})"
              )
            )
          end
        end

        def deploy!(only: nil, reset: false)
          normalize_only(only)
          ensure_extension!

          Connection.with_connection do |connection|
            schema = quoted_schema
            connection.execute("DROP SCHEMA IF EXISTS #{schema} CASCADE") if reset
            connection.execute("CREATE SCHEMA IF NOT EXISTS #{schema}")

            statements(only: reset ? nil : only).each { |sql| connection.execute(sql) }

            connection.execute(<<~SQL.squish)
              INSERT INTO #{schema}.schema_metadata (key, value, updated_at)
              VALUES ('schema_version', #{SqlHelper.quote(SCHEMA_VERSION.to_s, connection: connection)}, now())
              ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
            SQL
          end

          true
        end

        def drop!
          Connection.with_connection do |connection|
            connection.execute("DROP SCHEMA IF EXISTS #{quoted_schema} CASCADE")
          end
          true
        end

        def schema_version
          return nil unless schema_exists?

          Connection.with_connection do |connection|
            value = connection.select_value(
              "SELECT value FROM #{quoted_schema}.schema_metadata WHERE key = 'schema_version' LIMIT 1"
            )
            value&.to_i
          end
        rescue ActiveRecord::StatementInvalid
          nil
        end

        def schema_up_to_date?
          schema_version == SCHEMA_VERSION
        end

        def missing_objects
          Connection.with_connection do |connection|
            schema = schema_name
            tables = connection.select_values(
              "SELECT table_name FROM information_schema.tables WHERE table_schema = #{SqlHelper.quote(schema, connection: connection)}"
            )
            indexes = connection.select_values(
              "SELECT indexname FROM pg_indexes WHERE schemaname = #{SqlHelper.quote(schema, connection: connection)}"
            )

            (ALL_TABLES - tables) + (EXPECTED_INDEXES - indexes)
          end
        end

        def wal_resource_manager_enabled?
          Connection.with_connection do |connection|
            value = connection.select_value("SELECT current_setting('pgroonga.enable_wal_resource_manager', true)")
            %w(on true 1 yes).include?(value.to_s.downcase)
          end
        rescue ActiveRecord::StatementInvalid
          false
        end

        def postgresql_version
          Connection.with_connection do |connection|
            connection.select_value('SHOW server_version_num').to_i / 10_000
          end
        end

        def replication_detected?
          Connection.with_connection do |connection|
            return true if truthy?(safe_select_value(connection, 'SELECT pg_is_in_recovery()'))
            return true if truthy?(safe_select_value(connection, 'SELECT EXISTS(SELECT 1 FROM pg_stat_replication)'))
            return true if truthy?(safe_select_value(connection, 'SELECT EXISTS(SELECT 1 FROM pg_replication_slots)'))

            false
          end
        end

        def safe_select_value(connection, sql)
          connection.select_value(sql)
        rescue ActiveRecord::StatementInvalid
          nil
        end

        def vacuum!
          return false unless extension_installed?

          Connection.with_connection do |connection|
            connection.select_value('SELECT pgroonga_vacuum()')
          end
          true
        end

        def total_disk_usage_bytes
          Connection.with_connection do |connection|
            table_bytes = ALL_TABLES.sum do |table|
              qualified_table = qualified_relation(connection, schema_name, table)
              connection.select_value(
                "SELECT COALESCE(pg_total_relation_size(to_regclass(#{SqlHelper.quote(qualified_table, connection: connection)})), 0)"
              ).to_i
            end

            object_names = pgroonga_object_names(connection)
            pgroonga_bytes = pgroonga_indexes(connection).sum do |index_name|
              qualified_index = qualified_relation(connection, schema_name, index_name)
              pgroonga_object_disk_usage(connection, qualified_index, object_names: object_names)
            end

            table_bytes + pgroonga_bytes
          end
        rescue ActiveRecord::StatementInvalid
          0
        end

        def qualified_relation(connection, schema, name)
          connection.quote_table_name("#{schema}.#{name}")
        end

        def pgroonga_indexes(connection)
          connection.select_values(<<~SQL.squish)
            SELECT c.relname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_am am ON am.oid = c.relam
            WHERE n.nspname = #{SqlHelper.quote(schema_name, connection: connection)}
              AND am.amname = 'pgroonga'
          SQL
        end

        def pgroonga_object_names(connection)
          response = connection.select_value("SELECT pgroonga_command('object_list')")
          body = extract_pgroonga_body(response)
          body.is_a?(Hash) ? body.keys.map(&:to_s) : []
        rescue JSON::ParserError, TypeError, ActiveRecord::StatementInvalid
          []
        end

        def pgroonga_object_disk_usage(connection, qualified_index, object_names: nil)
          table_name = connection.select_value(
            "SELECT pgroonga_table_name(#{SqlHelper.quote(qualified_index, connection: connection)})"
          ).to_s
          match = /\ASources(\d+)\z/.match(table_name)
          return 0 if match.nil?

          source_number = match[1]
          pattern = /\A(?:Sources|Lexicon)#{Regexp.escape(source_number)}(?:[._]|\z)/
          candidates = Array(object_names || pgroonga_object_names(connection)).map(&:to_s).uniq
          matching_objects = candidates.grep(pattern)

          matching_objects.sum do |object_name|
            pgroonga_object_inspect_disk_usage(connection, object_name)
          end
        rescue ActiveRecord::StatementInvalid
          0
        end

        def pgroonga_object_inspect_disk_usage(connection, object_name)
          response = connection.select_value(<<~SQL.squish)
            SELECT pgroonga_command(
              'object_inspect',
              ARRAY['name', #{SqlHelper.quote(object_name, connection: connection)}]
            )
          SQL
          body = extract_pgroonga_body(response)
          body = body.first if body.is_a?(Array)
          body.is_a?(Hash) ? body['disk_usage'].to_i : 0
        rescue JSON::ParserError, TypeError, ActiveRecord::StatementInvalid
          0
        end

        def extract_pgroonga_body(response)
          parsed = response.is_a?(String) ? JSON.parse(response) : response
          if parsed.is_a?(Hash) && parsed.key?('body')
            parsed['body']
          elsif parsed.is_a?(Array)
            parsed[1]
          else
            parsed
          end
        rescue JSON::ParserError, TypeError
          nil
        end

        def truthy?(value)
          %w(t true 1 yes on).include?(value.to_s.downcase)
        end
      end
    end
  end
end
