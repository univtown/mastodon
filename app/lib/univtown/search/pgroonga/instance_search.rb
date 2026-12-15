# frozen_string_literal: true

require_relative '../pgroonga'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      class InstanceSearch
        include SearchStoplight

        def initialize(query, limit: 10)
          @query = query.to_s.strip
          @limit = Integer(limit, exception: false)&.clamp(0, MAX_LIMIT) || 0
        end

        def call
          return [] if @query.empty? || @limit <= 0

          term = ChineseNormalizer.to_simplified(@query).to_s.gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
          return [] if term.empty?

          sql = <<~SQL.squish
            SELECT domain
            FROM #{Schema.quoted_schema}.instances
            WHERE domain &^ #{SqlHelper.quote(term)}
            ORDER BY ln(GREATEST(accounts_count, 0) + 2) DESC, domain ASC
            LIMIT #{@limit}
          SQL

          pgroonga_stoplight_wrapper.run do
            Connection.with_query_timeout do |connection|
              connection.select_values(sql)
            end
          end
        rescue => e
          log_failure(e)
          nil
        end

        private

        def log_failure(error)
          return unless defined?(Rails) && Rails.logger

          Rails.logger.warn("[Univtown::Search::Pgroonga] Instance search failed: #{error.class}: #{error.message}")
        end
      end
    end
  end
end
