# frozen_string_literal: true

require_relative '../pgroonga'

module Univtown
  module Search
    module Pgroonga
      class StatusSearch
        include SearchStoplight

        PRELOAD_ASSOCIATIONS = [:account].freeze

        def initialize(query, account = nil, limit: 20, offset: 0)
          @query = query.to_s.strip
          @account = account
          parsed_limit = Integer(limit, exception: false)
          parsed_offset = Integer(offset, exception: false)
          @limit = parsed_limit&.clamp(0, MAX_LIMIT) || 0
          @offset = parsed_offset.nil? ? MAX_OFFSET + 1 : parsed_offset
        end

        def call
          return [] if @query.empty? || @limit <= 0 || !@offset.between?(0, MAX_OFFSET)

          builder = StatusQueryBuilder.new(@query, current_account: @account)
          sql = builder.build_sql(limit: @limit, offset: @offset)

          ids = pgroonga_stoplight_wrapper.run do
            Connection.with_query_timeout do |connection|
              connection.select_values(sql).map(&:to_i)
            end
          end

          load_statuses(ids)
        rescue StatusQueryBuilder::QueryError
          []
        rescue => e
          log_failure(e)
          []
        end

        private

        def load_statuses(ids)
          return [] if ids.empty?

          records = Status.where(id: ids).includes(*PRELOAD_ASSOCIATIONS).to_a.index_by(&:id)
          results = ids.filter_map { |id| records[id] }

          @account&.preload_relations!(results.map(&:account_id), results.map(&:account_domain))
          results.reject { |status| StatusFilter.new(status, @account).filtered? }
        end

        def log_failure(error)
          return unless defined?(Rails) && Rails.logger

          Rails.logger.warn("[Univtown::Search::Pgroonga] Status search failed: #{error.class}: #{error.message}")
        end
      end
    end
  end
end
