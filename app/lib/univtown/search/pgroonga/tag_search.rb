# frozen_string_literal: true

require_relative '../pgroonga'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      class TagSearch
        include SearchStoplight

        def initialize(query = nil, limit: 20, offset: 0, exclude_unreviewed: false, **options)
          query = options[:query] if query.nil?
          @query = query.to_s
          parsed_limit = Integer(limit, exception: false)
          parsed_offset = Integer(offset, exception: false)
          @limit = parsed_limit&.clamp(0, MAX_LIMIT) || 0
          @offset = parsed_offset.nil? ? MAX_OFFSET + 1 : parsed_offset
          @exclude_unreviewed = exclude_unreviewed
        end

        def call
          return [] if @limit <= 0 || !@offset.between?(0, MAX_OFFSET)

          term = ChineseNormalizer.to_simplified(@query).to_s.gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
          term = term.sub(/\A[#＃]+/, '').gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
          return [] if term.empty?

          escaped = QueryEscaper.escape_term(term)
          return [] if escaped.nil?

          conditions = ["(name &^ #{SqlHelper.quote(term)} OR name &@~ #{SqlHelper.quote(escaped)})"]
          conditions << "(reviewed = TRUE OR lower(name) = lower(#{SqlHelper.quote(term)}))" if @exclude_unreviewed

          gauss = <<~SQL.squish
            exp(
              GREATEST(
                -500.0,
                -LN(2.0) * POWER(
                  GREATEST(0.0, EXTRACT(EPOCH FROM (NOW() - COALESCE(last_status_at, NOW()))) / 86400.0 - 14.0),
                  2
                ) / 49.0
              )::double precision
            )
          SQL
          score = 'GREATEST(pgroonga_score(tableoid, ctid), 1.0) * ' \
                  "(CASE WHEN name &^ #{SqlHelper.quote(term)} THEN 2.0 ELSE 1.0 END) * " \
                  "ln(GREATEST(usage, 0) + 2) * #{gauss}"

          sql = <<~SQL.squish
            SELECT tag_id
            FROM #{Schema.quoted_schema}.tags
            WHERE #{conditions.join(' AND ')}
            ORDER BY #{score} DESC, tag_id DESC
            LIMIT #{@limit} OFFSET #{@offset}
          SQL

          ids = pgroonga_stoplight_wrapper.run do
            Connection.with_query_timeout do |connection|
              connection.select_values(sql).map(&:to_i)
            end
          end

          load_tags(ids)
        rescue => e
          log_failure(e)
          nil
        end

        private

        def load_tags(ids)
          return [] if ids.empty?

          records = Tag.where(id: ids).to_a.index_by(&:id)
          ids.filter_map { |id| records[id] }
        end

        def log_failure(error)
          return unless defined?(Rails) && Rails.logger

          Rails.logger.warn("[Univtown::Search::Pgroonga] Tag search failed: #{error.class}: #{error.message}")
        end
      end
    end
  end
end
