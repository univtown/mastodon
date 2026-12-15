# frozen_string_literal: true

require_relative '../pgroonga'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      class AccountSearch
        include SearchStoplight

        def initialize(query, account = nil, options = {})
          @query = query.to_s.strip
          @account = account
          @options = options
        end

        def call(limit = nil, offset = 0, **options)
          limit = options[:limit] if limit.nil?
          offset = options[:offset] if options.key?(:offset)
          parsed_limit = Integer(limit, exception: false)
          offset_value = Integer(offset, exception: false)
          limit_value = parsed_limit&.clamp(0, MAX_LIMIT) || 0
          return [] if @query.empty? || limit_value <= 0 || offset_value.nil? || !offset_value.between?(0, MAX_OFFSET)

          terms = ChineseNormalizer.to_simplified(@query).to_s.gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
          escaped = QueryEscaper.escape_term(terms)
          return [] if terms.empty? || escaped.nil?

          following_ids = compute_following_ids
          following_clause = following_ids.any? ? SqlHelper.quote_array(following_ids, cast: 'bigint') : nil
          conditions = [match_condition(terms, escaped)]
          conditions << "account_id = ANY(#{following_clause})" if @options[:following] && @account && following_clause

          score_parts = [
            'COALESCE(pgroonga_score(tableoid, ctid), 0.0)',
            'log(10::numeric, GREATEST(followers_count, 0) + 1)',
            "CASE WHEN username &^ #{SqlHelper.quote(terms)} THEN 10.0 ELSE 0.0 END",
          ]
          score_parts << "CASE WHEN account_id = ANY(#{following_clause}) THEN 100 ELSE 0 END" if @account && !@options[:following] && following_clause

          sql = <<~SQL.squish
            SELECT account_id
            FROM #{Schema.quoted_schema}.accounts
            WHERE #{conditions.join(' AND ')}
            ORDER BY (#{score_parts.join(' + ')}) DESC, account_id DESC
            LIMIT #{limit_value} OFFSET #{offset_value}
          SQL

          ids = pgroonga_stoplight_wrapper.run do
            Connection.with_query_timeout do |connection|
              connection.select_values(sql).map(&:to_i)
            end
          end

          load_accounts(ids)
        rescue => e
          log_failure(e)
          nil
        end

        private

        def match_condition(prefix, escaped)
          clauses = [
            "username &^ #{SqlHelper.quote(prefix)}",
            "display_name &@~ #{SqlHelper.quote(escaped)}",
          ]
          clauses << "searchable_text &@~ #{SqlHelper.quote(escaped)}" if @options[:use_searchable_text]
          "(#{clauses.join(' OR ')})"
        end

        def compute_following_ids
          return [] unless @account

          (@account.active_relationships.pluck(:target_account_id) + [@account.id]).uniq
        end

        def load_accounts(ids)
          return [] if ids.empty?

          records = Account.where(id: ids).to_a.index_by(&:id)
          ordered = ids.filter_map { |id| records[id] }
          ActiveRecord::Associations::Preloader.new(
            records: ordered,
            associations: [:account_stat, { user: :role }]
          ).call
          ordered
        end

        def log_failure(error)
          return unless defined?(Rails) && Rails.logger

          Rails.logger.warn("[Univtown::Search::Pgroonga] Account search failed: #{error.class}: #{error.message}")
        end
      end
    end
  end
end
