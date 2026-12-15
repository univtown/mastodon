# frozen_string_literal: true

require_relative '../pgroonga'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      class SimilarProfilesSearch
        include SearchStoplight

        STOPWORDS = %w(
          the and for with you your yours this that these those from are was were have has had
          not but all any can will just into over under about after before more most some such
          only own same than too very via per also
        ).freeze

        def initialize(account, limit: 10)
          @account = account
          @limit = Integer(limit, exception: false)&.clamp(0, MAX_LIMIT) || 0
        end

        def call(recent_account_ids)
          return [] if @account.nil? || @limit.zero?

          recent_ids = Array(recent_account_ids).map(&:to_i).reject(&:zero?).uniq
          return [] if recent_ids.empty?

          tokens = extract_tokens(recent_ids)
          return [] if tokens.empty?

          following_ids = (@account.active_relationships.pluck(:target_account_id) + [@account.id] + recent_ids).uniq
          conditions = [
            "properties @> ARRAY['discoverable']::text[]",
            "NOT (properties @> ARRAY['bot']::text[])",
          ]
          conditions << "account_id <> ALL(#{SqlHelper.quote_array(following_ids, cast: 'bigint')})"
          condition = token_condition(tokens)
          return [] if condition.nil?

          conditions << condition

          sql = <<~SQL.squish
            SELECT account_id
            FROM #{Schema.quoted_schema}.accounts
            WHERE #{conditions.join(' AND ')}
            ORDER BY (
              CASE WHEN properties @> ARRAY['verified']::text[] THEN 2.0 ELSE 0.0 END +
              COALESCE(pgroonga_score(tableoid, ctid), 0.0)
            ) DESC, log(10::numeric, GREATEST(followers_count, 0) + 1) DESC, account_id DESC
            LIMIT #{@limit}
          SQL

          pgroonga_stoplight_wrapper.run do
            Connection.with_query_timeout do |connection|
              connection.select_values(sql).map(&:to_i)
            end
          end
        rescue => e
          log_failure(e)
          []
        end

        private

        def extract_tokens(recent_ids)
          texts = Account.where(id: recent_ids).to_a.filter_map do |account|
            account.searchable_text.to_s
          end
          combined = ChineseNormalizer.to_simplified(texts.join("\n")).to_s
          tokens = []

          combined.scan(/\p{Han}+|[[:alnum:]]{2,}/u) do |segment|
            if segment.match?(/\A\p{Han}+\z/)
              characters = segment.chars
              characters.each_cons(2) { |pair| tokens << pair.join } if characters.length > 2
              tokens << segment
            else
              token = segment.downcase
              tokens << token unless STOPWORDS.include?(token)
            end
          end

          tokens.reject!(&:empty?)
          tokens.uniq.first(10)
        end

        def token_condition(tokens)
          escaped_tokens = tokens.filter_map do |token|
            escaped = QueryEscaper.escape_term(ChineseNormalizer.to_simplified(token))
            escaped unless escaped.nil?
          end
          return nil if escaped_tokens.empty?

          "searchable_text &@~ #{SqlHelper.quote(escaped_tokens.join(' OR '))}"
        end

        def log_failure(error)
          return unless defined?(Rails) && Rails.logger

          Rails.logger.warn("[Univtown::Search::Pgroonga] Similar profiles search failed: #{error.class}: #{error.message}")
        end
      end
    end
  end
end
