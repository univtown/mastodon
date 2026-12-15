# frozen_string_literal: true

require_relative '../pgroonga'
require_relative 'sql_helper'

module Univtown
  module Search
    module Pgroonga
      class StatusQueryBuilder
        class QueryError < StandardError; end

        TermClause = StatusQueryTransformer::TermClause
        PhraseClause = StatusQueryTransformer::PhraseClause
        PrefixClause = StatusQueryTransformer::PrefixClause

        attr_reader :query, :current_account

        def initialize(query, current_account: nil)
          @query = query.to_s
          @current_account = current_account
        end

        def build_sql(limit: 20, offset: 0)
          limit_value = Integer(limit, exception: false)
          raise QueryError, 'limit must be a positive integer' if limit_value.nil? || limit_value <= 0

          limit_value = [limit_value, MAX_LIMIT].min

          offset_value = Integer(offset, exception: false)
          raise QueryError, "offset must be between 0 and #{MAX_OFFSET}" unless offset_value&.between?(0, MAX_OFFSET)

          parsed = parse_query
          clauses = parsed.clauses
          flags = flags_for(clauses)
          validate_clauses!(clauses, flags)

          conditions = [default_scope_sql(flags['in'])]

          clauses.each do |clause|
            case clause
            when TermClause
              sql = term_sql(clause)
              conditions << (clause.negated? ? "NOT (#{sql})" : "(#{sql})")
            when PrefixClause
              next if clause.prefix == 'in'

              if clause.prefix == 'language' && clause.negated?
                conditions << prefix_sql(clause)
              else
                sql = prefix_sql(clause)
                conditions << (clause.negated? ? "NOT (#{sql})" : "(#{sql})")
              end
            else
              next
            end
          end

          <<~SQL.squish
            SELECT status_id
            FROM #{Schema.quoted_schema}.statuses
            WHERE #{conditions.join(' AND ')}
            ORDER BY status_id DESC
            LIMIT #{limit_value} OFFSET #{offset_value}
          SQL
        end

        def build(limit: 20, offset: 0)
          build_sql(limit: limit, offset: offset)
        end

        private

        def parse_query
          parsed = SearchQueryParser.new.parse(query)
          transformed = StatusQueryTransformer.new.apply(parsed, current_account: current_account)
          raise QueryError, 'Invalid search query' unless transformed.is_a?(StatusQueryTransformer::Query)

          transformed
        rescue Parslet::ParseFailed, StatusQueryTransformer::TransformerError, ArgumentError, RangeError => e
          raise QueryError, e.message
        end

        def flags_for(clauses)
          clauses.each_with_object({}) do |clause, flags|
            next unless clause.is_a?(PrefixClause) && clause.prefix == 'in'

            flags['in'] = clause.term
          end
        end

        def validate_clauses!(clauses, flags)
          return if flags['in'] == 'library'
          return if current_account && clauses.any? do |clause|
            clause.is_a?(PrefixClause) &&
              clause.prefix == 'from' &&
              !clause.negated? &&
              clause.term == current_account.id
          end

          return if clauses.any? do |clause|
            clause.is_a?(TermClause) && !clause.negated? && !clause.term.empty?
          end

          raise QueryError, 'At least one keyword or phrase is required'
        end

        def default_scope_sql(in_flag)
          case in_flag
          when 'library'
            return 'FALSE' unless current_account

            "searchable_by @> #{SqlHelper.quote_array([current_account.id], cast: 'bigint')}"
          when 'public'
            'is_public = TRUE'
          else
            if current_account
              "(is_public = TRUE OR searchable_by @> #{SqlHelper.quote_array([current_account.id], cast: 'bigint')})"
            else
              'is_public = TRUE'
            end
          end
        end

        def term_sql(clause)
          if clause.is_a?(PhraseClause)
            phrase = QueryEscaper.escape_phrase(ChineseNormalizer.to_simplified(clause.term))
            return 'FALSE' if phrase.nil?

            "text_normalized &@~ #{SqlHelper.quote(phrase)}"
          elsif clause.term.start_with?('#', '＃')
            tag = ChineseNormalizer.normalize_tag(clause.term)
            return 'FALSE' if tag.empty?

            "tags @> #{SqlHelper.quote_array([tag], cast: 'text')}"
          else
            term = QueryEscaper.escape_term(ChineseNormalizer.to_simplified(clause.term))
            return 'FALSE' if term.nil?

            "text_normalized &@~ #{SqlHelper.quote(term)}"
          end
        end

        def prefix_sql(clause)
          case clause.prefix
          when 'has', 'is'
            "properties @> #{SqlHelper.quote_array([clause.term], cast: 'text')}"
          when 'language'
            if clause.negated?
              "language IS DISTINCT FROM #{SqlHelper.quote(clause.term)}"
            else
              "language = #{SqlHelper.quote(clause.term)}"
            end
          when 'from'
            "account_id = #{SqlHelper.quote(Integer(clause.term))}"
          when 'before'
            "created_at < #{SqlHelper.quote(clause.time.start)}"
          when 'after'
            range = clause.time
            if range.exact?
              "created_at > #{SqlHelper.quote(range.start)}"
            else
              "created_at >= #{SqlHelper.quote(range.end_exclusive)}"
            end
          when 'during'
            range = clause.time
            if range.exact?
              "created_at = #{SqlHelper.quote(range.start)}"
            else
              "created_at >= #{SqlHelper.quote(range.start)} AND created_at < #{SqlHelper.quote(range.end_exclusive)}"
            end
          else
            'FALSE'
          end
        end
      end
    end
  end
end
