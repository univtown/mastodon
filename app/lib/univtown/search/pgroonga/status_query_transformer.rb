# frozen_string_literal: true

require 'date'
require 'parslet'

module Univtown
  module Search
    module Pgroonga
      class StatusQueryTransformer < Parslet::Transform
        SUPPORTED_PREFIXES = %w(
          has
          is
          language
          from
          before
          after
          during
          in
        ).freeze

        EPOCH_RE = /\A\d+\z/
        EXPLICIT_ZONE_RE = /(?:Z|[+-]\d{2}:?\d{2})\z/i
        MONTH_RE = /\A\d{4}-\d{2}\z/
        DAY_RE = /\A\d{4}-\d{2}-\d{2}\z/

        class TransformerError < StandardError; end
        class QueryError < StandardError; end

        class TimeRange
          attr_reader :start, :end_exclusive

          def initialize(start:, end_exclusive:, exact: false)
            @start = start
            @end_exclusive = end_exclusive
            @exact = exact
          end

          def exact?
            @exact
          end
        end

        class Query
          attr_reader :clauses, :current_account

          def initialize(clauses, current_account: nil)
            @clauses = clauses
            @current_account = current_account
          end
        end

        class TermClause
          attr_reader :operator, :term

          def initialize(operator, term)
            @operator = operator_symbol(operator)
            @term = term.to_s
          end

          def negated?
            @operator == :must_not
          end

          def phrase?
            false
          end

          private

          def operator_symbol(operator)
            case operator
            when '+', nil, :must
              :must
            when '-', :must_not
              :must_not
            else
              raise TransformerError, "Unknown operator: #{operator}"
            end
          end
        end

        class PhraseClause < TermClause
          def phrase?
            true
          end
        end

        class PrefixClause
          attr_reader :prefix, :operator, :term, :time

          def initialize(prefix, operator, term, current_account: nil)
            @prefix = prefix
            @negated = operator == '-'
            @operator = :filter
            @current_account = current_account

            case prefix
            when 'has', 'is'
              @term = term
            when 'language'
              @term = language_code_from_term(term)
            when 'from'
              @term = account_id_from_term(term)
            when 'before', 'after', 'during'
              @term = term
              @time = time_range_from_term(term)
            when 'in'
              @operator = :flag
              @term = term
            else
              raise TransformerError, "Unknown prefix: #{prefix}"
            end
          end

          def negated?
            @negated
          end

          private

          def account_id_from_term(term)
            return @current_account&.id || -1 if term == 'me'

            username, domain = term.gsub(/\A@/, '').split('@')
            domain = nil if TagManager.instance.local_domain?(domain)
            account = Account.find_remote(username, domain)
            account&.id || -1
          end

          def language_code_from_term(term)
            return term if LanguagesHelper::SUPPORTED_LOCALES.key?(term.to_sym)

            downcased = term.downcase
            return downcased if LanguagesHelper::SUPPORTED_LOCALES.key?(downcased.to_sym)

            first = term.split(/[_-]/).first.downcase
            return first if LanguagesHelper::SUPPORTED_LOCALES.key?(first.to_sym)

            term
          end

          def time_range_from_term(term)
            return epoch_range(term) if term.match?(EPOCH_RE)

            date_time = DateTime.iso8601(term)
            validate_year!(date_time.year)
            return month_range(date_time.year, date_time.month) if term.match?(MONTH_RE)
            return day_range(date_time.year, date_time.month, date_time.day) if term.match?(DAY_RE)

            timestamp_range(term, date_time)
          end

          def epoch_range(term)
            start = Time.at(Rational(term.to_i, 1000)).utc

            build_time_range(start: start, end_exclusive: start + Rational(1, 1000))
          end

          def month_range(year, month)
            start = time_zone.local(year, month, 1)

            build_time_range(start: start.utc, end_exclusive: start.advance(months: 1).utc)
          end

          def day_range(year, month, day)
            start = time_zone.local(year, month, day)

            build_time_range(start: start.utc, end_exclusive: start.advance(days: 1).utc)
          end

          def timestamp_range(term, date_time)
            time_part = term.split(/[T ]/, 2)[1]
            return day_range(date_time.year, date_time.month, date_time.day) if time_part.nil?

            instant = if term.match?(EXPLICIT_ZONE_RE)
                        date_time.to_time.utc
                      else
                        time_zone.local(
                          date_time.year,
                          date_time.month,
                          date_time.day,
                          date_time.hour,
                          date_time.min,
                          date_time.sec
                        ).utc + date_time.sec_fraction.to_f
                      end

            case timestamp_precision(time_part)
            when :exact
              build_time_range(start: instant, end_exclusive: instant, exact: true)
            when :hour
              build_time_range(start: instant, end_exclusive: instant + 3600)
            when :minute
              build_time_range(start: instant, end_exclusive: instant + 60)
            else
              build_time_range(start: instant, end_exclusive: instant + 1)
            end
          end

          def timestamp_precision(time_part)
            return :exact if time_part.match?(/[.,]\d+/)

            parts = time_part.sub(EXPLICIT_ZONE_RE, '').split(':')
            return :hour if parts.length == 1
            return :minute if parts.length == 2

            :second
          end

          def build_time_range(start:, end_exclusive:, exact: false)
            validate_year!(start.year)
            validate_end_time!(end_exclusive)

            TimeRange.new(start: start, end_exclusive: end_exclusive, exact: exact)
          end

          def validate_year!(year)
            return if year.between?(1, 9999)

            raise RangeError, "Date year #{year} is outside the supported range"
          end

          def validate_end_time!(time)
            return if time.year.between?(1, 9999)
            return if time.utc.between?(Time.utc(10_000, 1, 1), Time.utc(10_000, 1, 2))

            raise RangeError, "Date year #{time.year} is outside the supported range"
          end

          def time_zone
            name = @current_account&.user_time_zone.to_s
            (name.empty? ? nil : ActiveSupport::TimeZone[name]) || ActiveSupport::TimeZone['UTC']
          end
        end

        rule(clause: subtree(:clause)) do |dict|
          clause = dict[:clause]
          prefix = clause[:prefix][:term].to_s.downcase if clause[:prefix]
          operator = clause[:operator]&.to_s
          term = if clause[:phrase]
                   clause[:phrase].map { |part| part[:term].to_s }.join(' ')
                 else
                   clause[:term].to_s
                 end

          if clause[:prefix] && SUPPORTED_PREFIXES.include?(prefix)
            PrefixClause.new(prefix, operator, term, current_account: dict[:current_account])
          elsif clause[:prefix]
            TermClause.new(operator, "#{prefix} #{term}")
          elsif clause[:term]
            TermClause.new(operator, term)
          elsif clause[:phrase]
            PhraseClause.new(operator, term)
          else
            raise TransformerError, "Unexpected clause type: #{clause}"
          end
        end

        rule(junk: subtree(:junk)) do
          nil
        end

        rule(query: sequence(:clauses)) do |dict|
          Query.new(dict[:clauses].compact, current_account: dict[:current_account])
        end
      end
    end
  end
end
