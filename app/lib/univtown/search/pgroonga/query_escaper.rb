# frozen_string_literal: true

module Univtown
  module Search
    module Pgroonga
      module QueryEscaper
        ESCAPABLE_RE = /[\\"'()\-+*:~<>|=!&@$^?\[\]{}]/
        OR_RE = /\bOR\b/i

        module_function

        def escape_term(value)
          string = clean_input(value)
          return nil if string.nil?

          string = execute_escape(string)
          string.empty? ? nil : string
        end

        def escape_phrase(value)
          string = clean_input(value)
          return nil if string.nil?

          escaped = string.gsub(/([\\"])/, '\\\\\1')
          escaped.empty? ? nil : "\"#{escaped}\""
        end

        def clean_input(value)
          return nil if value.nil?

          string = value.to_s.dup
          string = string.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '') unless string.encoding == Encoding::UTF_8
          string = string.scrub unless string.valid_encoding?
          string = string.delete("\u0000").gsub(/\A[[:space:]]+|[[:space:]]+\z/, '')
          string.empty? ? nil : string
        end

        def execute_escape(string)
          escaped = string.gsub(ESCAPABLE_RE) { |character| "\\#{character}" }
          escaped.gsub(OR_RE) { |match| match.each_char.map { |character| "\\#{character}" }.join }
        end
      end
    end
  end
end
