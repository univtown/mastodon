# frozen_string_literal: true

module Univtown
  module Search
    module ChineseNormalizer
      OPENCC_DIR = File.expand_path('../../../../config/univtown/opencc', __dir__)
      CHARACTERS_FILE = File.join(OPENCC_DIR, 'TSCharacters.txt')
      PHRASES_FILE = File.join(OPENCC_DIR, 'TSPhrases.txt')

      Tables = Struct.new(:phrases, :characters, :max_phrase_length, :phrase_max_lengths_by_first_char, keyword_init: true)

      @mutex = Mutex.new
      @tables = nil

      class << self
        def to_simplified(text)
          return nil if text.nil?

          string = text.is_a?(String) ? text : text.to_s
          return string if string.empty?
          return string if string.ascii_only?

          normalized = ensure_utf8(string)
          return normalized if normalized.ascii_only?

          normalized = normalized.tr('＃', '#')
          tables = load_tables

          result = +''
          index = 0
          length = normalized.length

          while index < length
            matched = nil
            character = normalized[index]
            max_length = [tables.phrase_max_lengths_by_first_char[character], length - index].min

            max_length.downto(1) do |phrase_length|
              candidate = normalized[index, phrase_length]
              next unless tables.phrases.key?(candidate)

              matched = candidate
              break
            end

            if matched
              result << tables.phrases[matched]
              index += matched.length
            else
              result << (tables.characters[character] || character)
              index += 1
            end
          end

          result
        end

        def normalize_tag(tag)
          return '' if tag.nil?

          value = to_simplified(tag.to_s).to_s.strip
          value = value.sub(/\A[#＃]+/, '')
          value.downcase
        end

        def reset!
          @mutex.synchronize { @tables = nil }
        end

        private

        def ensure_utf8(string)
          return string if string.encoding == Encoding::UTF_8 && string.valid_encoding?

          string.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '')
        end

        def load_tables
          return @tables if @tables

          @mutex.synchronize do
            @tables ||= build_tables
          end
        end

        def build_tables
          phrases = parse_dictionary(PHRASES_FILE)
          characters = parse_dictionary(CHARACTERS_FILE)
          phrase_max_lengths_by_first_char = Hash.new(0)

          phrases.each_key do |phrase|
            first_character = phrase[0]
            phrase_length = phrase.length
            phrase_max_lengths_by_first_char[first_character] = phrase_length if phrase_length > phrase_max_lengths_by_first_char[first_character]
          end

          max_length = phrase_max_lengths_by_first_char.values.max || 0

          Tables.new(
            phrases: phrases.freeze,
            characters: characters.freeze,
            max_phrase_length: max_length,
            phrase_max_lengths_by_first_char: phrase_max_lengths_by_first_char.freeze
          ).freeze
        end

        def parse_dictionary(path)
          entries = {}

          File.foreach(path, chomp: true) do |line|
            next if line.empty? || line.start_with?('#')

            key, values = line.split("\t", 2)
            next if key.blank? || values.nil?

            value = values.split(' ', 2).first
            next if value.blank?

            entries[key.freeze] = value.freeze
          end

          entries
        end
      end
    end
  end
end
