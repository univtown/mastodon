# frozen_string_literal: true

module Analysis
  module Language
    module Chinese
      def self.settings
        {
          analysis: {
            char_filter: {
              chinese_t2s: {
                type: 'stconvert',
                convert_type: 't2s',
              },
            },
            tokenizer: {
              chinese_tag_edge_ngram: {
                type: 'edge_ngram',
                min_gram: 2,
                max_gram: 15,
              },
            },
            analyzer: {
              chinese_ik_index: {
                tokenizer: 'ik_max_word',
                char_filter: %w(chinese_t2s),
              },
              chinese_ik_search: {
                tokenizer: 'ik_smart',
                char_filter: %w(chinese_t2s),
              },
              chinese_phrase: {
                tokenizer: 'uax_url_email',
                char_filter: %w(chinese_t2s),
                filter: %w(lowercase),
              },
              chinese_hashtag: {
                tokenizer: 'keyword',
                char_filter: %w(chinese_t2s),
                filter: %w(word_delimiter_graph lowercase asciifolding cjk_width),
              },
              chinese_tag_edge_ngram: {
                tokenizer: 'chinese_tag_edge_ngram',
                char_filter: %w(chinese_t2s),
                filter: %w(lowercase asciifolding cjk_width),
              },
              chinese_tag_prefix_search: {
                tokenizer: 'keyword',
                char_filter: %w(chinese_t2s),
                filter: %w(lowercase asciifolding cjk_width),
              },
            },
          },
        }
      end
    end
  end
end
