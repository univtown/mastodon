# frozen_string_literal: true

require 'rails_helper'

RSpec.describe TagsIndex do
  describe 'Chinese search configuration' do
    it 'defines the Chinese analyzers and tokenizer' do
      analysis = described_class.settings_hash.dig(:settings, :analysis)

      expect(analysis.dig(:tokenizer, :chinese_tag_edge_ngram)).to eq(
        type: 'edge_ngram',
        min_gram: 2,
        max_gram: 15
      )
      expect(analysis.dig(:analyzer, :chinese_hashtag)).to include(
        tokenizer: 'keyword',
        char_filter: %w(chinese_t2s)
      )
      expect(analysis.dig(:analyzer, :chinese_tag_edge_ngram)).to include(
        tokenizer: 'chinese_tag_edge_ngram',
        char_filter: %w(chinese_t2s)
      )
      expect(analysis.dig(:analyzer, :chinese_tag_prefix_search)).to eq(
        tokenizer: 'keyword',
        char_filter: %w(chinese_t2s),
        filter: %w(lowercase asciifolding cjk_width)
      )
      expect(analysis.dig(:analyzer, :chinese_ik_index)).to include(tokenizer: 'ik_max_word')
      expect(analysis.dig(:analyzer, :chinese_ik_search)).to eq(
        tokenizer: 'ik_smart',
        char_filter: %w(chinese_t2s)
      )
    end

    it 'preserves the upstream edge n-gram tokenizer after merging analyzer settings' do
      tokenizers = described_class.settings_hash.dig(:settings, :analysis, :tokenizer)

      expect(tokenizers[:edge_ngram]).to eq(
        type: 'edge_ngram',
        min_gram: 2,
        max_gram: 15
      )
    end

    it 'maps the Chinese name fields' do
      name_fields = described_class.mappings_hash.dig(:mappings, :properties, :name, :fields)

      expect(name_fields[:chinese]).to include(
        type: 'text',
        analyzer: 'chinese_hashtag'
      )
      expect(name_fields[:chinese_edge_ngram]).to include(
        type: 'text',
        analyzer: 'chinese_tag_edge_ngram',
        search_analyzer: 'chinese_tag_prefix_search'
      )
      expect(name_fields[:chinese_words]).to include(
        type: 'text',
        analyzer: 'chinese_ik_index',
        search_analyzer: 'chinese_ik_search'
      )
    end
  end

  context 'when elasticsearch is enabled', :search do
    describe 'indexing records' do
      it 'indexes records from scope' do
        expect { Fabricate :tag, listable: true }
          .to change(described_class, :count).by(1)
      end
    end
  end

  describe 'Searching the index' do
    before do
      mock_elasticsearch_response(described_class, raw_response)
    end

    it 'returns results from a query' do
      results = described_class.query(match: { name: 'tag' })

      expect(results).to eq []
    end
  end

  def raw_response
    {
      took: 3,
      hits: {
        hits: [
          {
            _id: '0',
            _score: 1.6375021,
          },
        ],
      },
    }
  end
end
