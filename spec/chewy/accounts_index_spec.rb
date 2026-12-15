# frozen_string_literal: true

require 'rails_helper'

RSpec.describe AccountsIndex do
  describe 'Chinese search configuration' do
    it 'defines the Chinese analyzers' do
      analyzers = described_class.settings_hash.dig(:settings, :analysis, :analyzer)

      expect(analyzers).to include(
        chinese_ik_index: { tokenizer: 'ik_max_word', char_filter: %w(chinese_t2s) },
        chinese_ik_search: { tokenizer: 'ik_smart', char_filter: %w(chinese_t2s) }
      )
    end

    it 'does not collide with the account edge n-gram tokenizer' do
      tokenizers = described_class.settings_hash.dig(:settings, :analysis, :tokenizer)

      expect(tokenizers[:edge_ngram]).to eq(type: 'edge_ngram', min_gram: 1, max_gram: 15)
      expect(tokenizers[:chinese_tag_edge_ngram]).to eq(type: 'edge_ngram', min_gram: 2, max_gram: 15)
    end

    it 'maps the Chinese display name and text fields' do
      properties = described_class.mappings_hash.dig(:mappings, :properties)

      expect(properties.dig(:display_name, :fields, :chinese)).to include(
        type: 'text',
        analyzer: 'chinese_ik_index',
        search_analyzer: 'chinese_ik_search'
      )
      expect(properties.dig(:text, :fields, :chinese)).to include(
        type: 'text',
        analyzer: 'chinese_ik_index',
        search_analyzer: 'chinese_ik_search'
      )
    end
  end

  context 'when elasticsearch is enabled', :search do
    describe 'indexing records' do
      it 'indexes records from scope' do
        expect { Fabricate :account }
          .to change(described_class, :count).by(1)
      end
    end
  end

  describe 'Searching the index' do
    before do
      mock_elasticsearch_response(described_class, raw_response)
    end

    it 'returns results from a query' do
      results = described_class.query(match: { name: 'account' })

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
