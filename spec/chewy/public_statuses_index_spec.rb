# frozen_string_literal: true

require 'rails_helper'

RSpec.describe PublicStatusesIndex do
  describe 'Chinese search configuration' do
    it 'defines the Chinese analyzers' do
      analyzers = described_class.settings_hash.dig(:settings, :analysis, :analyzer)

      expect(analyzers).to include(
        chinese_ik_index: { tokenizer: 'ik_max_word', char_filter: %w(chinese_t2s) },
        chinese_ik_search: { tokenizer: 'ik_smart', char_filter: %w(chinese_t2s) },
        chinese_phrase: { tokenizer: 'uax_url_email', char_filter: %w(chinese_t2s), filter: %w(lowercase) },
        chinese_hashtag: { tokenizer: 'keyword', char_filter: %w(chinese_t2s), filter: %w(word_delimiter_graph lowercase asciifolding cjk_width) }
      )
    end

    it 'preserves the Chinese char filter after merging analyzer settings' do
      char_filters = described_class.settings_hash.dig(:settings, :analysis, :char_filter)

      expect(char_filters[:chinese_t2s]).to eq(
        type: 'stconvert',
        convert_type: 't2s'
      )
    end

    it 'maps the Chinese text and tag fields' do
      properties = described_class.mappings_hash.dig(:mappings, :properties)

      expect(properties.dig(:text, :fields, :chinese)).to include(
        type: 'text',
        analyzer: 'chinese_ik_index',
        search_analyzer: 'chinese_ik_search'
      )
      expect(properties.dig(:text, :fields, :chinese_phrase)).to include(
        type: 'text',
        analyzer: 'chinese_phrase'
      )
      expect(properties.dig(:tags, :fields, :chinese)).to include(
        type: 'text',
        analyzer: 'chinese_hashtag'
      )
    end
  end

  context 'when elasticsearch is enabled', :search do
    describe 'indexing records' do
      it 'indexes records from scope' do
        expect { Fabricate :status, visibility: :public }
          .to change(described_class, :count).by(1)
      end
    end
  end

  describe 'Searching the index' do
    before do
      mock_elasticsearch_response(described_class, raw_response)
    end

    it 'returns results from a query' do
      results = described_class.query(match: { name: 'status' })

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
