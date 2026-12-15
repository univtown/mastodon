# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Analysis::Language::Chinese do
  subject(:analysis) { described_class.settings[:analysis] }

  it 'defines the traditional-to-simplified char filter' do
    expect(analysis[:char_filter][:chinese_t2s]).to eq(
      type: 'stconvert',
      convert_type: 't2s'
    )
  end

  it 'defines the IK index and search analyzers' do
    expect(analysis[:analyzer][:chinese_ik_index]).to eq(
      tokenizer: 'ik_max_word',
      char_filter: %w(chinese_t2s)
    )
    expect(analysis[:analyzer][:chinese_ik_search]).to eq(
      tokenizer: 'ik_smart',
      char_filter: %w(chinese_t2s)
    )
  end

  it 'defines the phrase analyzer' do
    expect(analysis[:analyzer][:chinese_phrase]).to eq(
      tokenizer: 'uax_url_email',
      char_filter: %w(chinese_t2s),
      filter: %w(lowercase)
    )
  end

  it 'defines the hashtag analyzer' do
    expect(analysis[:analyzer][:chinese_hashtag]).to eq(
      tokenizer: 'keyword',
      char_filter: %w(chinese_t2s),
      filter: %w(word_delimiter_graph lowercase asciifolding cjk_width)
    )
  end

  it 'defines a dedicated tag edge n-gram tokenizer and analyzer' do
    expect(analysis[:tokenizer][:chinese_tag_edge_ngram]).to eq(
      type: 'edge_ngram',
      min_gram: 2,
      max_gram: 15
    )
    expect(analysis[:analyzer][:chinese_tag_edge_ngram]).to eq(
      tokenizer: 'chinese_tag_edge_ngram',
      char_filter: %w(chinese_t2s),
      filter: %w(lowercase asciifolding cjk_width)
    )
  end

  it 'defines a dedicated tag prefix search analyzer' do
    expect(analysis[:analyzer][:chinese_tag_prefix_search]).to eq(
      tokenizer: 'keyword',
      char_filter: %w(chinese_t2s),
      filter: %w(lowercase asciifolding cjk_width)
    )
  end
end
