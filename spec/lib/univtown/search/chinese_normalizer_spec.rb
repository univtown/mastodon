# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::ChineseNormalizer do
  describe '.to_simplified' do
    it 'converts traditional Chinese characters' do
      expect(described_class.to_simplified('繁體中文')).to eq('繁体中文')
      expect(described_class.to_simplified('頭髮')).to eq('头发')
      expect(described_class.to_simplified('發現')).to eq('发现')
    end

    it 'uses longest-match phrase conversion' do
      expect(described_class.to_simplified('一目瞭然')).to eq('一目了然')
    end

    it 'normalizes full-width number signs' do
      expect(described_class.to_simplified('＃標籤')).to eq('#标签')
    end

    it 'handles nil and empty strings' do
      expect(described_class.to_simplified(nil)).to be_nil
      expect(described_class.to_simplified('')).to eq('')
    end

    it 'returns ASCII input unchanged' do
      expect(described_class.to_simplified('Hello World')).to eq('Hello World')
    end

    it 'handles invalid byte sequences' do
      invalid = "abc\xFF".dup.force_encoding(Encoding::UTF_8)
      expect(described_class.to_simplified(invalid)).to include('abc')
    end

    it 'transcodes valid non-UTF-8 strings without corruption' do
      latin1 = "caf\xE9".dup.force_encoding(Encoding::ISO_8859_1)

      expect(described_class.to_simplified(latin1)).to eq('café')
    end

    it 'precomputes frozen phrase length lookups by first character' do
      tables = described_class.send(:load_tables)

      expect(tables.phrase_max_lengths_by_first_char).to be_frozen
      expect(tables.phrase_max_lengths_by_first_char['一']).to be >= 4
      expect(tables.phrase_max_lengths_by_first_char['A']).to eq(0)
    end
  end

  describe '.normalize_tag' do
    it 'strips hashes, converts to simplified and lowercases' do
      expect(described_class.normalize_tag('＃繁體Tag')).to eq('繁体tag')
    end

    it 'handles nil' do
      expect(described_class.normalize_tag(nil)).to eq('')
    end
  end
end
