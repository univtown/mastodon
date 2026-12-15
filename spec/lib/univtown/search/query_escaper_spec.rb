# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::QueryEscaper do
  describe '.escape_term' do
    it 'escapes query syntax metacharacters' do
      expect(described_class.escape_term('-foo (bar) "baz"')).to eq('\\-foo \\(bar\\) \\"baz\\"')
      expect(described_class.escape_term('a+b*c:d~e')).to eq('a\\+b\\*c\\:d\\~e')
      expect(described_class.escape_term('foo\\bar')).to eq('foo\\\\bar')
    end

    it 'escapes standalone OR operators' do
      expect(described_class.escape_term('foo OR bar')).to include('\\O\\R')
    end

    it 'escapes leading operators' do
      expect(described_class.escape_term('+hello')).to eq('\\+hello')
      expect(described_class.escape_term('-hello')).to eq('\\-hello')
    end

    it 'handles kaomoji and unbalanced parentheses' do
      expect(described_class.escape_term('(╯°□°)╯︵ ┻━┻')).to_not be_nil
    end

    it 'returns nil for empty and whitespace-only input' do
      expect(described_class.escape_term(nil)).to be_nil
      expect(described_class.escape_term('')).to be_nil
      expect(described_class.escape_term("  \t ")).to be_nil
      expect(described_class.escape_term("\u3000")).to be_nil
    end

    it 'strips unicode whitespace' do
      expect(described_class.escape_term("\u3000hello\u3000")).to eq('hello')
    end
  end

  describe '.escape_phrase' do
    it 'wraps escaped phrases in quotes' do
      expect(described_class.escape_phrase('hello world')).to eq('"hello world"')
      expect(described_class.escape_phrase('say "hi"')).to eq('"say \\"hi\\""')
      expect(described_class.escape_phrase("it's")).to eq("\"it's\"")
    end

    it 'escapes only backslashes and double quotes inside phrases' do
      expect(described_class.escape_phrase('foo\\bar')).to eq('"foo\\\\bar"')
    end

    it 'returns nil for empty input' do
      expect(described_class.escape_phrase('  ')).to be_nil
    end
  end
end
