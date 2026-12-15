# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::TagSearch do
  let(:stoplight) { instance_double(Stoplight::Domain::Light) }
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }
  let(:sqls) { [] }

  before do
    allow(stoplight).to receive(:run).and_yield
    allow(Stoplight).to receive(:light).with('search:pgroonga').and_return(stoplight)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_query_timeout).and_yield(connection)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    allow(connection).to receive(:quote) { |value| "'#{value.to_s.delete("\u0000").gsub("'", "''")}'" }
    allow(connection).to receive(:select_values) do |sql|
      sqls << sql
      []
    end
  end

  it 'builds a prefix and full-text ranked tag query' do
    described_class.new(query: '#繁體').call
    sql = sqls.last

    expect(sql).to include("name &^ '繁体'")
    expect(sql).to include("name &@~ '繁体'")
    expect(sql).to include('pgroonga_score(tableoid, ctid)')
    expect(sql).to include('GREATEST(pgroonga_score(tableoid, ctid), 1.0)')
    expect(sql).to include("CASE WHEN name &^ '繁体' THEN 2.0 ELSE 1.0 END")
    expect(sql).to include('ln(GREATEST(usage, 0) + 2)')
    expect(sql).to include('last_status_at')
    expect(sql).to include('GREATEST(')
    expect(sql).to include('-500.0')
    expect(sql).to include('::double precision')
  end

  it 'filters unreviewed tags while preserving exact matches' do
    described_class.new(query: 'tag', exclude_unreviewed: true).call

    expect(sqls.last).to include('reviewed = TRUE')
    expect(sqls.last).to include("lower(name) = lower('tag')")
  end

  it 'returns nil on errors so the service can fall back' do
    allow(connection).to receive(:select_values).and_raise(ActiveRecord::StatementInvalid, 'boom')

    expect(described_class.new(query: 'tag').call).to be_nil
  end

  it 'returns an empty array for blank queries' do
    expect(described_class.new(query: ' # ').call).to eq([])
  end

  it 'rejects unsupported offsets without querying PostgreSQL' do
    [99_999_999_999_999_999_999, 10_001, -1].each do |offset|
      expect(described_class.new(query: 'tag', offset: offset).call).to eq([])
    end

    expect(sqls).to be_empty
  end

  it 'clamps limits to the fixed maximum' do
    described_class.new(query: 'tag', limit: 5_000).call

    expect(sqls.last).to include('LIMIT 1000')
  end
end
