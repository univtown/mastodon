# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::AccountSearch do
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

  it 'builds a ranked account query' do
    described_class.new('hello', nil, use_searchable_text: true).call(limit: 5, offset: 1)
    sql = sqls.last

    expect(sql).to include("username &^ 'hello'")
    expect(sql).to include("display_name &@~ 'hello'")
    expect(sql).to include("searchable_text &@~ 'hello'")
    expect(sql).to include('pgroonga_score(tableoid, ctid)')
    expect(sql).to include('log(10::numeric, GREATEST(followers_count, 0) + 1)')
    expect(sql).to include("CASE WHEN username &^ 'hello' THEN 10.0 ELSE 0.0 END")
    expect(sql).to include('LIMIT 5 OFFSET 1')
  end

  it 'omits searchable_text for autocomplete searches' do
    described_class.new('hello', nil).call(limit: 5)

    expect(sqls.last).to_not include('searchable_text &@~')
  end

  it 'normalizes traditional Chinese queries' do
    described_class.new('繁體', nil).call(limit: 5)

    expect(sqls.last).to include("username &^ '繁体'")
    expect(sqls.last).to include("display_name &@~ '繁体'")
  end

  it 'restricts results to following accounts when requested' do
    account = double(id: 1, active_relationships: double(pluck: [2, 3]))

    described_class.new('hello', account, following: true).call(limit: 5)

    expect(sqls.last).to include('account_id = ANY(ARRAY[2, 3, 1]::bigint[])')
  end

  it 'boosts accounts that are followed' do
    account = double(id: 1, active_relationships: double(pluck: [2, 3]))

    described_class.new('hello', account).call(limit: 5)

    expect(sqls.last).to include('THEN 100 ELSE 0 END')
    expect(sqls.last).to include('account_id = ANY(ARRAY[2, 3, 1]::bigint[])')
  end

  it 'returns nil on errors so the service can fall back to the database' do
    allow(connection).to receive(:select_values).and_raise(ActiveRecord::StatementInvalid, 'boom')

    expect(described_class.new('hello', nil).call(limit: 5)).to be_nil
  end

  it 'returns an empty array for blank or short-circuited requests' do
    expect(described_class.new('', nil).call(limit: 5)).to eq([])
    expect(described_class.new('hello', nil).call(limit: 0)).to eq([])
  end

  it 'rejects unsupported offsets without querying PostgreSQL' do
    [99_999_999_999_999_999_999, 10_001, -1].each do |offset|
      expect(described_class.new('hello', nil).call(limit: 5, offset: offset)).to eq([])
    end

    expect(sqls).to be_empty
  end

  it 'clamps limits to the fixed maximum' do
    described_class.new('hello', nil).call(limit: 5_000)

    expect(sqls.last).to include('LIMIT 1000')
  end
end
