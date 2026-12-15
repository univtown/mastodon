# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::StatusSearch do
  let(:stoplight) { instance_double(Stoplight::Domain::Light) }
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }

  before do
    allow(stoplight).to receive(:run).and_yield
    allow(Stoplight).to receive(:light).with('search:pgroonga').and_return(stoplight)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_query_timeout).and_yield(connection)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    allow(connection).to receive(:quote) { |value| "'#{value.to_s.delete("\u0000").gsub("'", "''")}'" }
  end

  it 'uses lean read-side preloads' do
    expect(described_class::PRELOAD_ASSOCIATIONS).to eq([:account])
  end

  it 'returns an empty array for blank queries and zero limits' do
    expect(described_class.new('   ', nil).call).to eq([])
    expect(described_class.new('hello', nil, limit: 0).call).to eq([])
    expect(Stoplight).to_not have_received(:light)
  end

  it 'returns an empty array before querying for unsupported offsets' do
    [99_999_999_999_999_999_999, 10_001, -1].each do |offset|
      expect(described_class.new('hello', nil, offset: offset).call).to eq([])
    end

    expect(Stoplight).to_not have_received(:light)
    expect(Univtown::Search::Pgroonga::Connection).to_not have_received(:with_query_timeout)
  end

  it 'clamps limits before sending SQL to PostgreSQL' do
    sql = nil
    allow(connection).to receive(:select_values) do |query|
      sql = query
      []
    end

    described_class.new('hello', nil, limit: 5_000).call

    expect(sql).to include('LIMIT 1000')
  end

  it 'returns an empty array for invalid queries' do
    expect(described_class.new('has:image', nil).call).to eq([])
    expect(Univtown::Search::Pgroonga::Connection).to_not have_received(:with_query_timeout)
  end

  it 'loads statuses in the order returned by the index' do
    first = Fabricate(:status, visibility: :public, text: 'hello world')
    second = Fabricate(:status, visibility: :public, text: 'hello again')
    allow(connection).to receive(:select_values).and_return([second.id.to_s, first.id.to_s])

    results = described_class.new('hello', nil, limit: 10).call

    expect(results).to eq([second, first])
  end

  it 'applies StatusFilter even without an account' do
    status = Fabricate(:status, visibility: :public, text: 'hello world')
    allow(connection).to receive(:select_values).and_return([status.id.to_s])
    allow(StatusFilter).to receive(:new).with(status, nil).and_return(double(filtered?: true))

    expect(described_class.new('hello', nil, limit: 10).call).to eq([])
  end

  it 'returns an empty array on query errors' do
    allow(connection).to receive(:select_values).and_raise(ActiveRecord::StatementInvalid, 'timeout')

    expect(described_class.new('hello', nil).call).to eq([])
  end

  it 'returns an empty array when the circuit is open' do
    allow(stoplight).to receive(:run).and_raise(Stoplight::Error::RedLight, 'search:pgroonga')

    expect(described_class.new('hello', nil).call).to eq([])
  end
end
