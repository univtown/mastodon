# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::InstanceSearch do
  let(:stoplight) { instance_double(Stoplight::Domain::Light) }
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }
  let(:sqls) { [] }

  before do
    allow(stoplight).to receive(:run).and_yield
    allow(Stoplight).to receive(:light).with('search:pgroonga').and_return(stoplight)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_query_timeout).and_yield(connection)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    allow(connection).to receive(:quote) { |value| "'#{value.to_s.delete("\u0000").gsub("'", "''")}'" }
  end

  it 'queries domains by prefix ordered by account count' do
    allow(connection).to receive(:select_values) do |sql|
      sqls << sql
      ['example.com']
    end

    expect(described_class.new('example', limit: 10).call).to eq(['example.com'])
    expect(sqls.last).to include("domain &^ 'example'")
    expect(sqls.last).to include('ln(GREATEST(accounts_count, 0) + 2) DESC')
    expect(sqls.last).to include('LIMIT 10')
  end

  it 'returns nil on errors' do
    allow(connection).to receive(:select_values).and_raise(ActiveRecord::StatementInvalid, 'boom')

    expect(described_class.new('example').call).to be_nil
  end

  it 'returns an empty array for blank queries' do
    expect(described_class.new('').call).to eq([])
  end

  it 'clamps limits to the maximum' do
    allow(connection).to receive(:select_values) do |sql|
      sqls << sql
      []
    end

    described_class.new('example', limit: 5_000).call

    expect(sqls.last).to include('LIMIT 1000')
  end

  it 'returns an empty array for negative limits' do
    expect(described_class.new('example', limit: -5).call).to eq([])
    expect(sqls).to be_empty
  end
end
