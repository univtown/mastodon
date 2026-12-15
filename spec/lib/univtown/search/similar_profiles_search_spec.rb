# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::SimilarProfilesSearch do
  let(:stoplight) { instance_double(Stoplight::Domain::Light) }
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }
  let(:sqls) { [] }
  let(:account) { double(id: 1, active_relationships: double(pluck: [2, 3])) }

  before do
    allow(stoplight).to receive(:run).and_yield
    allow(Stoplight).to receive(:light).with('search:pgroonga').and_return(stoplight)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_query_timeout).and_yield(connection)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    allow(connection).to receive(:quote) { |value| "'#{value.to_s.delete("\u0000").gsub("'", "''")}'" }
    allow(Account).to receive(:where).with(id: [10]).and_return(
      double(to_a: [double(searchable_text: 'Ruby on Rails developer')])
    )
    allow(connection).to receive(:select_values) do |sql|
      sqls << sql
      ['9']
    end
  end

  it 'queries discoverable, non-bot, non-followed accounts with verified boost' do
    expect(described_class.new(account, limit: 5).call([10])).to eq([9])
    sql = sqls.last

    expect(sql).to include("properties @> ARRAY['discoverable']::text[]")
    expect(sql).to include("NOT (properties @> ARRAY['bot']::text[])")
    expect(sql).to include('account_id <> ALL(ARRAY[2, 3, 1, 10]::bigint[])')
    expect(sql).to include("ARRAY['verified']::text[]")
    expect(sql).to include("searchable_text &@~ 'ruby OR on OR rails OR developer'")
    expect(sql.scan('searchable_text &@~').size).to eq(1)
    expect(sql).to include('LIMIT 5')
  end

  it 'returns an empty array when there are no meaningful tokens' do
    allow(Account).to receive(:where).with(id: [10]).and_return(
      double(to_a: [double(searchable_text: 'the and for')])
    )
    expect(described_class.new(account, limit: 5).call([10])).to eq([])
    expect(Stoplight).to_not have_received(:light)
  end

  it 'returns an empty array on errors' do
    allow(connection).to receive(:select_values).and_raise(ActiveRecord::StatementInvalid, 'boom')

    expect(described_class.new(account, limit: 5).call([10])).to eq([])
  end

  it 'clamps limits to the maximum' do
    expect(described_class.new(account, limit: 5_000).call([10])).to eq([9])
    expect(sqls.last).to include('LIMIT 1000')
  end

  it 'returns an empty array for negative limits' do
    expect(described_class.new(account, limit: -5).call([10])).to eq([])
    expect(sqls).to be_empty
  end
end
