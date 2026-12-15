# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::StatusQueryBuilder do
  subject(:builder) { described_class.new(query, current_account: account) }

  let(:account) { instance_double(Account, id: 42, user_time_zone: 'UTC') }
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }

  before do
    allow(TagManager).to receive(:instance).and_return(double(local_domain?: false))
    allow(Account).to receive(:find_remote).and_return(nil)
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    allow(connection).to receive(:quote) { |value| "'#{value.to_s.delete("\u0000").gsub("'", "''")}'" }
  end

  def build(query, account: self.account, limit: 20, offset: 0)
    described_class.new(query, current_account: account).build_sql(limit: limit, offset: offset)
  end

  describe '#build_sql' do
    it 'builds a default-scope full-text query' do
      sql = build('hello', limit: 10, offset: 2)

      expect(sql).to include("FROM \"#{Univtown::Search.pgroonga_schema}\".statuses")
      expect(sql).to include('(is_public = TRUE OR searchable_by @> ARRAY[42]::bigint[])')
      expect(sql).to include("text_normalized &@~ 'hello'")
      expect(sql).to include('ORDER BY status_id DESC')
      expect(sql).to include('LIMIT 10 OFFSET 2')
    end

    it 'normalizes traditional Chinese search terms' do
      expect(build('繁體')).to include("text_normalized &@~ '繁体'")
    end

    it 'ANDs positive terms and negates negative terms' do
      sql = build('hello -spam')

      expect(sql).to include("(text_normalized &@~ 'hello')")
      expect(sql).to include("NOT (text_normalized &@~ 'spam')")
    end

    it 'matches phrases' do
      sql = build('"Hello 世界"')

      expect(sql).to include("text_normalized &@~ '\"Hello 世界\"'")
    end

    it 'matches negated phrases' do
      sql = build('hello -"bad phrase"')

      expect(sql).to include("NOT (text_normalized &@~ '\"bad phrase\"')")
    end

    it 'normalizes hashtag terms and uses array containment' do
      expect(build('#測試')).to include("tags @> ARRAY['测试']::text[]")
      expect(build('＃測試')).to include("tags @> ARRAY['测试']::text[]")
      expect(build('hello -#bad')).to include("NOT (tags @> ARRAY['bad']::text[])")
    end

    it 'supports from:me' do
      sql = build('from:me')

      expect(sql).to include('account_id = 42')
      expect(sql).to include('(is_public = TRUE OR searchable_by @> ARRAY[42]::bigint[])')
    end

    it 'resolves from:username@domain' do
      allow(Account).to receive(:find_remote).with('alice', 'remote.example').and_return(double(id: 7))

      expect(build('hello from:@alice@remote.example')).to include('account_id = 7')
    end

    it 'uses a non-existent account id when from cannot be resolved' do
      expect(build('hello from:@nobody@remote.example')).to include('account_id = -1')
    end

    it 'supports negated from filters' do
      expect(build('hello -from:me')).to include('NOT (account_id = 42)')
    end

    it 'supports has: and is: property filters' do
      expect(build('hello has:image')).to include("properties @> ARRAY['image']::text[]")
      expect(build('hello is:poll')).to include("properties @> ARRAY['poll']::text[]")
      expect(build('hello -has:video')).to include("NOT (properties @> ARRAY['video']::text[])")
    end

    it 'supports language filters' do
      expect(build('hello language:en')).to include("language = 'en'")
      expect(build('hello -language:en')).to include("language IS DISTINCT FROM 'en'")
      expect(build('hello -language:en')).to_not include("NOT (language = 'en')")
    end

    it 'supports before and after filters' do
      expect(build('hello before:2024-01-01')).to include("created_at < '2024-01-01T00:00:00.000000Z'::timestamptz")
      expect(build('hello after:"2024-01-01T10:00:00Z"')).to include("created_at >= '2024-01-01T10:00:01.000000Z'::timestamptz")
    end

    it 'interprets naive dates in the user time zone' do
      tokyo_account = instance_double(Account, id: 42, user_time_zone: 'Asia/Tokyo')

      expect(build('hello after:2024-01-01', account: tokyo_account))
        .to include("created_at >= '2024-01-01T15:00:00.000000Z'::timestamptz")
    end

    it 'treats numeric timestamps as epoch milliseconds' do
      expect(build('hello before:1700000000000'))
        .to include("created_at < '2023-11-14T22:13:20.000000Z'::timestamptz")
      expect(build('hello before:2024'))
        .to include("created_at < '1970-01-01T00:00:02.024000Z'::timestamptz")
    end

    it 'supports during filters and their negation' do
      expect(build('hello during:2024-01-01'))
        .to include("created_at >= '2024-01-01T00:00:00.000000Z'::timestamptz AND created_at < '2024-01-02T00:00:00.000000Z'::timestamptz")
      expect(build('hello -during:2024-01-01'))
        .to include("NOT (created_at >= '2024-01-01T00:00:00.000000Z'::timestamptz AND created_at < '2024-01-02T00:00:00.000000Z'::timestamptz)")
    end

    it 'allows the last representable day' do
      expect(build('hello before:9999-12-31'))
        .to include("created_at < '9999-12-31T00:00:00.000000Z'::timestamptz")
      expect(build('hello during:9999-12-31'))
        .to include("created_at >= '9999-12-31T00:00:00.000000Z'::timestamptz AND created_at < '10000-01-01T00:00:00.000000Z'::timestamptz")
    end

    it 'uses month precision for during filters' do
      expect(build('hello during:2024-02'))
        .to include("created_at >= '2024-02-01T00:00:00.000000Z'::timestamptz AND created_at < '2024-03-01T00:00:00.000000Z'::timestamptz")
    end

    it 'wraps negated range filters correctly' do
      expect(build('hello -after:2024-01-01'))
        .to include("NOT (created_at >= '2024-01-02T00:00:00.000000Z'::timestamptz)")
      expect(build('hello -before:2024-01-01'))
        .to include("NOT (created_at < '2024-01-01T00:00:00.000000Z'::timestamptz)")
    end

    it 'uses second precision for full timestamps and exact instants for fractional timestamps' do
      expect(build('hello during:"2024-01-01T10:00:00Z"'))
        .to include("created_at >= '2024-01-01T10:00:00.000000Z'::timestamptz AND created_at < '2024-01-01T10:00:01.000000Z'::timestamptz")
      expect(build('hello after:"2024-01-01T10:00:00.500Z"'))
        .to include("created_at > '2024-01-01T10:00:00.500000Z'::timestamptz")
      expect(build('hello during:"2024-01-01T10:00:00.500Z"'))
        .to include("created_at = '2024-01-01T10:00:00.500000Z'::timestamptz")
      expect(build('hello during:"2024-01-01T10:00:00,500Z"'))
        .to include("created_at = '2024-01-01T10:00:00.500000Z'::timestamptz")
    end

    it 'scopes in:library to statuses searchable by the current account' do
      sql = build('hello in:library')

      expect(sql).to include('WHERE searchable_by @> ARRAY[42]::bigint[]')
      expect(sql).to_not include('is_public = TRUE')
    end

    it 'scopes in:public to public statuses' do
      sql = build('hello in:public')

      expect(sql).to include('WHERE is_public = TRUE')
    end

    it 'rejects queries without a positive term' do
      %w(has:image in:public -hello from:@nobody@remote.example language:en).each do |query|
        expect { build(query) }.to raise_error(described_class::QueryError)
      end
    end

    it 'allows in:library without a positive term' do
      expect(build('in:library')).to include('searchable_by @> ARRAY[42]::bigint[]')
    end

    it 'allows positive from:me without a positive term' do
      expect(build('from:me')).to include('account_id = 42')
    end

    it 'requires a positive term when from:me is negated' do
      expect { build('-from:me') }.to raise_error(described_class::QueryError)
    end

    it 'requires a positive term when no account is present' do
      expect { build('from:me', account: nil) }.to raise_error(described_class::QueryError)
    end

    it 'raises on invalid limits' do
      expect { build('hello', limit: 0) }.to raise_error(described_class::QueryError)
      expect { build('hello', limit: 'abc') }.to raise_error(described_class::QueryError)
    end

    it 'clamps limits to the fixed maximum' do
      expect(build('hello', limit: 5_000)).to include('LIMIT 1000')
    end

    it 'rejects offsets outside the supported range' do
      [99_999_999_999_999_999_999, 10_001, -1].each do |offset|
        expect { build('hello', offset: offset) }.to raise_error(described_class::QueryError)
      end
    end

    it 'raises on unparseable dates' do
      expect { build('hello before:not-a-date') }.to raise_error(described_class::QueryError)
    end

    it 'rejects dates outside the PostgreSQL safe range' do
      [
        'before:99999999999999999',
        'before:10000-01-01',
        'before:"+300000-01-01"',
        'before:"0000-01-01"',
        'before:"-5000-01-01"',
      ].each do |query|
        expect { build("hello #{query}") }.to raise_error(described_class::QueryError)
      end
    end

    it 'accepts 9999-12-31 date boundaries in negative-UTC-offset time zones' do
      pacific_account = instance_double(Account, id: 42, user_time_zone: 'America/Los_Angeles')
      sql = build('hello during:9999-12-31', account: pacific_account)

      expect(sql).to include("created_at >= '9999-12-31T08:00:00.000000Z'")
      expect(sql).to include("created_at < '10000-01-01T08:00:00.000000Z'")
    end

    it 'turns date range errors into query errors' do
      allow(DateTime).to receive(:iso8601).with('2024-01-01').and_raise(RangeError, 'out of range')

      expect { build('hello before:2024-01-01') }.to raise_error(described_class::QueryError)
    end

    it 'safely quotes user input' do
      sql = build("hello' OR '1'='1")

      expect(sql).to include("'hello\\'''")
      expect(sql).to_not include("OR '1'='1'")
    end
  end
end
