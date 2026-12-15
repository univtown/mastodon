# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::Connection do
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }

  before do
    allow(described_class).to receive(:with_connection).and_yield(connection)
  end

  describe '.with_query_timeout' do
    context 'when inside an existing transaction' do
      before do
        allow(connection).to receive(:open_transactions).and_return(1)
        allow(connection).to receive(:select_value).with('SHOW statement_timeout').and_return('5s')
        allow(connection).to receive(:quote).with('5s').and_return("'5s'")
      end

      it 'sets the timeout and restores the previous value' do
        allow(connection).to receive(:transaction).with(requires_new: true).and_yield
        allow(connection).to receive(:execute)

        expect(described_class.with_query_timeout(2500) { :result }).to eq(:result)
        expect(connection).to have_received(:execute).ordered.with('SET LOCAL statement_timeout = 2500')
        expect(connection).to have_received(:execute).ordered.with("SET LOCAL statement_timeout = '5s'")
        expect(connection).to have_received(:transaction).with(requires_new: true)
      end

      it 'restores the previous value while unwinding an error' do
        allow(connection).to receive(:transaction).with(requires_new: true).and_yield
        allow(connection).to receive(:execute)

        expect do
          described_class.with_query_timeout(2500) { raise 'query failed' }
        end.to raise_error('query failed')
        expect(connection).to have_received(:execute).ordered.with('SET LOCAL statement_timeout = 2500')
        expect(connection).to have_received(:execute).ordered.with("SET LOCAL statement_timeout = '5s'")
      end
    end

    context 'when outside a transaction' do
      before do
        allow(connection).to receive(:open_transactions).and_return(0)
      end

      it 'scopes SET LOCAL to a transaction' do
        allow(connection).to receive(:transaction).with(requires_new: true).and_yield
        allow(connection).to receive(:execute)

        expect(described_class.with_query_timeout(2500) { :result }).to eq(:result)
        expect(connection).to have_received(:execute).with('SET LOCAL statement_timeout = 2500')
        expect(connection).to have_received(:transaction).with(requires_new: true)
      end
    end
  end

  describe '.reset_pool!' do
    it 'raises the dedicated pool size when concurrency requires a larger pool' do
      allow(Univtown::Search).to receive(:pgroonga_database_url).and_return('postgres://search')
      allow(described_class).to receive(:current_pool_size).and_return(5)
      allow(Univtown::Search::Pgroonga::DedicatedRecord).to receive(:establish_from_url!)

      described_class.reset_pool!(pool_size: 10)

      expect(Univtown::Search::Pgroonga::DedicatedRecord)
        .to have_received(:establish_from_url!).with(pool_size: 10)
    end

    it 'does not shrink an existing larger pool' do
      allow(Univtown::Search).to receive(:pgroonga_database_url).and_return('postgres://search')
      allow(described_class).to receive(:current_pool_size).and_return(10)
      allow(Univtown::Search::Pgroonga::DedicatedRecord).to receive(:establish_from_url!)

      described_class.reset_pool!(pool_size: 3)

      expect(Univtown::Search::Pgroonga::DedicatedRecord)
        .to have_received(:establish_from_url!).with(pool_size: 10)
    end
  end

  describe Univtown::Search::Pgroonga::DedicatedRecord do
    let(:url) { 'postgres://search.example/univtown' }

    around do |example|
      original_url = described_class.instance_variable_get(:@established_url)
      original_pool = described_class.instance_variable_get(:@established_pool)
      described_class.instance_variable_set(:@established_url, nil)
      described_class.instance_variable_set(:@established_pool, nil)

      example.run
    ensure
      described_class.instance_variable_set(:@established_url, original_url)
      described_class.instance_variable_set(:@established_pool, original_pool)
    end

    before do
      allow(Univtown::Search).to receive(:pgroonga_database_url).and_return(url)
    end

    it 'does not re-establish or shrink an existing larger pool when no pool size is requested' do
      allow(described_class).to receive_messages(
        database_config_for: { max_connections: 10 },
        establish_connection: nil
      )

      described_class.establish_from_url!(pool_size: 10)
      described_class.establish_from_url!

      expect(described_class).to have_received(:establish_connection).with(max_connections: 10).once
    end

    it 'resets established state on disconnect so the connection can be re-established' do
      pool = instance_double(ActiveRecord::ConnectionAdapters::ConnectionPool)
      allow(pool).to receive(:disconnect!)
      allow(described_class).to receive_messages(
        connection_specification_name: 'pgroonga',
        database_config_for: { max_connections: 10 },
        connection_pool: pool,
        establish_connection: nil
      )
      described_class.instance_variable_set(:@established_url, url)
      described_class.instance_variable_set(:@established_pool, 10)

      described_class.disconnect!

      expect(pool).to have_received(:disconnect!)
      expect(described_class.instance_variable_get(:@established_url)).to be_nil
      expect(described_class.instance_variable_get(:@established_pool)).to be_nil

      described_class.establish_from_url!(pool_size: 10)

      expect(described_class).to have_received(:establish_connection).with(max_connections: 10).once
    end

    it 'does not disconnect the primary pool when no dedicated connection is established' do
      allow(ActiveRecord::Base.connection_pool).to receive(:disconnect!)

      described_class.disconnect!

      expect(ActiveRecord::Base.connection_pool).to_not have_received(:disconnect!)
    end

    it 'does not let a smaller DSN pool option shrink the requested pool' do
      config = described_class.send(:database_config_for, 'postgres://search.example/univtown?pool=2', 10)

      expect(config[:max_connections]).to eq(10)
      expect(config).to_not have_key(:pool)
    end

    it 'keeps a larger DSN pool option' do
      config = described_class.send(:database_config_for, 'postgres://search.example/univtown?pool=20', 10)

      expect(config[:max_connections]).to eq(20)
      expect(config).to_not have_key(:pool)
    end

    it 'keeps a larger DSN max_connections option' do
      config = described_class.send(:database_config_for, 'postgres://search.example/univtown?max_connections=15', 5)

      expect(config[:max_connections]).to eq(15)
      expect(config).to_not have_key(:pool)
    end

    it 'enforces a minimum pool size of one' do
      config = described_class.send(:database_config_for, url, 0)

      expect(config[:max_connections]).to eq(1)
      expect(config).to_not have_key(:pool)
    end
  end
end
