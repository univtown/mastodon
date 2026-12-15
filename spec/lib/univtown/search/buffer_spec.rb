# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::Buffer do
  let(:redis) { instance_double(Redis, keys: [], del: nil) }

  before do
    allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
    allow(RedisConnection).to receive(:with).and_yield(redis)
    Thread.current[described_class::THREAD_KEY] = nil
  end

  after do
    Thread.current[described_class::THREAD_KEY] = nil
  end

  describe '.enqueue' do
    it 'writes directly to Redis outside a buffer' do
      allow(redis).to receive(:sadd)

      described_class.enqueue('statuses', [1, 2])

      expect(redis).to have_received(:sadd).with('univtown:search:pgroonga:queue:statuses', [1, 2])
    end

    it 'normalizes public_statuses and index class names' do
      expect(described_class.normalize_index_name('public_statuses')).to eq('statuses')
      expect(described_class.normalize_index_name('PublicStatusesIndex')).to eq('statuses')
      expect(described_class.normalize_index_name('AccountsIndex')).to eq('accounts')
      expect(described_class.normalize_index_name('unknown')).to be_nil
    end

    it 'filters invalid and duplicate ids' do
      allow(redis).to receive(:sadd)

      expect(described_class.enqueue('accounts', [0, nil, '3', 3, 'invalid', -1])).to eq(1)
    end

    it 'preserves normalized instance domains' do
      allow(redis).to receive(:sadd)

      expect(described_class.enqueue('instances', [' Univ.Town '])).to eq(1)
      expect(redis).to have_received(:sadd)
        .with('univtown:search:pgroonga:queue:instances', ['univ.town'])
    end
  end

  describe '.with_buffer' do
    it 'defers writes until the outermost block exits' do
      allow(redis).to receive(:sadd)

      described_class.with_buffer do
        described_class.enqueue('public_statuses', [1])
        expect(redis).to_not have_received(:sadd)
        described_class.enqueue('statuses', [2])
      end
      expect(redis).to have_received(:sadd).with('univtown:search:pgroonga:queue:statuses', [1, 2])
    end

    it 'flushes once when buffers are nested' do
      allow(redis).to receive(:sadd)

      described_class.with_buffer do
        described_class.enqueue('accounts', [1])
        described_class.with_buffer do
          described_class.enqueue('accounts', [2])
        end
        expect(redis).to_not have_received(:sadd)
      end
      expect(redis).to have_received(:sadd).with('univtown:search:pgroonga:queue:accounts', [1, 2]).once
    end

    it 'flushes captured ids even when the block raises' do
      allow(redis).to receive(:sadd)

      expect do
        described_class.with_buffer do
          described_class.enqueue('tags', [5])
          raise 'boom'
        end
      end.to raise_error('boom')
      expect(redis).to have_received(:sadd).with('univtown:search:pgroonga:queue:tags', [5])
    end

    it 'does not mask an application exception when flushing fails' do
      allow(redis).to receive(:sadd).and_raise(Redis::BaseError, 'redis down')

      expect do
        described_class.with_buffer do
          described_class.enqueue('tags', [5])
          raise 'application error'
        end
      end.to raise_error('application error')
    end

    it 'does not mask an application exception when the connection pool times out' do
      allow(redis).to receive(:sadd).and_raise(ConnectionPool::TimeoutError, 'pool timed out')

      expect do
        described_class.with_buffer do
          described_class.enqueue('tags', [5])
          raise 'application error'
        end
      end.to raise_error('application error')
    end

    it 'propagates flush failures outside exception unwinding' do
      allow(redis).to receive(:sadd).and_raise(Redis::BaseError, 'redis down')

      expect do
        described_class.with_buffer do
          described_class.enqueue('tags', [5])
        end
      end.to raise_error(Redis::BaseError, 'redis down')
    end

    it 'does nothing when pgroonga is disabled' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(false)
      allow(redis).to receive(:sadd)

      expect(described_class.with_buffer { :ok }).to eq(:ok)
      expect(redis).to_not have_received(:sadd)
    end
  end
end
