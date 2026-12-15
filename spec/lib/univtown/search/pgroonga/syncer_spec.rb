# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::Syncer do
  let(:syncer) { described_class.new(batch_size: 2) }
  let(:redis) { instance_double(Redis, keys: [], del: nil) }
  let(:entity_syncer) { instance_double(Univtown::Search::Pgroonga::StatusSyncer) }

  before do
    allow(RedisConnection).to receive(:with).and_yield(redis)
  end

  describe '#process_entity_queue' do
    it 'pops ids atomically with SPOP without SREM' do
      allow(redis).to receive(:spop).with('univtown:search:pgroonga:queue:statuses', 2).and_return(%w(1 2))
      allow(redis).to receive(:sscan)
      allow(redis).to receive(:srem)
      allow(entity_syncer).to receive(:sync_ids).with([1, 2])

      expect(syncer.send(:process_entity_queue, 'statuses', syncer: entity_syncer, batch_size: 2, limit: 2)).to eq(2)
      expect(redis).to have_received(:spop).with('univtown:search:pgroonga:queue:statuses', 2).once
      expect(redis).to_not have_received(:sscan)
      expect(redis).to_not have_received(:srem)
      expect(entity_syncer).to have_received(:sync_ids).with([1, 2])
    end

    it 'handles a single string returned by older Redis clients' do
      allow(redis).to receive(:spop).with('univtown:search:pgroonga:queue:statuses', 1).and_return('7')
      allow(entity_syncer).to receive(:sync_ids).with([7])

      expect(syncer.send(:process_entity_queue, 'statuses', syncer: entity_syncer, batch_size: 2, limit: 1)).to eq(1)
      expect(redis).to have_received(:spop).with('univtown:search:pgroonga:queue:statuses', 1).once
      expect(entity_syncer).to have_received(:sync_ids).with([7])
    end

    it 'requeues popped raw ids when syncing fails' do
      allow(redis).to receive(:spop).with('univtown:search:pgroonga:queue:statuses', 2).and_return(%w(1 2))
      allow(redis).to receive(:sadd).with('univtown:search:pgroonga:queue:statuses', %w(1 2))
      allow(entity_syncer).to receive(:sync_ids).with([1, 2]).and_raise(StandardError, 'sync failed')

      expect do
        syncer.send(:process_entity_queue, 'statuses', syncer: entity_syncer, batch_size: 2, limit: 2)
      end.to raise_error('sync failed')
      expect(redis).to have_received(:spop).once.with('univtown:search:pgroonga:queue:statuses', 2)
      expect(redis).to have_received(:sadd).with('univtown:search:pgroonga:queue:statuses', %w(1 2))
      expect(entity_syncer).to have_received(:sync_ids).with([1, 2])
    end
  end

  describe '#sync_account_public_statuses!' do
    it 'syncs only kept, non-reblog public statuses owned by the account' do
      account = Fabricate(:account, indexable: true)
      public_status = Fabricate(:status, account: account, visibility: :public, text: 'public')
      Fabricate(:status, account: account, visibility: :private, text: 'private')
      Fabricate(:status, account: account, visibility: :unlisted, text: 'unlisted')
      Fabricate(:status, account: account, reblog: public_status, visibility: :public)
      deleted_status = Fabricate(:status, account: account, visibility: :public, text: 'deleted')
      deleted_status.update_column(:deleted_at, Time.current)
      status_syncer = instance_double(Univtown::Search::Pgroonga::StatusSyncer)
      account_syncer = instance_double(Univtown::Search::Pgroonga::AccountSyncer)

      allow(Univtown::Search::Pgroonga::StatusSyncer)
        .to receive(:new).with(batch_size: 500).and_return(status_syncer)
      allow(status_syncer).to receive(:sync_ids).with([public_status.id])
      allow(Univtown::Search::Pgroonga::AccountSyncer)
        .to receive(:new).with(batch_size: 500).and_return(account_syncer)
      allow(account_syncer).to receive(:sync_ids).with([account.id])

      expect(syncer.sync_account_public_statuses!(account.id, batch_size: 500)).to be(true)
      expect(Univtown::Search::Pgroonga::StatusSyncer).to have_received(:new).with(batch_size: 500)
      expect(status_syncer).to have_received(:sync_ids).with([public_status.id])
      expect(Univtown::Search::Pgroonga::AccountSyncer).to have_received(:new).with(batch_size: 500)
      expect(account_syncer).to have_received(:sync_ids).with([account.id])
    end
  end

  describe '#remove_account_public_statuses!' do
    let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }
    let(:schema) { Univtown::Search::Pgroonga::Schema.quoted_schema }

    it 'marks public statuses non-public and removes entries without any remaining owner' do
      executed = []
      allow(Univtown::Search::Pgroonga::Schema).to receive(:schema_exists?).and_return(true)
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
      allow(connection).to receive(:execute) { |sql| executed << sql }

      expect(syncer.remove_account_public_statuses!(42)).to be(true)
      expect(Univtown::Search::Pgroonga::Connection).to have_received(:with_connection)
      expect(executed).to eq([
                               "UPDATE #{schema}.statuses SET is_public = FALSE WHERE account_id = 42 AND is_public = TRUE",
                               "DELETE FROM #{schema}.statuses WHERE account_id = 42 AND is_public = FALSE AND searchable_by = '{}'",
                             ])
    end

    it 'does not connect when the search schema is not deployed' do
      allow(Univtown::Search::Pgroonga::Schema).to receive(:schema_exists?).and_return(false)
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection)

      expect(syncer.remove_account_public_statuses!(42)).to be(false)
      expect(Univtown::Search::Pgroonga::Connection).to_not have_received(:with_connection)
    end
  end

  describe '#delete_by_account_id!' do
    it 'returns zero without connecting when the search schema is not deployed' do
      allow(Univtown::Search::Pgroonga::Schema).to receive(:schema_exists?).and_return(false)
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection)

      expect(syncer.delete_by_account_id!(42)).to eq(0)
      expect(Univtown::Search::Pgroonga::Connection).to_not have_received(:with_connection)
    end

    it 'does not abort account deletion when the search database is unavailable' do
      allow(Univtown::Search::Pgroonga::Schema)
        .to receive(:schema_exists?).and_raise(ActiveRecord::StatementInvalid, 'search database unavailable')
      result = nil

      expect { result = syncer.delete_by_account_id!(42) }.to_not raise_error
      expect(result).to eq(0)
    end
  end
end
