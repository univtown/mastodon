# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::AccountSyncer do
  let(:syncer) { described_class.new }
  let(:account_stat) { double(followers_count: 5, following_count: 6, last_status_at: nil) }
  let(:account) do
    double(
      id: 1,
      username: 'alice',
      domain: 'example.com',
      display_name: '繁體',
      searchable_text: 'Hello',
      searchable_properties: ['discoverable'],
      account_stat: account_stat,
      created_at: Time.utc(2024, 1, 1)
    )
  end

  describe '#build_document' do
    it 'reads the preloaded account_stat and normalizes fields' do
      allow(account).to receive(:association)

      expect(syncer.build_document(account)).to include(
        account_id: 1,
        username: 'alice@example.com',
        display_name: '繁体',
        searchable_text: 'Hello',
        properties: ['discoverable'],
        followers_count: 5,
        following_count: 6
      )
      expect(account).to_not have_received(:association)
    end
  end

  describe '#stale_ids' do
    it 'returns ids that are no longer searchable' do
      relation = instance_double(ActiveRecord::Relation)
      allow(Account).to receive(:searchable).and_return(relation)
      allow(relation).to receive(:where).with(id: [1, 2]).and_return(double(pluck: [1]))

      expect(syncer.stale_ids([1, 2, 'invalid', 1])).to eq([2])
    end
  end

  describe '#sync_ids' do
    it 'upserts eligible accounts and removes ineligible ids' do
      relation = instance_double(ActiveRecord::Relation)
      allow(Account).to receive(:searchable).and_return(relation)
      allow(relation).to receive(:where).with(id: [1, 2]).and_return(double(includes: double(to_a: [account])))
      allow(syncer).to receive(:build_document).with(account).and_return(account_id: 1)
      allow(syncer).to receive(:upsert_documents).with([{ account_id: 1 }]).and_return(1)
      allow(syncer).to receive(:delete_rows).with([2]).and_return(1)

      expect(syncer.sync_ids([1, 2])).to eq(indexed: 1, removed: 1)
      expect(syncer).to have_received(:upsert_documents).with([{ account_id: 1 }])
      expect(syncer).to have_received(:delete_rows).with([2])
    end
  end
end
