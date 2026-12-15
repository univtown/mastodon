# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::InstanceSyncer do
  let(:syncer) { described_class.new }

  describe '#build_document' do
    it 'builds a domain document' do
      instance = double(domain: 'example.com', accounts_count: 12)

      expect(syncer.build_document(instance)).to eq(domain: 'example.com', accounts_count: 12)
    end
  end

  describe '#stale_ids' do
    it 'returns domains that are no longer searchable' do
      relation = instance_double(ActiveRecord::Relation)
      allow(Instance).to receive(:searchable).and_return(relation)
      allow(relation).to receive(:where).with(domain: %w(keep.example stale.example)).and_return(double(pluck: ['keep.example']))

      expect(syncer.stale_ids(['keep.example', 'stale.example', '', nil])).to eq(['stale.example'])
    end
  end

  describe '#sync_ids' do
    it 'normalizes domains and removes ineligible rows' do
      instance = double(domain: 'keep.example', accounts_count: 3)
      relation = instance_double(ActiveRecord::Relation)
      allow(Instance).to receive(:searchable).and_return(relation)
      allow(relation).to receive(:where).with(domain: %w(keep.example stale.example)).and_return(double(to_a: [instance]))
      allow(syncer).to receive(:build_document).with(instance).and_return(domain: 'keep.example', accounts_count: 3)
      allow(syncer).to receive(:upsert_documents).with([{ domain: 'keep.example', accounts_count: 3 }]).and_return(1)
      allow(syncer).to receive(:delete_rows).with(['stale.example']).and_return(1)

      expect(syncer.sync_ids(['keep.example', 'stale.example'])).to eq(indexed: 1, removed: 1)
      expect(syncer).to have_received(:upsert_documents).with([{ domain: 'keep.example', accounts_count: 3 }])
      expect(syncer).to have_received(:delete_rows).with(['stale.example'])
    end
  end
end
