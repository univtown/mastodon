# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::TagSyncer do
  let(:syncer) { described_class.new }
  let(:history) { instance_double(Trends::History) }
  let(:tag) do
    double(
      id: 1,
      display_name: '繁體',
      reviewed?: true,
      last_status_at: nil,
      created_at: Time.utc(2024, 1, 1),
      history: history
    )
  end

  describe '#build_document' do
    it 'normalizes tag names and aggregates usage' do
      allow(history).to receive(:aggregate).and_return(double(accounts: 7))

      expect(syncer.build_document(tag)).to include(
        tag_id: 1,
        name: '繁体',
        reviewed: true,
        usage: 7
      )
    end

    it 'falls back to zero usage on Redis errors' do
      allow(history).to receive(:aggregate).and_raise(Redis::BaseError, 'redis down')

      expect(syncer.build_document(tag)).to include(usage: 0)
    end

    it 'does not swallow unrelated errors' do
      allow(history).to receive(:aggregate).and_raise(ArgumentError, 'bad range')

      expect { syncer.build_document(tag) }.to raise_error(ArgumentError, 'bad range')
    end
  end

  context 'when scoping eligible tags' do
    let(:eligible_scope) { instance_double(ActiveRecord::Relation) }
    let(:indexable_scope) { instance_double(ActiveRecord::Relation) }
    let(:listable_scope) { double(indexable: indexable_scope) }

    before do
      allow(Tag).to receive(:listable).and_return(listable_scope)
      allow(indexable_scope)
        .to receive(:where)
        .with('OCTET_LENGTH(COALESCE(tags.display_name, tags.name)) <= ?', described_class::MAX_DISPLAY_NAME_BYTESIZE)
        .and_return(eligible_scope)
    end

    describe '#import_scope' do
      it 'scopes to listable indexable tags within the display name byte limit' do
        expect(syncer.import_scope).to equal(eligible_scope)
      end
    end

    describe '#sync_ids' do
      it 'upserts eligible tags and deletes unindexed ids' do
        allow(history).to receive(:aggregate).and_return(double(accounts: 7))
        allow(eligible_scope).to receive(:where).with(id: [1, 2]).and_return(double(to_a: [tag]))
        allow(syncer).to receive_messages(upsert_documents: 1, delete_rows: 1)

        expect(syncer.sync_ids([1, 2])).to eq(indexed: 1, removed: 1)
        expect(syncer).to have_received(:upsert_documents).with([include(tag_id: 1, name: '繁体')])
        expect(syncer).to have_received(:delete_rows).with([2])
      end

      it 'only deletes ids when none are eligible' do
        allow(eligible_scope).to receive(:where).with(id: [2, 3]).and_return(double(to_a: []))
        allow(syncer).to receive_messages(upsert_documents: 0, delete_rows: 2)

        expect(syncer.sync_ids([2, 3])).to eq(indexed: 0, removed: 2)
        expect(syncer).to_not have_received(:upsert_documents)
        expect(syncer).to have_received(:delete_rows).with([2, 3])
      end
    end

    describe '#stale_ids' do
      it 'returns ids that are no longer listable or indexable' do
        allow(eligible_scope).to receive(:where).with(id: [1, 2]).and_return(double(pluck: [1]))

        expect(syncer.stale_ids([1, 2])).to eq([2])
      end
    end
  end
end
