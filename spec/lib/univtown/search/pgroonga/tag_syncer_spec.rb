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

  describe '#stale_ids' do
    it 'returns ids that are no longer listable' do
      relation = instance_double(ActiveRecord::Relation)
      allow(Tag).to receive(:listable).and_return(relation)
      allow(relation).to receive(:where).with(id: [1, 2]).and_return(double(pluck: [1]))

      expect(syncer.stale_ids([1, 2])).to eq([2])
    end
  end
end
