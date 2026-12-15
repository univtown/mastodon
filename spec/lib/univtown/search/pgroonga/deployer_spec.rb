# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::Deployer do
  describe '#deploy!' do
    it 'drops the schema without creating a syncer' do
      allow(Univtown::Search::Pgroonga::Schema).to receive(:drop!)
      allow(Univtown::Search::Pgroonga::Syncer).to receive(:new)

      result = described_class.new(drop: true).deploy!

      expect(Univtown::Search::Pgroonga::Schema).to have_received(:drop!)
      expect(Univtown::Search::Pgroonga::Syncer).to_not have_received(:new)
      expect(result.dropped).to be(true)
      expect(result.indexed).to eq(0)
      expect(result.removed).to eq(0)
    end

    it 'deploys the schema and reports import and clean progress' do
      syncer = instance_double(Univtown::Search::Pgroonga::Syncer)
      progress = []

      allow(Univtown::Search::Pgroonga::Schema).to receive(:deploy!)
      allow(Univtown::Search::Pgroonga::Syncer).to receive(:new)
        .with(batch_size: 10, concurrency: 2)
        .and_return(syncer)
      allow(syncer).to receive(:import_all!).with(only: ['statuses'])
        .and_yield('statuses', 5)
        .and_return(5)
      allow(syncer).to receive(:clean!).with(only: ['statuses'])
        .and_yield('statuses', 10, 2)
        .and_return([10, 2])

      result = described_class.new(
        only: ['statuses'],
        batch_size: 10,
        concurrency: 2,
        progress: ->(*args) { progress << args }
      ).deploy!

      expect(Univtown::Search::Pgroonga::Schema).to have_received(:deploy!).with(only: ['statuses'], reset: false)
      expect(Univtown::Search::Pgroonga::Syncer).to have_received(:new).with(batch_size: 10, concurrency: 2)
      expect(syncer).to have_received(:import_all!).with(only: ['statuses'])
      expect(syncer).to have_received(:clean!).with(only: ['statuses'])
      expect(result.to_h).to eq(indexed: 5, removed: 2, dropped: false)
      expect(progress).to eq([
                               [:import, 'statuses', 5],
                               [:clean, 'statuses', 10, 2],
                             ])
    end

    it 'skips import and clean when disabled' do
      syncer = instance_double(Univtown::Search::Pgroonga::Syncer)
      allow(Univtown::Search::Pgroonga::Schema).to receive(:deploy!)
      allow(Univtown::Search::Pgroonga::Syncer).to receive(:new).and_return(syncer)

      allow(syncer).to receive(:import_all!)
      allow(syncer).to receive(:clean!)

      expect(described_class.new(import: false, clean: false).deploy!.to_h)
        .to eq(indexed: 0, removed: 0, dropped: false)
      expect(syncer).to_not have_received(:import_all!)
      expect(syncer).to_not have_received(:clean!)
    end
  end

  describe '#vacuum!' do
    it 'delegates to Schema.vacuum! without options' do
      allow(Univtown::Search::Pgroonga::Schema).to receive(:vacuum!).and_return(true)

      expect(described_class.new.vacuum!).to be(true)
      expect(Univtown::Search::Pgroonga::Schema).to have_received(:vacuum!)
    end
  end
end
