# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Univtown::Search::Pgroonga::BaseSyncer do
  let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }
  let(:scope_class) do
    Class.new do
      def initialize(records)
        @records = records
      end

      def reorder(_)
        self
      end

      def find_in_batches(batch_size:, &block)
        @records.each_slice(batch_size, &block)
      end
    end
  end
  let(:syncer_class) do
    klass = Class.new(described_class)
    klass.const_set(:TABLE_NAME, 'items')
    klass.const_set(:COLUMNS, %w(id payload).freeze)
    klass.const_set(:CONFLICT_COLUMN, 'id')
    klass.const_set(:PRIMARY_KEY, 'id')
    klass.const_set(:INTEGER_PRIMARY_KEY, true)
    klass.attr_accessor :import_records
    scope_klass = scope_class
    klass.define_method(:import_scope) { scope_klass.new(import_records) }
    klass.define_method(:build_document) do |record|
      raise 'worker boom' if record == 2

      { id: record, payload: [] }
    end
    klass
  end
  let(:syncer) { syncer_class.new(batch_size: 2, concurrency: 1) }

  before do
    allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    allow(connection).to receive(:quote) { |value| "'#{value}'" }
    allow(connection).to receive(:execute)
  end

  describe '.quote' do
    it 'emits an empty array literal instead of untyped ARRAY[]' do
      expect(syncer_class.quote([])).to eq("'{}'")
    end

    it 'quotes non-empty array elements through the shared helper' do
      expect(syncer_class.quote(['a', 1])).to eq("ARRAY['a', 1]")
    end
  end

  describe '#upsert_documents' do
    it 'inserts empty array values as {}' do
      executed_sql = nil
      allow(connection).to receive(:execute) { |sql| executed_sql = sql }

      expect(syncer.upsert_documents([{ id: 1, payload: [] }])).to eq(1)
      expect(executed_sql).to include("VALUES (1, '{}')")
    end
  end

  describe '#import_all!' do
    it 'propagates worker thread exceptions immediately' do
      concurrent_syncer = syncer_class.new(batch_size: 1, concurrency: 2)
      concurrent_syncer.import_records = [1, 2, 3]

      expect do
        concurrent_syncer.import_all!(batch_size: 1, concurrency: 2)
      end.to raise_error('worker boom')
    end
  end

  describe '#clean!' do
    it 'deletes only stale ids without re-syncing valid rows' do
      allow(connection).to receive(:select_values).and_return([1, 2], [])
      allow(syncer).to receive(:stale_ids).with([1, 2]).and_return([2])
      allow(syncer).to receive(:delete_rows).with([2]).and_return(1)

      allow(syncer).to receive(:sync_ids)
      allow(syncer).to receive(:build_document)

      expect(syncer.clean!).to eq([2, 1])
      expect(syncer).to_not have_received(:sync_ids)
      expect(syncer).to_not have_received(:build_document)
    end
  end
end
