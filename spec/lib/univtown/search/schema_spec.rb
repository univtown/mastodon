# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search::Pgroonga::Schema do
  describe '.statements' do
    it 'generates the statuses table' do
      statements = described_class.statements(only: ['statuses']).join("\n")

      expect(statements).to include('CREATE TABLE IF NOT EXISTS "univtown_search".schema_metadata')
      expect(statements).to include('CREATE TABLE IF NOT EXISTS "univtown_search".statuses')
      expect(statements).to_not include('CREATE TABLE IF NOT EXISTS "univtown_search".accounts')
    end

    it 'generates the statuses indexes' do
      statements = described_class.statements(only: ['statuses']).join("\n")

      expect(statements).to include('USING pgroonga (text_normalized) WITH (tokenizer=\'TokenBigram\', normalizer=\'NormalizerNFKC150\')')
      expect(statements).to_not include('statuses_tags_pgroonga')
      expect(statements).to include('USING gin (tags)')
      expect(statements).to include('USING gin (searchable_by)')
      expect(statements).to include('USING gin (properties)')
      expect(statements).to include('USING btree (account_id, status_id DESC)')
      expect(statements).to include('USING btree (created_at DESC, status_id DESC)')
      expect(statements).to include('WHERE is_public = true')
    end

    it 'generates accounts, tags and instances schemas' do
      statements = described_class.statements.join("\n")

      expect(statements).to include('CREATE TABLE IF NOT EXISTS "univtown_search".accounts')
      expect(statements).to include('pgroonga_text_term_search_ops_v2')
      expect(statements).to include('USING gin (properties)')
      expect(statements).to include('CREATE TABLE IF NOT EXISTS "univtown_search".tags')
      expect(statements).to include('CREATE TABLE IF NOT EXISTS "univtown_search".instances')
      expect(statements).to include('USING pgroonga (domain pgroonga_text_term_search_ops_v2)')
    end

    it 'normalizes public_statuses to statuses' do
      expect(described_class.normalize_only('public_statuses')).to eq(['statuses'])
    end

    it 'rejects unknown entities' do
      expect { described_class.normalize_only('unknown') }.to raise_error(ArgumentError)
    end
  end

  describe '.deploy!' do
    let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }

    before do
      allow(described_class).to receive(:ensure_extension!)
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
      allow(connection).to receive(:quote) { |value| "'#{value}'" }
    end

    it 'recreates every table and index when resetting with a filtered entity list' do
      executed = []
      allow(connection).to receive(:execute) { |sql| executed << sql }

      described_class.deploy!(only: ['statuses'], reset: true)

      tables = described_class::ENTITIES.map do |entity|
        "CREATE TABLE IF NOT EXISTS \"univtown_search\".#{entity}"
      end
      indexes = described_class::EXPECTED_INDEXES.map do |index_name|
        "CREATE INDEX IF NOT EXISTS #{index_name}"
      end

      expect(executed.join("\n")).to include(
        'DROP SCHEMA IF EXISTS "univtown_search" CASCADE',
        *tables,
        *indexes
      )
    end

    it 'honors the entity filter when not resetting' do
      executed = []
      allow(connection).to receive(:execute) { |sql| executed << sql }

      described_class.deploy!(only: ['statuses'], reset: false)

      statements = executed.join("\n")
      expect(statements).to include('CREATE TABLE IF NOT EXISTS "univtown_search".statuses')
      expect(statements).to_not include('CREATE TABLE IF NOT EXISTS "univtown_search".accounts')
    end

    it 'validates entity names before dropping the schema on reset' do
      executed = []
      allow(connection).to receive(:execute) { |sql| executed << sql }

      expect { described_class.deploy!(only: ['status'], reset: true) }.to raise_error(ArgumentError, /Unknown search entities: status/)
      expect(executed).to be_empty
    end
  end

  describe 'identifier safety' do
    it 'rejects SQL injection in PGROONGA_SCHEMA' do
      with_univtown_env('PGROONGA_SCHEMA' => 'univtown_search"; DROP TABLE users; --') do
        expect { described_class.statements }.to raise_error(Univtown::Search::ConfigurationError)
      end
    end

    it 'quotes a valid schema name' do
      with_univtown_env('PGROONGA_SCHEMA' => 'custom_search_1') do
        expect(described_class.quoted_schema).to eq('"custom_search_1"')
      end
    end
  end

  describe '.schema_up_to_date?' do
    it 'compares the stored version with SCHEMA_VERSION' do
      allow(described_class).to receive(:schema_version).and_return(described_class::SCHEMA_VERSION)
      expect(described_class.schema_up_to_date?).to be(true)

      allow(described_class).to receive(:schema_version).and_return(described_class::SCHEMA_VERSION - 1)
      expect(described_class.schema_up_to_date?).to be(false)
    end
  end

  describe '.vacuum!' do
    let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }

    before do
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    end

    it 'returns false without creating the extension when pgroonga is not installed' do
      allow(described_class).to receive(:extension_installed?).and_return(false)
      allow(described_class).to receive(:ensure_extension!)
      allow(connection).to receive(:select_value)

      expect(described_class.vacuum!).to be(false)
      expect(described_class).to_not have_received(:ensure_extension!)
      expect(connection).to_not have_received(:select_value)
    end

    it 'runs pgroonga_vacuum when the extension is installed' do
      allow(described_class).to receive(:extension_installed?).and_return(true)
      allow(connection).to receive(:select_value)

      expect(described_class.vacuum!).to be(true)
      expect(connection).to have_received(:select_value).with('SELECT pgroonga_vacuum()')
    end
  end

  describe '.replication_detected?' do
    let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }

    before do
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
    end

    it 'does not treat the default wal_level replica setting as replication' do
      allow(connection).to receive(:select_value).with('SELECT pg_is_in_recovery()').and_return(false)
      allow(connection).to receive(:select_value).with('SELECT EXISTS(SELECT 1 FROM pg_stat_replication)').and_return(false)
      allow(connection).to receive(:select_value).with('SELECT EXISTS(SELECT 1 FROM pg_replication_slots)').and_return(false)

      expect(described_class.replication_detected?).to be(false)
    end

    it 'detects recovery, connected replicas, and replication slots' do
      allow(connection).to receive(:select_value).with('SELECT pg_is_in_recovery()').and_return(true)
      expect(described_class.replication_detected?).to be(true)

      allow(connection).to receive(:select_value).with('SELECT pg_is_in_recovery()').and_return(false)
      allow(connection).to receive(:select_value).with('SELECT EXISTS(SELECT 1 FROM pg_stat_replication)').and_return(true)
      expect(described_class.replication_detected?).to be(true)

      allow(connection).to receive(:select_value).with('SELECT EXISTS(SELECT 1 FROM pg_stat_replication)').and_return(false)
      allow(connection).to receive(:select_value).with('SELECT EXISTS(SELECT 1 FROM pg_replication_slots)').and_return(true)
      expect(described_class.replication_detected?).to be(true)
    end

    it 'handles insufficient privilege gracefully' do
      allow(connection).to receive(:select_value).and_raise(ActiveRecord::StatementInvalid, 'permission denied')

      expect(described_class.replication_detected?).to be(false)
    end
  end

  describe '.total_disk_usage_bytes' do
    let(:connection) { instance_double(ActiveRecord::ConnectionAdapters::AbstractAdapter) }
    let(:queries) { [] }
    let(:object_list) do
      JSON.generate([
                      [],
                      {
                        'Sources42' => {},
                        'Sources42.col' => {},
                        'Lexicon42_0' => {},
                        'Lexicon42_0.index' => {},
                        'Sources420' => {},
                      },
                    ])
    end

    before do
      allow(Univtown::Search::Pgroonga::Connection).to receive(:with_connection).and_yield(connection)
      allow(connection).to receive(:quote) { |value| "'#{value}'" }
      allow(connection).to receive(:quote_table_name) { |value| value.split('.').map { |part| %("#{part}") }.join('.') }
      allow(connection).to receive(:select_values).with(/FROM pg_class/).and_return(['statuses_text_normalized_pgroonga'])
      allow(connection).to receive(:select_value) do |sql|
        queries << sql
        case sql
        when /pg_total_relation_size/
          100
        when /pgroonga_command\('object_list'\)/
          object_list
        when /pgroonga_table_name/
          'Sources42'
        when /object_inspect/
          JSON.generate([[], { 'disk_usage' => 10 }])
        else
          0
        end
      end
    end

    it 'uses pg_total_relation_size and sums all matching Groonga objects without duplicates' do
      expect(described_class.total_disk_usage_bytes).to eq(500 + 40)
    end

    it 'treats missing tables as zero bytes with to_regclass and COALESCE' do
      described_class.total_disk_usage_bytes

      table_queries = queries.grep(/pg_total_relation_size/)
      expect(table_queries.size).to eq(described_class::ALL_TABLES.size)
      expect(table_queries).to all(include('COALESCE(').and(include('to_regclass(')))
    end
  end
end
