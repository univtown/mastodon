# frozen_string_literal: true

require 'rails_helper'

RSpec.describe Admin::ServerCheck::PgroongaRunner do
  subject(:runner) { described_class.new }

  let(:user) { Fabricate(:user) }
  let(:schema) { Univtown::Search::Pgroonga::Schema }

  it_behaves_like 'a check runner available to devops users'

  describe 'Admin::ServerCheck runner registration' do
    it 'keeps the upstream RUNNERS constant unchanged' do
      expect(Admin::ServerCheck::RUNNERS).to_not include(described_class)
    end

    it 'dynamically includes the runner only when pgroonga is enabled' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(false)
      expect(Admin::ServerCheck.runners).to_not include(described_class)

      allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
      expect(Admin::ServerCheck.runners).to include(described_class)
    end
  end

  describe '#run' do
    subject(:result) { runner.run }

    before do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
      allow(schema).to receive_messages(
        extension_installed?: true,
        pgroonga_version: '3.2.4',
        schema_exists?: true,
        schema_version: 1,
        schema_up_to_date?: true,
        missing_objects: [],
        postgresql_version: 16,
        wal_resource_manager_enabled?: true,
        replication_detected?: false
      )
    end

    context 'when pgroonga is not enabled' do
      before { allow(Univtown::Search).to receive(:pgroonga?).and_return(false) }

      it { is_expected.to be_ok }
    end

    context 'when the extension is missing' do
      before { allow(schema).to receive(:extension_installed?).and_return(false) }

      it 'is pending with a warning' do
        expect(result).to be_pending
        expect(result.data).to include(reason: :extension_missing)
        expect(result.severity).to eq(:warning)
      end
    end

    context 'when the schema is missing' do
      before { allow(schema).to receive(:schema_exists?).and_return(false) }

      it 'is pending with a warning' do
        expect(result).to be_pending
        expect(result.data).to include(reason: :schema_missing)
      end
    end

    context 'when the schema is outdated' do
      before do
        allow(schema).to receive_messages(schema_version: 0, schema_up_to_date?: false)
      end

      it 'is pending with version information' do
        expect(result).to be_pending
        expect(result.data).to include(
          reason: :schema_outdated,
          running_version: '0',
          required_version: Univtown::Search::Pgroonga::Schema::SCHEMA_VERSION.to_s
        )
      end
    end

    context 'when tables or indexes are missing' do
      before do
        allow(schema).to receive(:missing_objects).and_return(%w(statuses statuses_text_normalized_pgroonga))
      end

      it 'is pending with the missing object names' do
        expect(result).to be_pending
        expect(result.data).to include(
          reason: :objects_missing,
          missing_objects: %w(statuses statuses_text_normalized_pgroonga)
        )
        expect(result.data[:missing_objects_str]).to include('statuses')
      end
    end

    context 'when replication is configured without the WAL resource manager' do
      before do
        allow(schema).to receive_messages(
          wal_resource_manager_enabled?: false,
          replication_detected?: true,
          postgresql_version: 16
        )
      end

      it 'is pending with a suggestion' do
        expect(result).to be_pending
        expect(result.data).to include(reason: :wal_resource_manager_disabled)
        expect(result.severity).to eq(:suggestion)
      end
    end

    context 'when everything is configured' do
      it 'is ok and reports version information' do
        expect(result).to be_ok
        expect(result.data).to include(pgroonga_version: '3.2.4', wal_resource_manager_enabled: true)
      end
    end

    context 'when a check raises' do
      before { allow(schema).to receive(:extension_installed?).and_raise(StandardError, 'connection failed') }

      it 'is error' do
        expect(result).to be_error
        expect(result.data).to include(error: 'connection failed')
      end
    end
  end
end
