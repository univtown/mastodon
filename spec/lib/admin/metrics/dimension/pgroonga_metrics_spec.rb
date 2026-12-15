# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Admin::Metrics::Dimension do
  let(:start_at) { 2.days.ago }
  let(:end_at) { Time.now.utc }
  let(:params) { ActionController::Parameters.new }
  let(:schema) { Univtown::Search::Pgroonga::Schema }

  describe Admin::Metrics::Dimension::SoftwareVersionsDimension do
    subject(:dimension) { described_class.new(start_at, end_at, 10, params) }

    it 'reports the PGroonga version when active' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
      allow(schema).to receive(:pgroonga_version).and_return('3.2.4')

      expect(dimension.send(:pgroonga_version)).to include(
        key: 'pgroonga',
        human_key: 'PGroonga',
        value: '3.2.4'
      )
    end

    it 'does not report PGroonga when inactive' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(false)

      expect(dimension.send(:pgroonga_version)).to be_nil
    end
  end

  describe Admin::Metrics::Dimension::SpaceUsageDimension do
    subject(:dimension) { described_class.new(start_at, end_at, 10, params) }

    it 'reports PGroonga index disk usage when active' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(true)
      allow(schema).to receive(:total_disk_usage_bytes).and_return(4096)

      expect(dimension.send(:pgroonga_size)).to include(
        key: 'pgroonga',
        value: '4096',
        unit: 'bytes',
        human_key: I18n.t('admin.dashboard.pgroonga_storage')
      )
    end

    it 'does not report PGroonga when inactive' do
      allow(Univtown::Search).to receive(:pgroonga?).and_return(false)

      expect(dimension.send(:pgroonga_size)).to be_nil
    end
  end
end
