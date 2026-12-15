# frozen_string_literal: true

require 'rails_helper'

# rubocop:disable-next RSpec/SpecFilePathFormat
RSpec.describe Univtown::Search do
  def with_chewy_enabled(enabled)
    original = Chewy.settings[:enabled]
    Chewy.settings[:enabled] = enabled
    yield
  ensure
    Chewy.settings[:enabled] = original
  end

  describe '.backend' do
    context 'when SEARCH_BACKEND is auto' do
      it 'selects elasticsearch when ES_ENABLED is true' do
        with_univtown_env('SEARCH_BACKEND' => 'auto', 'ES_ENABLED' => 'true', 'PGROONGA_ENABLED' => 'true') do
          expect(described_class.backend).to eq(:elasticsearch)
        end
      end

      it 'selects pgroonga when only PGROONGA_ENABLED is true' do
        with_univtown_env('SEARCH_BACKEND' => 'auto', 'ES_ENABLED' => 'false', 'PGROONGA_ENABLED' => 'true') do
          expect(described_class.backend).to eq(:pgroonga)
        end
      end

      it 'selects none when nothing is enabled' do
        with_univtown_env('SEARCH_BACKEND' => 'auto', 'ES_ENABLED' => nil, 'PGROONGA_ENABLED' => nil) do
          expect(described_class.backend).to eq(:none)
        end
      end
    end

    it 'allows explicit overrides' do
      with_univtown_env('SEARCH_BACKEND' => 'pgroonga', 'ES_ENABLED' => 'true') do
        expect(described_class.backend).to eq(:pgroonga)
      end

      with_univtown_env('SEARCH_BACKEND' => 'none', 'ES_ENABLED' => 'true', 'PGROONGA_ENABLED' => 'true') do
        expect(described_class.backend).to eq(:none)
      end

      with_univtown_env('SEARCH_BACKEND' => 'elasticsearch', 'PGROONGA_ENABLED' => 'true') do
        expect(described_class.backend).to eq(:elasticsearch)
      end
    end

    it 'raises on unknown backends' do
      with_univtown_env('SEARCH_BACKEND' => 'unknown') do
        expect { described_class.backend }.to raise_error(described_class::ConfigurationError)
      end
    end
  end

  describe '.backend_name' do
    it 'returns database when disabled' do
      with_univtown_env('SEARCH_BACKEND' => 'none') do
        expect(described_class.backend_name).to eq('database')
      end
    end

    it 'returns pgroonga when enabled' do
      with_univtown_env('SEARCH_BACKEND' => 'pgroonga') do
        expect(described_class.backend_name).to eq('pgroonga')
      end
    end
  end

  describe '.elasticsearch?' do
    it 'respects SEARCH_BACKEND over ES_ENABLED' do
      with_univtown_env('SEARCH_BACKEND' => 'pgroonga', 'ES_ENABLED' => 'true') do
        expect(described_class.elasticsearch?).to be(false)
      end

      with_univtown_env('SEARCH_BACKEND' => 'none', 'ES_ENABLED' => 'true') do
        expect(described_class.elasticsearch?).to be(false)
      end

      with_univtown_env('SEARCH_BACKEND' => 'elasticsearch', 'ES_ENABLED' => 'false') do
        expect(described_class.elasticsearch?).to be(true)
      end

      with_univtown_env('SEARCH_BACKEND' => 'auto', 'ES_ENABLED' => 'true') do
        expect(described_class.elasticsearch?).to be(true)
      end
    end
  end

  describe '.elasticsearch_active?' do
    it 'is false when pgroonga overrides ES_ENABLED' do
      with_chewy_enabled(true) do
        with_univtown_env('SEARCH_BACKEND' => 'pgroonga', 'ES_ENABLED' => 'true') do
          expect(described_class.elasticsearch_active?).to be(false)
        end
      end
    end

    it 'is false when search is explicitly disabled' do
      with_chewy_enabled(true) do
        with_univtown_env('SEARCH_BACKEND' => 'none', 'ES_ENABLED' => 'true') do
          expect(described_class.elasticsearch_active?).to be(false)
        end
      end
    end

    it 'matches Chewy runtime enablement when elasticsearch is selected' do
      with_univtown_env('SEARCH_BACKEND' => 'elasticsearch', 'ES_ENABLED' => 'false') do
        with_chewy_enabled(true) do
          expect(described_class.elasticsearch_active?).to be(true)
        end

        with_chewy_enabled(false) do
          expect(described_class.elasticsearch_active?).to be(false)
        end
      end
    end

    it 'matches runtime Chewy enablement when no backend is configured explicitly' do
      with_univtown_env('SEARCH_BACKEND' => 'auto', 'ES_ENABLED' => nil, 'PGROONGA_ENABLED' => nil) do
        with_chewy_enabled(true) do
          expect(described_class.elasticsearch_active?).to be(true)
          expect(described_class.enabled?).to be(true)
          expect(described_class.active?).to be(true)
          expect(described_class.backend_name).to eq('elasticsearch')
        end

        with_chewy_enabled(false) do
          expect(described_class.elasticsearch_active?).to be(false)
          expect(described_class.enabled?).to be(false)
          expect(described_class.backend_name).to eq('database')
        end
      end
    end

    it 'matches runtime Chewy enablement for auto-selected Elasticsearch' do
      with_univtown_env('SEARCH_BACKEND' => 'auto', 'ES_ENABLED' => 'true', 'PGROONGA_ENABLED' => 'false') do
        with_chewy_enabled(true) do
          expect(described_class.elasticsearch_active?).to be(true)
          expect(described_class.enabled?).to be(true)
        end

        with_chewy_enabled(false) do
          expect(described_class.elasticsearch?).to be(true)
          expect(described_class.elasticsearch_active?).to be(false)
          expect(described_class.enabled?).to be(false)
          expect(described_class.backend_name).to eq('database')
        end
      end
    end

    it 'keeps pgroonga enabled independently of Chewy' do
      with_univtown_env('SEARCH_BACKEND' => 'pgroonga', 'ES_ENABLED' => 'true') do
        with_chewy_enabled(false) do
          expect(described_class.elasticsearch_active?).to be(false)
          expect(described_class.enabled?).to be(true)
          expect(described_class.active?).to be(true)
          expect(described_class.backend_name).to eq('pgroonga')
        end
      end
    end
  end

  describe 'Chewy initialization' do
    it 'derives Chewy.settings[:enabled] from Univtown::SearchConfiguration.elasticsearch?' do
      initializer = Rails.root.join('config', 'initializers', 'chewy.rb').read

      expect(initializer).to include('enabled         = Univtown::SearchConfiguration.elasticsearch?')
      expect(initializer).to_not include('app/lib/univtown/search')
    end
  end

  describe '.pgroonga_schema' do
    it 'defaults to univtown_search' do
      with_univtown_env('PGROONGA_SCHEMA' => nil) do
        expect(described_class.pgroonga_schema).to eq('univtown_search')
      end
    end

    it 'rejects invalid identifiers' do
      %w(Bad;DROP bad-name 1abc univtown_search;--).each do |name|
        with_univtown_env('PGROONGA_SCHEMA' => name) do
          expect { described_class.pgroonga_schema }.to raise_error(described_class::ConfigurationError)
        end
      end
    end
  end

  describe '.pgroonga_query_timeout_ms' do
    it 'parses seconds and milliseconds' do
      with_univtown_env('PGROONGA_QUERY_TIMEOUT' => '10s') do
        expect(described_class.pgroonga_query_timeout_ms).to eq(10_000)
      end

      with_univtown_env('PGROONGA_QUERY_TIMEOUT' => '500ms') do
        expect(described_class.pgroonga_query_timeout_ms).to eq(500)
      end

      with_univtown_env('PGROONGA_QUERY_TIMEOUT' => '1m') do
        expect(described_class.pgroonga_query_timeout_ms).to eq(60_000)
      end
    end

    it 'defaults to 10 seconds' do
      with_univtown_env('PGROONGA_QUERY_TIMEOUT' => nil) do
        expect(described_class.pgroonga_query_timeout_ms).to eq(10_000)
      end
    end

    it 'rejects invalid durations' do
      with_univtown_env('PGROONGA_QUERY_TIMEOUT' => 'soon') do
        expect { described_class.pgroonga_query_timeout_ms }.to raise_error(described_class::ConfigurationError)
      end
    end
  end

  describe '.pgroonga_vacuum_enabled?' do
    it 'defaults to true' do
      with_univtown_env('PGROONGA_VACUUM_ENABLED' => nil) do
        expect(described_class.pgroonga_vacuum_enabled?).to be(true)
      end
    end

    it 'can be disabled' do
      with_univtown_env('PGROONGA_VACUUM_ENABLED' => 'false') do
        expect(described_class.pgroonga_vacuum_enabled?).to be(false)
      end
    end
  end
end
