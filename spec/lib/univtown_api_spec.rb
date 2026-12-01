# frozen_string_literal: true

require 'rails_helper'

RSpec.describe UnivtownApi do
  around do |example|
    original = Rails.configuration.x.mastodon.univtown_api
    Rails.configuration.x.mastodon.univtown_api = { base_url: 'https://api.univ.town/' }
    example.run
  ensure
    Rails.configuration.x.mastodon.univtown_api = original
  end

  describe '.base_url and .configured?' do
    it 'normalizes trailing slashes' do
      expect(described_class.base_url).to eq('https://api.univ.town')
      expect(described_class).to be_configured
    end

    context 'when base_url is blank' do
      before do
        Rails.configuration.x.mastodon.univtown_api = { base_url: '  ' }
      end

      it 'returns nil and is not configured' do
        expect(described_class.base_url).to be_nil
        expect(described_class).to_not be_configured
      end
    end
  end

  describe '.endpoint_url' do
    it 'builds normalized URLs with optional query parameters' do
      expect(described_class.endpoint_url('api/v1/universities')).to eq('https://api.univ.town/api/v1/universities')
      expect(described_class.endpoint_url('/api/v1/update-check', params: { version: '4.4.0', ignored: nil })).to eq('https://api.univ.town/api/v1/update-check?version=4.4.0')
    end

    it 'returns nil when unconfigured' do
      Rails.configuration.x.mastodon.univtown_api = nil
      expect(described_class.endpoint_url('/api/v1/universities')).to be_nil
    end
  end

  describe '.get_json' do
    it 'returns parsed JSON on HTTP 200' do
      stub_request(:get, 'https://api.univ.town/api/v1/test')
        .with(headers: { 'Accept' => 'application/json' })
        .to_return(status: 200, body: { ok: true }.to_json)

      expect(described_class.get_json('/api/v1/test')).to eq({ 'ok' => true })
    end

    it 'raises ServerError on 5xx responses' do
      stub_request(:get, 'https://api.univ.town/api/v1/test').to_return(status: 503, body: '')

      expect { described_class.get_json('/api/v1/test') }
        .to raise_error(UnivtownApi::ServerError) { |error| expect(error.status).to eq(503) }
    end

    it 'raises UnexpectedResponseError without ServerError on 4xx responses' do
      stub_request(:get, 'https://api.univ.town/api/v1/test').to_return(status: 404, body: '')

      expect { described_class.get_json('/api/v1/test') }
        .to raise_error(UnivtownApi::UnexpectedResponseError) do |error|
          expect(error.status).to eq(404)
          expect(error).to_not be_a(UnivtownApi::ServerError)
        end
    end

    it 'propagates network errors' do
      stub_request(:get, 'https://api.univ.town/api/v1/test').to_raise(HTTP::ConnectionError.new('failed'))

      expect { described_class.get_json('/api/v1/test') }.to raise_error(HTTP::ConnectionError)
    end
  end

  describe '.fetch_json' do
    it 'returns nil on HTTP error responses' do
      stub_request(:get, 'https://api.univ.town/api/v1/test').to_return(status: 500, body: 'err')

      expect(described_class.fetch_json('/api/v1/test')).to be_nil
    end

    it 'returns nil on invalid JSON' do
      stub_request(:get, 'https://api.univ.town/api/v1/test').to_return(status: 200, body: 'not-json')

      expect(described_class.fetch_json('/api/v1/test')).to be_nil
    end

    it 'returns nil on connection errors' do
      stub_request(:get, 'https://api.univ.town/api/v1/test').to_raise(HTTP::TimeoutError.new('timeout'))

      expect(described_class.fetch_json('/api/v1/test')).to be_nil
    end

    it 'returns nil on validation or invalid URI errors' do
      allow(described_class).to receive(:get_json).and_raise(Mastodon::LengthValidationError, 'too long')
      expect(described_class.fetch_json('/api/v1/test')).to be_nil

      allow(described_class).to receive(:get_json).and_raise(Mastodon::HostValidationError, 'bad host')
      expect(described_class.fetch_json('/api/v1/test')).to be_nil

      allow(described_class).to receive(:get_json).and_raise(Addressable::URI::InvalidURIError, 'bad uri')
      expect(described_class.fetch_json('/api/v1/test')).to be_nil
    end

    it 'returns nil when Stoplight circuit is open' do
      allow(described_class).to receive(:get_json).and_raise(
        Stoplight::Error::RedLight.new('api:univtown:/api/v1/test', cool_off_time: 60, retry_after: 60)
      )

      expect(described_class.fetch_json('/api/v1/test')).to be_nil
    end
  end
end
